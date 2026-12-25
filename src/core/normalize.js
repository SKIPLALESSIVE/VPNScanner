import { detectFormat } from "./engine.js";
import { parseWireGuard } from "./parser-wireguard.js";
import { parseStrongSwan } from "./parser-strongswan.js";

// Line-order normalizer. It only moves whole lines or blocks. It never edits
// values, never executes or resolves includes, and refuses ambiguous input.
// The returned `content` contains the original configuration values and must
// never be placed in a report, log or diagnostic.

const WG_INTERFACE_ORDER = [
  "PrivateKey", "Address", "ListenPort", "DNS", "MTU", "Table", "FwMark",
  "SaveConfig", "PreUp", "PostUp", "PreDown", "PostDown",
];
const WG_PEER_ORDER = ["PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"];

const SW_TOP_ORDER = ["connections", "secrets", "pools"];
const SW_CONNECTION_KEYS = [
  "version", "local_addrs", "remote_addrs", "proposals", "dpd_delay",
  "dpd_action", "dpd_timeout", "keyingtries", "unique", "rekey_time",
  "reauth_time", "over_time", "rand_time", "local_port", "remote_port",
];
const SW_CONNECTION_BLOCKS = ["local", "remote", "children"];
const SW_AUTH_KEYS = [
  "round", "auth", "id", "eap_id", "certs", "cacerts", "pubkeys",
  "cert_policy", "ca_id", "aaa_id", "xauth_id",
];
const SW_CHILD_KEYS = [
  "local_ts", "remote_ts", "esp_proposals", "ah_proposals", "mode",
  "start_action", "dpd_action", "close_action", "life_time", "rekey_time",
];
const SW_SECRET_KEYS = [
  "id", "secret", "private", "token", "pin", "eap_id", "xauth_id", "rsa",
  "ecdsa", "ed25519", "pkcs12", "cert",
];
const SW_POOL_KEYS = [
  "addrs", "dns", "nbns", "dhcp", "netmask", "server", "subnet", "p_cscf",
  "split_include", "split_exclude",
];

function diag(code, line, message) {
  return { code, line, message };
}

function parserDiagnostics(model) {
  return model.diagnostics
    .filter((d) => d.status === "inconclusive" || d.status === "error" || d.status === "unsupported")
    .map((d) => ({ code: d.code, line: d.line, message: d.message }));
}

function refusal(format, status, code, message, diagnostics = []) {
  return {
    ok: false,
    status,
    format,
    content: null,
    changed: false,
    movementCount: 0,
    diagnostics: [...diagnostics, diag(code, 0, message)],
  };
}

function countMovement(before, after) {
  let moved = 0;
  const max = Math.max(before.length, after.length);
  for (let i = 0; i < max; i++) {
    if (before[i] !== after[i]) moved++;
  }
  return moved;
}

function finish(format, original, lines) {
  const content = lines.join("\n") + "\n";
  const normalizedOriginal = original.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const changed = content !== normalizedOriginal;
  return {
    ok: true,
    status: changed ? "reordered" : "unchanged",
    format,
    content,
    changed,
    movementCount: changed
      ? countMovement(normalizedOriginal.split("\n"), content.split("\n"))
      : 0,
    diagnostics: [],
  };
}

/* ----------------------------- WireGuard ----------------------------- */

function reorderWireGuard(original) {
  const model = parseWireGuard(original);
  if (model.status === "error") {
    return refusal("wireguard", "error", "PARSE_ERROR",
      "The input could not be parsed, so it was not reordered.", parserDiagnostics(model));
  }
  if (model.status === "inconclusive") {
    return refusal("wireguard", "inconclusive", "AMBIGUOUS_INPUT",
      "The input is ambiguous or malformed, so it was not reordered.", parserDiagnostics(model));
  }

  const clean = original.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const rawLines = clean.split("\n");
  const leading = [];
  const sections = [];
  let section = null;
  let pending = [];

  for (const raw of rawLines) {
    const trimmed = raw.trim();
    if (trimmed === "") continue;
    if (trimmed.startsWith("#") || trimmed.startsWith(";")) {
      pending.push(raw.replace(/\s+$/, ""));
      continue;
    }
    const header = /^\[([A-Za-z0-9_-]+)\]$/.exec(trimmed);
    if (header) {
      if (section === null) leading.push(...pending);
      else section.trailing.push(...pending);
      pending = [];
      section = { header: `[${header[1]}]`, entries: [], trailing: [] };
      sections.push(section);
      continue;
    }
    const eq = raw.indexOf("=");
    if (eq === -1 || section === null) {
      return refusal("wireguard", "inconclusive", "NORMALIZE_UNSUPPORTED_LAYOUT",
        "A line cannot be placed safely in the canonical order.", parserDiagnostics(model));
    }
    const key = raw.slice(0, eq).trim();
    section.entries.push({ key, lines: [...pending, raw.replace(/\s+$/, "")] });
    pending = [];
  }
  if (pending.length > 0) {
    if (section === null) leading.push(...pending);
    else section.trailing.push(...pending);
  }

  const sortEntries = (entries, order) => {
    const rank = (key) => {
      const i = order.indexOf(key);
      return i === -1 ? order.length : i;
    };
    return entries
      .map((entry, index) => ({ entry, index }))
      .sort((a, b) => rank(a.entry.key) - rank(b.entry.key) || a.index - b.index)
      .map((x) => x.entry);
  };

  const ordered = [
    ...sections.filter((s) => s.header === "[Interface]"),
    ...sections.filter((s) => s.header === "[Peer]"),
  ];
  const out = [];
  if (leading.length > 0) out.push(...leading);
  ordered.forEach((s, idx) => {
    if (out.length > 0) out.push("");
    out.push(s.header);
    const sorted = sortEntries(s.entries, s.header === "[Interface]" ? WG_INTERFACE_ORDER : WG_PEER_ORDER);
    for (const e of sorted) out.push(...e.lines);
    out.push(...s.trailing);
    if (idx === ordered.length - 1) { /* no-op */ }
  });
  return finish("wireguard", original, out);
}

/* ----------------------------- strongSwan ----------------------------- */

function scanBraces(line) {
  let open = 0;
  let close = 0;
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === "\\") { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === "#") break;
    if (ch === "{") open++;
    if (ch === "}") close++;
  }
  return { open, close };
}

function swRank(key, kind, context) {
  let list;
  if (context === "connection") list = kind === "block" ? SW_CONNECTION_BLOCKS : SW_CONNECTION_KEYS;
  else if (context === "auth") list = SW_AUTH_KEYS;
  else if (context === "child") list = SW_CHILD_KEYS;
  else if (context === "secret") list = SW_SECRET_KEYS;
  else if (context === "pool") list = SW_POOL_KEYS;
  else return 0;
  const i = list.indexOf(key);
  if (context === "connection" && kind === "block") {
    return i === -1 ? 900 : 500 + i;
  }
  return i === -1 ? (kind === "block" ? 800 : 700) : i;
}

function sortSwItems(items, context) {
  if (["top", "children", "secrets", "pools"].includes(context)) {
    // Named blocks keep their original relative order.
    if (context === "top") {
      return items
        .map((item, index) => ({ item, index }))
        .sort((a, b) => {
          const rank = (it) => {
            if (it.type === "block") {
              const i = SW_TOP_ORDER.indexOf(it.name);
              if (i !== -1) return i;
              if (/-defaults$/.test(it.name)) return 10;
              return 20;
            }
            return 30;
          };
          return rank(a.item) - rank(b.item) || a.index - b.index;
        })
        .map((x) => x.item);
    }
    return items;
  }
  return items
    .map((item, index) => ({ item, index }))
    .sort((a, b) => {
      const ra = swRank(a.item.key ?? a.item.name, a.item.type, context);
      const rb = swRank(b.item.key ?? b.item.name, b.item.type, context);
      return ra - rb || a.index - b.index;
    })
    .map((x) => x.item);
}

function childContextFor(parentContext, item) {
  if (parentContext === "top") {
    if (item.name === "connections" || /-defaults$/.test(item.name)) return "connection";
    if (item.name === "secrets") return "secrets";
    if (item.name === "pools") return "pools";
    return "top";
  }
  if (parentContext === "connection") {
    if (item.name === "local" || item.name === "remote") return "auth";
    if (item.name === "children") return "children";
    return "connection";
  }
  if (parentContext === "children") return "child";
  if (parentContext === "secrets") return "secret";
  if (parentContext === "pools") return "pool";
  return "other";
}

function parseSwLines(lines, index, context, format) {
  const items = [];
  const pending = [];
  let i = index;
  while (i < lines.length) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed === "") { i++; continue; }
    if (trimmed.startsWith("#")) {
      pending.push(raw.replace(/\s+$/, ""));
      i++;
      continue;
    }
    const braces = scanBraces(raw);
    if (trimmed.startsWith("}")) {
      if (braces.close !== 1 || braces.open !== 0 || !/^}\s*(#.*)?$/.test(trimmed)) {
        return { error: "Unsupported closing-brace layout." };
      }
      if (context === "top") return { error: "Stray closing brace." };
      return { items, close: raw.replace(/\s+$/, ""), trailing: pending, next: i + 1 };
    }
    if (braces.open > 0) {
      if (braces.open !== 1 || braces.close !== 0) {
        return { error: "Unsupported nested-brace layout on one line." };
      }
      const nameMatch = /^\s*([A-Za-z0-9_-]+)(\s*:\s*[^{}]+)?\s*\{/.exec(raw);
      if (!nameMatch) return { error: "Unsupported block header layout." };
      const item = { type: "block", name: nameMatch[1], lines: pending.splice(0), header: raw.replace(/\s+$/, "") };
      const inner = parseSwLines(lines, i + 1, childContextFor(context, item), format);
      if (inner.error) return inner;
      item.items = inner.items;
      item.close = inner.close;
      item.trailing = inner.trailing ?? [];
      items.push(item);
      i = inner.next;
      continue;
    }
    if (braces.close > 0) return { error: "Unsupported brace layout." };
    if (/^\s*include\b/.test(raw)) {
      items.push({ type: "include", lines: [...pending, raw.replace(/\s+$/, "")] });
      pending.length = 0;
      i++;
      continue;
    }
    const entry = /^\s*([A-Za-z0-9_.-]+)\s*=/.exec(raw);
    if (!entry) return { error: "Unsupported statement layout." };
    items.push({ type: "entry", key: entry[1], lines: [...pending, raw.replace(/\s+$/, "")] });
    pending.length = 0;
    i++;
  }
  if (context !== "top") return { error: "Unclosed block." };
  return { items, trailing: pending, next: i, close: null };
}

function renderSw(items, context, out, indentTop = true) {
  const ordered = sortSwItems(items, context);
  for (const item of ordered) {
    if (item.type === "entry" || item.type === "include") {
      out.push(...item.lines);
      continue;
    }
    out.push(...item.lines, item.header);
    renderSw(item.items, childContextFor(context, item), out, false);
    out.push(...(item.trailing ?? []), item.close);
  }
}

function reorderStrongSwan(original) {
  const model = parseStrongSwan(original);
  if (model.status === "error") {
    return refusal("strongswan", "error", "PARSE_ERROR",
      "The input could not be parsed, so it was not reordered.", parserDiagnostics(model));
  }
  if (model.status === "inconclusive") {
    return refusal("strongswan", "inconclusive", "AMBIGUOUS_INPUT",
      "The input is ambiguous or malformed, so it was not reordered.", parserDiagnostics(model));
  }
  if (model.includes.length > 0 || model.inheritance.length > 0) {
    return refusal("strongswan", "inconclusive", "UNRESOLVED_CONTENT",
      "The input contains includes or section inheritance. They are not resolved, so it was not reordered.",
      parserDiagnostics(model));
  }

  const clean = original.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const lines = clean.split("\n");
  const parsed = parseSwLines(lines, 0, "top", "strongswan");
  if (parsed.error) {
    return refusal("strongswan", "inconclusive", "NORMALIZE_UNSUPPORTED_LAYOUT",
      "The layout cannot be reordered safely.", parserDiagnostics(model));
  }

  const out = [];
  const ordered = sortSwItems(parsed.items, "top");
  ordered.forEach((item, idx) => {
    if (item.type === "entry" || item.type === "include") {
      out.push(...item.lines);
      return;
    }
    if (idx > 0 || out.length > 0) out.push("");
    out.push(...item.lines, item.header);
    renderSw(item.items, childContextFor("top", item), out);
    out.push(...(item.trailing ?? []), item.close);
  });
  if (parsed.trailing.length > 0) out.push(...parsed.trailing);
  return finish("strongswan", original, out);
}

export function reorderConfig(input, options = {}) {
  const content = typeof input === "string" ? input : (input?.content ?? "");
  const filename = typeof input === "object" && input?.filename ? String(input.filename) : "";
  if (typeof content !== "string" || content.length === 0) {
    return refusal(null, "error", "EMPTY_INPUT", "The input is empty.");
  }
  const format = options.format ?? detectFormat(content, filename);
  if (format === "wireguard") return reorderWireGuard(content);
  if (format === "strongswan") return reorderStrongSwan(content);
  return refusal(null, "unsupported", "UNSUPPORTED_FORMAT",
    "No supported VPN format was recognized. The input was not reordered.");
}
