import { FORMATS } from "./version.js";
import { redactFreeText } from "./redact.js";

const MAX_BYTES = 64 * 1024;
const MAX_LINES = 2000;
const MAX_DEPTH = 8;
const MAX_CONNECTIONS = 64;
const MAX_CHILDREN = 64;
const MAX_SECRETS = 64;
const MAX_POOLS = 64;

const TOP_SECTIONS = new Set(["connections", "secrets", "pools"]);

const CONNECTION_KEYS = new Set([
  "version", "local_addrs", "remote_addrs", "local_port", "remote_port", "dscp",
  "mark_in", "mark_out", "encap", "mobike", "frag", "force_encap", "childless",
  "remote_keepalive", "local_keepalive", "rekey_time", "reauth_time", "over_time",
  "rand_time", "pools", "mediation", "mediated_by", "mediation_peer", "vips",
  "send_cert", "send_certreq", "dpd_delay", "dpd_timeout", "dpd_action",
  "keyingtries", "unique", "ppk_id", "ppk_required", "initial_contact",
  "aggressive", "proposals", "if_id_in", "if_id_out", "tfc_padding",
  "replay_window",
]);
const AUTH_KEYS = new Set([
  "round", "auth", "id", "eap_id", "certs", "cacerts", "pubkeys", "groups",
  "cert_policy", "ca_id", "aaa_id", "xauth_id",
]);
const CHILD_KEYS = new Set([
  "mode", "ah_proposals", "esp_proposals", "sha256_96", "local_ts", "remote_ts",
  "life_time", "rekey_time", "rekey_bytes", "rekey_packets", "life_bytes",
  "life_packets", "rand_time", "rand_bytes", "rand_packets", "start_action",
  "dpd_action", "close_action", "ipcomp", "inactivity", "reqid", "mark_in",
  "mark_out", "set_mark_in", "set_mark_out", "if_id_in", "if_id_out", "copy_df",
  "copy_ecn", "tfc_padding", "replay_window", "hw_offload", "policies",
  "policies_fwd_out",
]);
const POOL_KEYS = new Set([
  "addrs", "dns", "nbns", "dhcp", "netmask", "server", "subnet", "p_cscf",
  "split_include", "split_exclude",
]);
const SECRET_KEYS = new Set([
  "secret", "private", "token", "pin", "eap_id", "xauth_id", "rsa", "ecdsa",
  "ed25519", "pkcs12", "cert",
]);
const SINGLETON = new Set([
  "version", "proposals", "local_addrs", "remote_addrs", "aggressive",
  "auth", "id", "secret", "private", "esp_proposals", "ah_proposals",
  "local_ts", "remote_ts", "addrs", "dns",
]);

export const WEAK_ALGORITHMS = new Set([
  "des", "null", "md5", "md5_128", "sha1", "sha", "sha1_160", "3des",
  "blowfish", "blowfish128", "blowfish192", "blowfish256", "cast128", "rc4",
  "modp768", "modp1024", "modp1024s160", "modp1536", "modp2048s224", "ecp192",
]);

export const DH_GROUPS = new Set([
  "modp768", "modp1024", "modp1024s160", "modp1536", "modp2048", "modp2048s224",
  "modp2048s256", "modp3072", "modp4096", "modp6144", "modp8192", "ecp192",
  "ecp224", "ecp256", "ecp384", "ecp521", "curve25519", "curve448", "x25519",
  "x448",
]);

// Splits a proposal value into proposals and strips strongSwan keyword prefixes.
export function parseProposals(value) {
  const proposals = [];
  for (const raw of String(value).split(",")) {
    const p = raw.trim();
    if (!p) continue;
    const tokens = p.split("-").map((t) => t.trim().toLowerCase()).filter(Boolean)
      .map((t) => t.replace(/^ke[1-7]_/, "").replace(/[!]+$/, ""));
    proposals.push(tokens);
  }
  return proposals;
}

function isDelimiter(ch) {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n" || ch === "{" ||
    ch === "}" || ch === "=" || ch === "#" || ch === '"' || ch === "'";
}

// Tokenizes strongswan.conf-style syntax. Newlines are kept as eol tokens.
function tokenize(text) {
  const tokens = [];
  let i = 0;
  let line = 1;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\n") { tokens.push({ type: "eol", line }); line++; i++; continue; }
    if (ch === " " || ch === "\t" || ch === "\r") { i++; continue; }
    if (ch === "#") { while (i < text.length && text[i] !== "\n") i++; continue; }
    if (ch === "{" || ch === "}" || ch === "=") { tokens.push({ type: ch, line }); i++; continue; }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const startLine = line;
      let value = "";
      let closed = false;
      i++;
      while (i < text.length) {
        const c = text[i];
        if (c === "\\" && i + 1 < text.length) {
          const n = text[i + 1];
          if (n === "\n") { line++; i += 2; continue; }
          value += n === "n" ? "\n" : n === "t" ? "\t" : n;
          i += 2;
          continue;
        }
        if (c === quote) { closed = true; i++; break; }
        if (c === "\n") break;
        value += c;
        i++;
      }
      tokens.push({ type: closed ? "string" : "string_error", value, line: startLine });
      continue;
    }
    let value = "";
    while (i < text.length && !isDelimiter(text[i])) { value += text[i]; i++; }
    if (value.length > 0) tokens.push({ type: "word", value, line });
  }
  return tokens;
}

function diag(diagnostics, code, status, severity, message, line) {
  diagnostics.push({ code, status, severity, message, line });
}

function parseItems(tokens, state, diagnostics, depth, stopOnBrace) {
  const items = [];
  while (state.i < tokens.length) {
    const tok = tokens[state.i];
    if (tok.type === "eol") { state.i++; continue; }
    if (tok.type === "}") {
      state.i++;
      if (stopOnBrace) return items;
      diag(diagnostics, "STRAY_BRACE", "error", "high",
        "A closing brace appears without a matching opening brace.", tok.line);
      continue;
    }
    if (tok.type === "{" || tok.type === "=") {
      diag(diagnostics, "MALFORMED_LINE", "inconclusive", "high",
        `Unexpected "${tok.type}" at start of statement.`, tok.line);
      while (state.i < tokens.length && tokens[state.i].type !== "eol") state.i++;
      continue;
    }
    if (tok.type === "string_error") {
      diag(diagnostics, "UNTERMINATED_QUOTE", "error", "high",
        "A quoted string is not closed before the end of the line.", tok.line);
      while (state.i < tokens.length && tokens[state.i].type !== "eol") state.i++;
      continue;
    }

    const name = tok.value;
    const line = tok.line;
    state.i++;

    if (name === "include") {
      const rest = [];
      while (state.i < tokens.length && tokens[state.i].type !== "eol") {
        const t = tokens[state.i];
        if (t.type === "{" || t.type === "}") break;
        if (t.type === "word" || t.type === "string") rest.push(t.value);
        state.i++;
      }
      if (rest.length === 0) {
        diag(diagnostics, "EMPTY_VALUE", "inconclusive", "medium",
          "The include directive has no target.", line);
      }
      items.push({ kind: "include", line });
      continue;
    }

    // "Key = Value" statement.
    const next = tokens[state.i];
    if (next && next.type === "=") {
      state.i++;
      const valueTokens = [];
      while (state.i < tokens.length) {
        const t = tokens[state.i];
        if (t.type === "eol" || t.type === "{" || t.type === "}") break;
        if (t.type === "string_error") {
          diag(diagnostics, "UNTERMINATED_QUOTE", "error", "high",
            "A quoted string is not closed before the end of the line.", t.line);
          state.i++;
          continue;
        }
        if (t.type === "word" || t.type === "string" || t.type === "=") {
          valueTokens.push(t.value);
        }
        state.i++;
      }
      if (valueTokens.length === 0) {
        diag(diagnostics, "EMPTY_VALUE", "inconclusive", "medium",
          `Directive ${redactFreeText(name)} has no value.`, line);
        items.push({ kind: "entry", key: name, value: "", line });
        continue;
      }
      items.push({ kind: "entry", key: name, value: valueTokens.join(" "), line });
      continue;
    }

    // Block header: "name {", or "name : refs {". Newlines before "{" are allowed.
    const headerTokens = [];
    let j = state.i;
    while (j < tokens.length && tokens[j].type !== "eol" && tokens[j].type !== "{" &&
           tokens[j].type !== "}" && tokens[j].type !== "=" && tokens[j].type !== "string_error") {
      if (tokens[j].type === "word" || tokens[j].type === "string") headerTokens.push(tokens[j].value);
      j++;
    }
    let k = j;
    while (k < tokens.length && tokens[k].type === "eol") k++;
    if (k < tokens.length && tokens[k].type === "{") {
      state.i = k + 1;
      if (depth + 1 > MAX_DEPTH) {
        diag(diagnostics, "TOO_DEEP", "error", "high",
          `Block nesting exceeds the depth limit of ${MAX_DEPTH}.`, line);
        state.i = tokens.length;
        return items;
      }
      const refs = headerTokens.length > 0 && (headerTokens[0] === ":" || headerTokens[0].startsWith(":"))
        ? headerTokens.join(" ").replace(/^:\s*/, "").split(",").map((s) => s.trim()).filter(Boolean)
        : null;
      if (refs === null && headerTokens.length > 0) {
        diag(diagnostics, "MALFORMED_HEADER", "inconclusive", "high",
          "Block header contains unexpected tokens before \"{\".", line);
      }
      const items2 = parseItems(tokens, state, diagnostics, depth + 1, true);
      items.push({ kind: "block", name, line, refs, items: items2 });
      continue;
    }

    diag(diagnostics, "MALFORMED_LINE", "inconclusive", "high",
      `Statement "${redactFreeText(String(name).slice(0, 40))}" is not a "Key = Value" pair, an include or a block.`, line);
    while (state.i < tokens.length && tokens[state.i].type !== "eol") state.i++;
  }
  if (stopOnBrace && state.i >= tokens.length) {
    diag(diagnostics, "UNCLOSED_BLOCK", "error", "high",
      "A block is not closed before the end of the input.", tokens[tokens.length - 1]?.line ?? 0);
  }
  return items;
}

function entriesOf(block) {
  return block.items.filter((it) => it.kind === "entry");
}
function blocksOf(block) {
  return block.items.filter((it) => it.kind === "block");
}
function includesOf(block) {
  return block.items.filter((it) => it.kind === "include");
}
function findEntry(block, key) {
  return entriesOf(block).find((e) => e.key === key) ?? null;
}

function checkDuplicates(block, context, diagnostics) {
  const seen = new Map();
  for (const e of entriesOf(block)) {
    if (!SINGLETON.has(e.key)) continue;
    if (seen.has(e.key)) {
      diag(diagnostics, "DUPLICATE_KEY", "inconclusive", "high",
        `Directive ${e.key} appears more than once in ${context}. The effective value is ambiguous.`, e.line);
    } else {
      seen.set(e.key, e.line);
    }
  }
}

function noteInclude(block, context, state) {
  for (const inc of includesOf(block)) {
    state.includes.push({ line: inc.line, context });
    diag(state.diagnostics, "INCLUDE_NOT_RESOLVED", "unsupported", "low",
      `An include directive in ${context} was not resolved. Included content was not evaluated.`, inc.line);
  }
}

function noteInheritance(block, context, state) {
  if (block.refs && block.refs.length > 0) {
    state.inheritance.push({ line: block.line, context });
    diag(state.diagnostics, "INHERITANCE_UNRESOLVED", "inconclusive", "high",
      `Block ${context} inherits from another section. Inherited values were not resolved.`, block.line);
  }
}

function checkUnknownEntries(block, allowed, context, state) {
  for (const e of entriesOf(block)) {
    if (allowed.has(e.key)) continue;
    if (context.prefix === "pools" && /^\d+$/.test(e.key)) continue;
    if (context.prefix === "secrets" && /^id-.+$/.test(e.key)) continue;
    state.unsupported.push({ line: e.line, context: context.context, key: e.key });
    diag(state.diagnostics, "UNKNOWN_KEY", "unsupported", "low",
      `Unsupported setting ${e.key} in ${context.context}. It was not evaluated.`, e.line);
  }
}

export function parseStrongSwan(text) {
  const format = FORMATS.strongswan;
  const diagnostics = [];
  const unsupported = [];
  const includes = [];
  const inheritance = [];
  const result = {
    format: format.id,
    parserVersion: format.parserVersion,
    status: "ok",
    diagnostics,
    unsupported,
    includes,
    inheritance,
    connections: [],
    secrets: [],
    pools: [],
    templates: [],
    lineCount: 0,
  };

  const fail = (code, status, severity, message) => {
    diag(diagnostics, code, status, severity, message, 0);
    result.status = "error";
    return result;
  };

  if (typeof text !== "string" || text.length === 0) {
    return fail("EMPTY_INPUT", "error", "high", "The input is empty.");
  }
  if (new TextEncoder().encode(text).length > MAX_BYTES) {
    return fail("TOO_LARGE", "error", "high", `The input exceeds the ${MAX_BYTES} byte limit.`);
  }
  if (text.includes("\uFFFD")) {
    return fail("ENCODING_INVALID", "error", "high", "The input contains invalid UTF-8 sequences.");
  }
  const clean = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const lines = clean.split("\n");
  if (lines.length > MAX_LINES) {
    return fail("TOO_MANY_LINES", "error", "high", `The input exceeds the ${MAX_LINES} line limit.`);
  }
  result.lineCount = lines.length;

  const tokens = tokenize(clean);
  const state = { i: 0, diagnostics, unsupported, includes, inheritance };
  const top = parseItems(tokens, state, diagnostics, 0, false);

  if (diagnostics.some((d) => d.status === "error")) {
    result.status = "error";
    return result;
  }

  const topBlocks = top.filter((it) => it.kind === "block");
  const topEntries = top.filter((it) => it.kind === "entry");
  for (const e of topEntries) {
    unsupported.push({ line: e.line, context: "top-level", key: e.key });
    diag(diagnostics, "UNKNOWN_KEY", "unsupported", "low",
      `Unsupported top-level statement ${e.key}. It was not evaluated.`, e.line);
  }
  for (const it of top.filter((x) => x.kind === "include")) {
    includes.push({ line: it.line, context: "top-level" });
    diag(diagnostics, "INCLUDE_NOT_RESOLVED", "unsupported", "low",
      "A top-level include directive was not resolved. Included content was not evaluated.", it.line);
  }
  const topNames = new Set();
  for (const b of topBlocks) {
    if (!TOP_SECTIONS.has(b.name) && !/-defaults$/.test(b.name)) {
      unsupported.push({ line: b.line, context: "top-level", key: b.name });
      diag(diagnostics, "UNKNOWN_SECTION", "unsupported", "low",
        `Unsupported top-level section ${redactFreeText(b.name)}. It was not evaluated.`, b.line);
      continue;
    }
    if (TOP_SECTIONS.has(b.name)) {
      if (topNames.has(b.name)) {
        diag(diagnostics, "DUPLICATE_SECTION", "inconclusive", "high",
          `Section ${b.name} appears more than once. Settings are ambiguous.`, b.line);
      }
      topNames.add(b.name);
    }
    noteInheritance(b, b.name, state);
    noteInclude(b, b.name, state);
  }

  const connectionSections = topBlocks.filter((b) => b.name === "connections");
  for (const section of connectionSections) {
    for (const conn of blocksOf(section)) {
      if (result.connections.length >= MAX_CONNECTIONS) {
        return fail("TOO_MANY_CONNECTIONS", "error", "high",
          `The input exceeds the ${MAX_CONNECTIONS} connection limit.`);
      }
      noteInheritance(conn, `connections.${conn.name}`, state);
      noteInclude(conn, `connections.${conn.name}`, state);
      checkDuplicates(conn, `connections.${conn.name}`, diagnostics);
      checkUnknownEntries(conn, CONNECTION_KEYS, { context: `connections.${conn.name}`, prefix: "connections" }, state);

      const versionEntry = findEntry(conn, "version");
      let version = null;
      if (versionEntry) {
        if (["0", "1", "2"].includes(versionEntry.value.trim())) {
          version = versionEntry.value.trim();
        } else {
          diag(diagnostics, "INVALID_VALUE", "inconclusive", "medium",
            "version is not 0, 1 or 2.", versionEntry.line);
        }
      }
      const aggressiveEntry = findEntry(conn, "aggressive");
      const aggressive = aggressiveEntry ? aggressiveEntry.value.trim().toLowerCase() === "yes" : false;

      const proposalsEntry = findEntry(conn, "proposals");
      const localBlocks = blocksOf(conn).filter((b) => b.name === "local");
      const remoteBlocks = blocksOf(conn).filter((b) => b.name === "remote");
      const childrenBlock = blocksOf(conn).find((b) => b.name === "children") ?? null;
      for (const b of blocksOf(conn)) {
        if (!["local", "remote", "children"].includes(b.name)) {
          unsupported.push({ line: b.line, context: `connections.${conn.name}`, key: `${b.name}{}` });
          diag(diagnostics, "UNKNOWN_BLOCK", "unsupported", "low",
            `Unsupported sub-block ${redactFreeText(b.name)} in connection. It was not evaluated.`, b.line);
        }
      }

      const readAuthBlocks = (blocks, side) => blocks.map((b) => {
        noteInheritance(b, `connections.${conn.name}.${side}`, state);
        noteInclude(b, `connections.${conn.name}.${side}`, state);
        checkDuplicates(b, `connections.${conn.name}.${side}`, diagnostics);
        checkUnknownEntries(b, AUTH_KEYS, { context: `connections.${conn.name}.${side}`, prefix: "auth" }, state);
        const authEntry = findEntry(b, "auth");
        const auth = authEntry
          ? authEntry.value.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
          : [];
        return { line: b.line, auth, authLine: authEntry?.line ?? b.line };
      });

      const children = [];
      if (childrenBlock) {
        noteInclude(childrenBlock, `connections.${conn.name}.children`, state);
        for (const child of blocksOf(childrenBlock)) {
          if (children.length >= MAX_CHILDREN) {
            return fail("TOO_MANY_CHILDREN", "error", "high",
              `The input exceeds the ${MAX_CHILDREN} children limit per connection.`);
          }
          noteInheritance(child, `connections.${conn.name}.children.${child.name}`, state);
          noteInclude(child, `connections.${conn.name}.children.${child.name}`, state);
          checkDuplicates(child, `connections.${conn.name}.children.${child.name}`, diagnostics);
          checkUnknownEntries(child, CHILD_KEYS,
            { context: `connections.${conn.name}.children.${child.name}`, prefix: "children" }, state);
          const esp = findEntry(child, "esp_proposals");
          const ah = findEntry(child, "ah_proposals");
          children.push({
            name: child.name,
            line: child.line,
            espProposals: esp ? { line: esp.line, proposals: parseProposals(esp.value) } : null,
            ahProposals: ah ? { line: ah.line, proposals: parseProposals(ah.value) } : null,
            localTsPresent: Boolean(findEntry(child, "local_ts")),
            remoteTsPresent: Boolean(findEntry(child, "remote_ts")),
          });
        }
      }

      result.connections.push({
        name: conn.name,
        line: conn.line,
        version: version ? { value: version, line: versionEntry.line } : null,
        aggressive: aggressive ? { line: aggressiveEntry.line } : null,
        proposals: proposalsEntry
          ? { line: proposalsEntry.line, proposals: parseProposals(proposalsEntry.value) }
          : null,
        local: readAuthBlocks(localBlocks, "local"),
        remote: readAuthBlocks(remoteBlocks, "remote"),
        children,
      });
    }
  }

  const secretSections = topBlocks.filter((b) => b.name === "secrets");
  for (const section of secretSections) {
    for (const sec of blocksOf(section)) {
      if (result.secrets.length >= MAX_SECRETS) {
        return fail("TOO_MANY_SECRETS", "error", "high",
          `The input exceeds the ${MAX_SECRETS} secret limit.`);
      }
      noteInheritance(sec, `secrets.${sec.name}`, state);
      noteInclude(sec, `secrets.${sec.name}`, state);
      checkDuplicates(sec, `secrets.${sec.name}`, diagnostics);
      checkUnknownEntries(sec, SECRET_KEYS, { context: `secrets.${sec.name}`, prefix: "secrets" }, state);
      const secretEntry = findEntry(sec, "secret");
      const privateEntry = findEntry(sec, "private");
      const idEntries = entriesOf(sec).filter((e) => e.key === "id" || /^id-.+$/.test(e.key));
      result.secrets.push({
        name: sec.name,
        line: sec.line,
        idCount: idEntries.length,
        inlineSecret: secretEntry ? { line: secretEntry.line } : null,
        fileSecretPresent: Boolean(privateEntry),
      });
    }
  }

  const poolSections = topBlocks.filter((b) => b.name === "pools");
  for (const section of poolSections) {
    for (const pool of blocksOf(section)) {
      if (result.pools.length >= MAX_POOLS) {
        return fail("TOO_MANY_POOLS", "error", "high",
          `The input exceeds the ${MAX_POOLS} pool limit.`);
      }
      noteInheritance(pool, `pools.${pool.name}`, state);
      noteInclude(pool, `pools.${pool.name}`, state);
      checkDuplicates(pool, `pools.${pool.name}`, diagnostics);
      checkUnknownEntries(pool, POOL_KEYS, { context: `pools.${pool.name}`, prefix: "pools" }, state);
      result.pools.push({
        name: pool.name,
        line: pool.line,
        addrsPresent: Boolean(findEntry(pool, "addrs")),
        dnsPresent: Boolean(findEntry(pool, "dns")),
      });
    }
  }

  const templates = topBlocks.filter((b) => /-defaults$/.test(b.name));
  result.templates = templates.map((b) => ({ name: b.name, line: b.line }));

  if (result.connections.length === 0 && result.secrets.length === 0 && result.pools.length === 0 &&
      templates.length === 0) {
    diag(diagnostics, "NO_SUPPORTED_SECTION", "error", "high",
      "No connections, secrets or pools section was found.", 0);
    result.status = "error";
    return result;
  }

  // Duplicate names inside a section are ambiguous.
  for (const [label, list] of [["connections", result.connections], ["secrets", result.secrets], ["pools", result.pools]]) {
    const seen = new Set();
    for (const item of list) {
      if (seen.has(item.name)) {
        diag(diagnostics, "DUPLICATE_NAME", "inconclusive", "high",
          `The ${label} section defines "${redactFreeText(item.name)}" more than once.`, item.line);
      }
      seen.add(item.name);
    }
  }

  if (diagnostics.some((d) => d.status === "error")) result.status = "error";
  else if (diagnostics.some((d) => d.status === "inconclusive")) result.status = "inconclusive";
  return result;
}

export const __parser = { tokenize, WEAK_ALGORITHMS_REF: WEAK_ALGORITHMS, DH_GROUPS };
