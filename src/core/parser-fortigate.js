import { FORMATS } from "./version.js";
import { redactFreeText } from "./redact.js";

const MAX_BYTES = 64 * 1024;
const MAX_LINES = 2000;
const MAX_DEPTH = 8;
const MAX_PHASE1 = 64;
const MAX_PHASE2 = 64;

const PHASE1_CONFIG = new Set(["vpn ipsec phase1-interface", "vpn ipsec phase1"]);
const PHASE2_CONFIG = new Set(["vpn ipsec phase2-interface", "vpn ipsec phase2"]);

const PHASE1_KEYS = new Set([
  "type", "interface", "ike-version", "proposal", "dhgrp", "psksecret", "peertype",
  "remote-gw", "remote-gw6", "local-gw", "local-gw6", "authmethod", "nattraversal",
  "dpd", "keylife", "rekey", "comments", "name", "auto-negotiate", "add-route",
  "net-device", "mode-cfg", "wizard-type", "exchange-interface-ip", "ip-version",
  "localid", "remoteid", "certificate", "ppk", "suite-b", "auto-asic-offload",
  "fragmentation", "replay-window-size", "keepalive", "udp-encap", "encap", "vdom",
  "dns-server", "assign-ip", "dns-suffix", "split-tunnel", "save-password", "fec",
  "priority", "match-across-vdom", "add-gw-route", "wizard-type", "monitor",
  "accept-count", "unencrypted-allow", "mgmt-vdom", "publish-route", "routing-table",
]);
const PHASE2_KEYS = new Set([
  "phase1name", "proposal", "pfs", "dhgrp", "replay-window-size", "keepalive",
  "auto-negotiate", "keylife", "src-subnet", "dst-subnet", "src-addr-type",
  "dst-addr-type", "src-port", "dst-port", "protocol", "encapsulation", "comments",
  "name", "auto-asic-offload", "net-device", "anti-replay", "diffservcode",
  "diffservcode-forward", "diffservcode-rev", "limit-inbound", "inbound-dscp-copy",
  "outbound-dscp-copy", "fragmentation", "use-nat", "nat-netmask", "nat-ip",
  "nat-type", "ippool", "priority", "dpd", "inbound", "outbound", "mip",
  "src-gw", "dst-gw", "src-gw6", "dst-gw6", "interface", "cross-vdom",
]);
const SINGLETON = new Set([
  "ike-version", "proposal", "dhgrp", "psksecret", "pfs", "phase1name", "interface",
]);

function diag(diagnostics, code, status, severity, message, line) {
  diagnostics.push({ code, status, severity, message, line });
}

function unquote(value) {
  const v = value.trim();
  if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
    return v.slice(1, -1).replace(/\\"/g, '"');
  }
  return v;
}

export function parseFortiGate(text) {
  const format = FORMATS.fortigate;
  const diagnostics = [];
  const unsupported = [];
  const result = {
    format: format.id,
    parserVersion: format.parserVersion,
    status: "ok",
    diagnostics,
    unsupported,
    phase1: [],
    phase2: [],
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

  const stack = [];
  let edit = null;
  let sawIpsec = false;

  const finishEdit = (lineNo) => {
    if (!edit) return true;
    if (!edit.complete) {
      diag(diagnostics, "UNCLOSED_EDIT", "inconclusive", "high",
        `Edit block \"${redactFreeText(edit.name)}\" has no matching next.`, edit.line);
      return false;
    }
    if (edit.kind === "ignored") return true;
    if (edit.kind === "phase1") {
      if (result.phase1.length >= MAX_PHASE1) {
        diag(diagnostics, "TOO_MANY_ENTRIES", "error", "high", "Too many phase1 entries.", lineNo);
        result.status = "error";
        return false;
      }
      result.phase1.push(edit.item);
    } else {
      if (result.phase2.length >= MAX_PHASE2) {
        diag(diagnostics, "TOO_MANY_ENTRIES", "error", "high", "Too many phase2 entries.", lineNo);
        result.status = "error";
        return false;
      }
      result.phase2.push(edit.item);
    }
    return true;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    const configMatch = /^config\s+(.+?)\s*$/.exec(trimmed);
    if (configMatch) {
      stack.push(configMatch[1].replace(/\s+/g, " "));
      if (stack.length > MAX_DEPTH) {
        return fail("TOO_DEEP", "error", "high", `Nesting exceeds the depth limit of ${MAX_DEPTH}.`);
      }
      const path = stack[stack.length - 1];
      if (PHASE1_CONFIG.has(path) || PHASE2_CONFIG.has(path)) sawIpsec = true;
      continue;
    }
    if (/^end\s*$/.test(trimmed)) {
      if (edit) {
        diag(diagnostics, "UNCLOSED_EDIT", "inconclusive", "high",
          `Edit block \"${redactFreeText(edit.name)}\" is not closed before end.`, edit.line);
        edit = null;
      }
      if (stack.length === 0) {
        diag(diagnostics, "STRAY_END", "inconclusive", "high", "An end statement has no matching config block.", lineNo);
        continue;
      }
      stack.pop();
      continue;
    }

    const currentConfig = stack[stack.length - 1] ?? "";
    const kind = PHASE1_CONFIG.has(currentConfig) ? "phase1" : PHASE2_CONFIG.has(currentConfig) ? "phase2" : null;

    const editMatch = /^edit\s+(.+?)\s*$/.exec(trimmed);
    if (editMatch) {
      if (edit) {
        diag(diagnostics, "UNCLOSED_EDIT", "inconclusive", "high",
          `Edit block \"${redactFreeText(edit.name)}\" is not closed before the next edit.`, edit.line);
        edit = null;
      }
      const name = unquote(editMatch[1]);
      if (kind) {
        if (name.length === 0 || name.length > 80) {
          diag(diagnostics, "INVALID_VALUE", "inconclusive", "medium", "Edit name is empty or too long.", lineNo);
        }
        edit = {
          kind,
          name,
          line: lineNo,
          complete: true,
          item: kind === "phase1"
            ? { name, line: lineNo, ikeVersion: null, proposal: null, dhgrp: null, psksecret: null, seen: new Map() }
            : { name, line: lineNo, phase1Name: null, proposal: null, pfs: null, dhgrp: null, seen: new Map() },
        };
      } else {
        edit = { kind: "ignored", name, line: lineNo, complete: true };
      }
      continue;
    }

    if (/^next\s*$/.test(trimmed)) {
      if (!edit) {
        diag(diagnostics, "STRAY_NEXT", "inconclusive", "high", "A next statement has no matching edit block.", lineNo);
        continue;
      }
      if (!finishEdit(lineNo)) break;
      edit = null;
      continue;
    }

    if (!kind) {
      // Other FortiGate sections are not evaluated. They are skipped until end.
      continue;
    }
    if (!edit || edit.kind !== kind) {
      diag(diagnostics, "STATEMENT_OUTSIDE_EDIT", "inconclusive", "high",
        "A statement appears outside an edit block in an IPsec section.", lineNo);
      continue;
    }

    const setMatch = /^set\s+([A-Za-z0-9_-]+)\s*(.*)$/.exec(trimmed);
    const unsetMatch = /^unset\s+([A-Za-z0-9_-]+)\s*$/.exec(trimmed);
    if (!setMatch && !unsetMatch) {
      diag(diagnostics, "MALFORMED_LINE", "inconclusive", "high",
        `Unsupported line in an IPsec edit block: \"${redactFreeText(trimmed.slice(0, 80))}\".`, lineNo);
      continue;
    }
    const key = setMatch ? setMatch[1] : unsetMatch[1];
    const value = setMatch ? unquote(setMatch[2]) : "";
    const allowed = kind === "phase1" ? PHASE1_KEYS : PHASE2_KEYS;
    if (!allowed.has(key)) {
      unsupported.push({ line: lineNo, section: kind, key });
      continue;
    }
    if (setMatch && value === "") {
      diag(diagnostics, "EMPTY_VALUE", "inconclusive", "medium", `Directive ${key} has no value.`, lineNo);
      continue;
    }
    if (SINGLETON.has(key)) {
      if (edit.item.seen.has(key)) {
        diag(diagnostics, "DUPLICATE_KEY", "inconclusive", "high",
          `Directive ${key} appears more than once in ${kind} \"${redactFreeText(edit.name)}\".`, lineNo);
      } else {
        edit.item.seen.set(key, lineNo);
      }
    }
    const field = { line: lineNo };
    if (kind === "phase1") {
      if (key === "ike-version") {
        if (!["1", "2"].includes(value)) {
          diag(diagnostics, "INVALID_VALUE", "inconclusive", "medium", "ike-version is not 1 or 2.", lineNo);
        }
        edit.item.ikeVersion = { ...field, value };
      } else if (key === "proposal") edit.item.proposal = { ...field, value };
      else if (key === "dhgrp") edit.item.dhgrp = { ...field, value };
      else if (key === "psksecret") edit.item.psksecret = { line: lineNo };
    } else {
      if (key === "phase1name") edit.item.phase1Name = { ...field, value };
      else if (key === "proposal") edit.item.proposal = { ...field, value };
      else if (key === "pfs") edit.item.pfs = { ...field, value: value.toLowerCase() };
      else if (key === "dhgrp") edit.item.dhgrp = { ...field, value };
    }
  }

  if (edit) {
    diag(diagnostics, "UNCLOSED_EDIT", "inconclusive", "high",
      `Edit block \"${redactFreeText(edit.name)}\" is not closed before the end of the input.`, edit.line);
    edit = null;
  }
  if (stack.length !== 0) {
    diag(diagnostics, "UNCLOSED_CONFIG", "error", "high",
      "A config block is not closed before the end of the input.", 0);
    result.status = "error";
    return result;
  }
  if (!sawIpsec || (result.phase1.length === 0 && result.phase2.length === 0)) {
    diag(diagnostics, "NO_IPSEC_SECTION", "error", "high",
      "No IPsec phase1 or phase2 entry was found.", 0);
    result.status = "error";
    return result;
  }
  if (diagnostics.some((d) => d.status === "error")) result.status = "error";
  else if (diagnostics.some((d) => d.status === "inconclusive")) result.status = "inconclusive";
  for (const item of [...result.phase1, ...result.phase2]) delete item.seen;
  return result;
}

export const __parser = { PHASE1_KEYS, PHASE2_KEYS };
