import { FORMATS } from "./version.js";
import { redactDirectiveLine, redactFreeText } from "./redact.js";

const MAX_BYTES = 64 * 1024;
const MAX_LINES = 2000;
const MAX_PEERS = 64;
const MAX_ALLOWED_IPS_LINES = 32;

const SECTIONS = new Set(["Interface", "Peer"]);
const INTERFACE_KEYS = new Set([
  "PrivateKey", "Address", "DNS", "ListenPort", "MTU", "Table", "FwMark",
  "SaveConfig", "PreUp", "PostUp", "PreDown", "PostDown",
]);
const PEER_KEYS = new Set([
  "PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive",
]);
const SINGLETON_INTERFACE = new Set([
  "PrivateKey", "ListenPort", "MTU", "Table", "FwMark", "SaveConfig",
]);
const SINGLETON_PEER = new Set(["PublicKey", "PresharedKey", "Endpoint", "PersistentKeepalive"]);

// A WireGuard key is 32 bytes in standard base64: 43 base64 chars plus "=".
function isValidWgKey(value) {
  return /^[A-Za-z0-9+/]{43}=$/.test(value);
}

function isCidr(token) {
  const m = /^([0-9a-fA-F:.]+)\/(\d{1,3})$/.exec(token);
  if (!m) return false;
  const prefix = Number(m[2]);
  if (m[1].includes(":")) return prefix <= 128;
  if (prefix > 32) return false;
  const parts = m[1].split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function parseCidrList(value) {
  const tokens = value.split(",").map((t) => t.trim()).filter(Boolean);
  return { tokens, allValid: tokens.length > 0 && tokens.every(isCidr) };
}

export function parseWireGuard(text) {
  const format = FORMATS.wireguard;
  const diagnostics = [];
  const unsupported = [];
  const duplicateDirectives = [];
  const hooks = { present: false, keys: [] };

  const result = {
    format: format.id,
    parserVersion: format.parserVersion,
    status: "ok",
    diagnostics,
    unsupported,
    duplicateDirectives,
    interface: {
      present: false,
      privateKey: { present: false, valid: false },
      address: { present: false, count: 0 },
      dns: { present: false, count: 0 },
      listenPort: { present: false, valid: false },
    },
    peers: [],
    hooks,
    lineCount: 0,
  };

  const diag = (code, status, severity, message, line) =>
    diagnostics.push({ code, status, severity, message, line });

  if (typeof text !== "string" || text.length === 0) {
    diag("EMPTY_INPUT", "error", "high", "The input is empty.", 0);
    result.status = "error";
    return result;
  }
  if (new TextEncoder().encode(text).length > MAX_BYTES) {
    diag("TOO_LARGE", "error", "high", `The input exceeds the ${MAX_BYTES} byte limit.`, 0);
    result.status = "error";
    return result;
  }
  if (text.includes("\uFFFD")) {
    diag("ENCODING_INVALID", "error", "high", "The input contains invalid UTF-8 sequences.", 0);
    result.status = "error";
    return result;
  }

  const clean = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const rawLines = clean.split("\n");
  if (rawLines.length > MAX_LINES) {
    diag("TOO_MANY_LINES", "error", "high", `The input exceeds the ${MAX_LINES} line limit.`, 0);
    result.status = "error";
    return result;
  }
  result.lineCount = rawLines.length;

  let section = null; // { name, peerIndex, seen: Map<key, line> }
  let sawAnySection = false;
  let sawDirective = false;

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const raw = rawLines[i];
    const trimmed = raw.trim();
    if (trimmed === "" || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;

    const header = /^\[([A-Za-z0-9_-]+)\]$/.exec(trimmed);
    if (header) {
      sawAnySection = true;
      const name = header[1];
      if (!SECTIONS.has(name)) {
        diag("UNKNOWN_SECTION", "inconclusive", "medium",
          `Unsupported section [${redactFreeText(name)}].`, lineNo);
        section = { name: "__unknown__", seen: new Map() };
        continue;
      }
      if (name === "Interface") {
        if (result.interface.present) {
          diag("DUPLICATE_SECTION", "inconclusive", "high",
            "Multiple [Interface] sections are not valid. The interface settings are ambiguous.", lineNo);
          result.interface.present = false;
        } else {
          result.interface.present = true;
        }
        section = { name, seen: new Map() };
      } else {
        if (result.peers.length >= MAX_PEERS) {
          diag("TOO_MANY_PEERS", "error", "high", `The input exceeds the ${MAX_PEERS} peer limit.`, lineNo);
          result.status = "error";
          return result;
        }
        const peer = {
          sectionLine: lineNo,
          publicKey: { present: false, valid: false },
          presharedKey: { present: false, valid: false },
          allowedIPs: { present: false, valid: true, fullTunnel: false, lines: 0 },
          endpoint: { present: false },
          persistentKeepalive: { present: false },
        };
        result.peers.push(peer);
        section = { name, peerIndex: result.peers.length - 1, seen: new Map() };
      }
      continue;
    }

    const eq = raw.indexOf("=");
    if (eq === -1) {
      diag("MALFORMED_LINE", "inconclusive", "high",
        `Line is not a comment, a section header or "Key = Value": "${redactFreeText(redactDirectiveLine(trimmed).slice(0, 80))}".`, lineNo);
      continue;
    }
    if (section === null) {
      diag("DIRECTIVE_OUTSIDE_SECTION", "inconclusive", "high",
        `Directive appears before any section header: ${redactDirectiveLine(trimmed)}.`, lineNo);
      continue;
    }
    if (section.name === "__unknown__") continue;

    const key = raw.slice(0, eq).trim();
    const value = raw.slice(eq + 1).trim();
    if (!/^[A-Za-z][A-Za-z0-9]*$/.test(key)) {
      diag("MALFORMED_LINE", "inconclusive", "high",
        `Invalid directive name on line ${lineNo}: "${redactFreeText(key.slice(0, 40))}".`, lineNo);
      continue;
    }
    if (value === "") {
      diag("EMPTY_VALUE", "inconclusive", "medium",
        `Directive ${key} has no value.`, lineNo);
      continue;
    }
    sawDirective = true;

    const allowed = section.name === "Interface" ? INTERFACE_KEYS : PEER_KEYS;
    const singletons = section.name === "Interface" ? SINGLETON_INTERFACE : SINGLETON_PEER;
    if (!allowed.has(key)) {
      unsupported.push({ line: lineNo, section: section.name, key });
      diag("UNKNOWN_KEY", "unsupported", "low",
        `Unsupported directive ${key} in [${section.name}]. It was not evaluated.`, lineNo);
      continue;
    }
    if (singletons.has(key)) {
      if (section.seen.has(key)) {
        duplicateDirectives.push({ section: section.name, key, lines: [section.seen.get(key), lineNo] });
        diag("DUPLICATE_DIRECTIVE", "inconclusive", "high",
          `Directive ${key} appears more than once in the same [${section.name}]. The effective value is ambiguous.`, lineNo);
      } else {
        section.seen.set(key, lineNo);
      }
    }

    if (section.name === "Interface") {
      const iface = result.interface;
      switch (key) {
        case "PrivateKey":
          iface.privateKey.present = true;
          iface.privateKey.valid = isValidWgKey(value);
          if (!iface.privateKey.valid) {
            diag("INVALID_KEY", "inconclusive", "high",
              "The private key is not a valid 32-byte base64 WireGuard key.", lineNo);
          }
          break;
        case "Address":
          iface.address.present = true;
          iface.address.count += value.split(",").filter((t) => t.trim() !== "").length;
          break;
        case "DNS":
          iface.dns.present = true;
          iface.dns.count += value.split(",").filter((t) => t.trim() !== "").length;
          break;
        case "ListenPort":
          iface.listenPort.present = true;
          iface.listenPort.valid = /^\d{1,5}$/.test(value) && Number(value) >= 1 && Number(value) <= 65535;
          if (!iface.listenPort.valid) {
            diag("INVALID_VALUE", "inconclusive", "medium", "ListenPort is not a valid TCP/UDP port.", lineNo);
          }
          break;
        case "PreUp": case "PostUp": case "PreDown": case "PostDown":
          hooks.present = true;
          hooks.keys.push(key);
          break;
        default:
          break;
      }
    } else {
      const peer = result.peers[section.peerIndex];
      switch (key) {
        case "PublicKey":
          peer.publicKey.present = true;
          peer.publicKey.valid = isValidWgKey(value);
          if (!peer.publicKey.valid) {
            diag("INVALID_KEY", "inconclusive", "high",
              "The peer public key is not a valid 32-byte base64 WireGuard key.", lineNo);
          }
          break;
        case "PresharedKey":
          peer.presharedKey.present = true;
          peer.presharedKey.valid = isValidWgKey(value);
          if (!peer.presharedKey.valid) {
            diag("INVALID_KEY", "inconclusive", "high",
              "The preshared key is not a valid 32-byte base64 WireGuard key.", lineNo);
          }
          break;
        case "AllowedIPs": {
          peer.allowedIPs.lines += 1;
          peer.allowedIPs.present = true;
          if (peer.allowedIPs.lines > MAX_ALLOWED_IPS_LINES) {
            diag("TOO_MANY_DIRECTIVES", "error", "high", "Too many AllowedIPs lines in one [Peer].", lineNo);
            result.status = "error";
            return result;
          }
          const { tokens, allValid } = parseCidrList(value);
          if (!allValid) {
            peer.allowedIPs.valid = false;
            diag("INVALID_VALUE", "inconclusive", "medium",
              "AllowedIPs contains a token that is not a valid CIDR prefix.", lineNo);
          }
          if (tokens.some((t) => t === "0.0.0.0/0" || t === "::/0")) {
            peer.allowedIPs.fullTunnel = true;
          }
          break;
        }
        case "Endpoint":
          peer.endpoint.present = true;
          break;
        case "PersistentKeepalive":
          peer.persistentKeepalive.present = true;
          break;
        default:
          break;
      }
    }
  }

  if (!sawAnySection) {
    diag("MISSING_SECTION_HEADER", "error", "high", "No [Interface] or [Peer] section was found.", 0);
    result.status = "error";
    return result;
  }
  if (!result.interface.present) {
    diag("MISSING_INTERFACE", "inconclusive", "high",
      "The configuration has no usable [Interface] section.", 0);
  }
  if (!sawDirective && result.peers.length === 0 && diagnostics.length === 0) {
    diag("NO_DIRECTIVES", "inconclusive", "medium", "The input contains no directives.", 0);
  }

  const hasBlocking = diagnostics.some((d) => d.status === "error");
  const hasInconclusive = diagnostics.some((d) => d.status === "inconclusive");
  if (hasBlocking) result.status = "error";
  else if (hasInconclusive) result.status = "inconclusive";
  return result;
}
