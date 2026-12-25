import { parseWireGuard } from "./parser-wireguard.js";
import { parseStrongSwan, WEAK_ALGORITHMS, DH_GROUPS } from "./parser-strongswan.js";
import { parseFortiGate } from "./parser-fortigate.js";
import { parsePfSense } from "./parser-pfsense.js";
import { RULES, RULES_BY_ID } from "./rules.js";
import { redactDirectiveLine } from "./redact.js";
import { buildRegistry } from "./referentials.js";
import {
  REFERENTIALS, DEFAULT_REFERENTIAL, DEFAULT_OPTIONS, LIMITATION_NOTICE, RULE_SET,
  SCANNER_VERSION, FORMATS,
} from "./version.js";

const PARSERS = {
  wireguard: parseWireGuard,
  strongswan: parseStrongSwan,
  fortigate: parseFortiGate,
  pfsense: parsePfSense,
};

function lineAt(content, lineNo) {
  if (!lineNo || lineNo < 1) return "";
  const lines = content.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");
  return redactDirectiveLine((lines[lineNo - 1] ?? "").trim());
}

export function detectFormat(content, filename = "") {
  if (typeof content !== "string") return null;
  const text = content.replace(/^\uFEFF/, "");
  if (/^\s*\[(Interface|Peer)\]\s*$/m.test(text) || /\.wg$/i.test(filename)) {
    return "wireguard";
  }
  if (/^\s*(connections|secrets|pools)\s*(:[^{}]*)?\{/m.test(text) ||
      /^\s*[A-Za-z0-9_-]+-defaults\s*(:[^{}]*)?\{/m.test(text)) {
    return "strongswan";
  }
  if (/^\s*config\s+vpn\s+ipsec\s+phase[12](?:-interface)?\b/m.test(text)) {
    return "fortigate";
  }
  if (/^\s*<(pfsense|opnsense)\b/m.test(text)) {
    return "pfsense";
  }
  return null;
}

function makeFinding(rule, status, evidence, detail) {
  return {
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    appliesTo: rule.appliesTo,
    status,
    evidence,
    detail,
    impact: rule.impact,
    remediation: rule.remediation,
    limitations: rule.limitations,
    references: rule.references,
  };
}

function evaluateWireGuardRule(rule, model, content, meta, options = {}) {
  const ev = (line, text) => ({ file: meta.filename ?? null, line, text });

  switch (rule.id) {
    case "WG-001": {
      if (!model.interface.present) {
        if (model.status === "error") {
          return makeFinding(rule, "inconclusive", [], "The input could not be parsed, so the private key could not be checked.");
        }
        return makeFinding(rule, "fail", [ev(0, "No usable [Interface] section")], "No usable [Interface] section was found.");
      }
      if (!model.interface.privateKey.present) {
        return makeFinding(rule, "fail", [ev(0, "[Interface] has no PrivateKey")], "The [Interface] section has no PrivateKey directive.");
      }
      if (!model.interface.privateKey.valid) {
        const lineNo = model.diagnostics.find((d) => d.code === "INVALID_KEY")?.line ?? 0;
        return makeFinding(rule, "fail", [ev(lineNo, lineAt(content, lineNo) || "PrivateKey = [REDACTED]")], "The PrivateKey value is not a valid 32-byte base64 key.");
      }
      if (model.status === "inconclusive" && model.diagnostics.some((d) => d.code === "DUPLICATE_DIRECTIVE" && d.message.includes("PrivateKey"))) {
        return makeFinding(rule, "inconclusive", [], "PrivateKey appears more than once, so the effective key is ambiguous.");
      }
      return makeFinding(rule, "pass", [], "A syntactically valid PrivateKey is present.");
    }

    case "WG-002": {
      if (model.peers.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No [Peer] section was found.");
      }
      const missing = model.peers.filter((p) => !p.presharedKey.present);
      if (missing.length > 0) {
        const evidence = missing.map((p) => ev(p.sectionLine, "[Peer] has no PresharedKey"));
        return makeFinding(rule, "warning", evidence,
          `${missing.length} of ${model.peers.length} peer(s) have no PresharedKey.`);
      }
      return makeFinding(rule, "pass", [], "All peers have a PresharedKey directive.");
    }

    case "WG-003": {
      if (!model.interface.present || model.peers.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No usable [Interface] with [Peer] sections was found.");
      }
      const full = model.peers.filter((p) => p.allowedIPs.fullTunnel);
      if (full.length === 0) {
        return makeFinding(rule, "pass", [], "No peer routes 0.0.0.0/0 or ::/0.");
      }
      if (!model.interface.dns.present) {
        const evidence = full.map((p) => ev(p.sectionLine, "[Peer] AllowedIPs routes all traffic; [Interface] has no DNS"));
        return makeFinding(rule, "warning", evidence,
          "Full-tunnel routing is configured without a DNS directive on the interface.");
      }
      return makeFinding(rule, "pass", [], "Full-tunnel routing is configured with a DNS directive.");
    }

    case "WG-004": {
      const bad = model.diagnostics.filter((d) => d.status === "inconclusive" || d.status === "error");
      if (bad.length > 0) {
        const evidence = bad.map((d) => ev(d.line, `[${d.code}] ${d.message}`));
        return makeFinding(rule, "inconclusive", evidence,
          `${bad.length} ambiguous or malformed item(s) prevent a definitive result.`);
      }
      return makeFinding(rule, "pass", [], "No conflicting or malformed security-relevant directive was found.");
    }

    case "WG-005": {
      if (meta.fileMode == null) {
        return makeFinding(rule, "not_applicable", [], "File permission metadata was not supplied (for example, browser input).");
      }
      if (!model.interface.privateKey.present) {
        return makeFinding(rule, "not_applicable", [], "The input has no PrivateKey directive.");
      }
      const mode = meta.fileMode & 0o777;
      if ((mode & 0o077) !== 0) {
        return makeFinding(rule, "warning",
          [{ file: meta.filename ?? null, line: 0, text: `File mode ${mode.toString(8).padStart(3, "0")} allows group or other access` }],
          `The configuration file mode is ${mode.toString(8).padStart(3, "0")}.`);
      }
      return makeFinding(rule, "pass", [], `The configuration file mode is ${mode.toString(8).padStart(3, "0")}.`);
    }

    case "WG-006": {
      if (model.unsupported.length === 0) {
        return makeFinding(rule, "pass", [], "All directives are in the supported set.");
      }
      const evidence = model.unsupported.map((u) => ev(u.line, `[${u.section}] ${u.key} = [not evaluated]`));
      return makeFinding(rule, "unsupported", evidence,
        `${model.unsupported.length} directive(s) are not supported and were not evaluated.`);
    }

    case "WG-007": {
      if (model.peers.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No [Peer] section was found.");
      }
      const issues = [];
      model.peers.forEach((p) => {
        if (!p.publicKey.present || !p.publicKey.valid) {
          issues.push(ev(p.sectionLine, "[Peer] has no valid PublicKey"));
        }
        if (!p.allowedIPs.present || !p.allowedIPs.valid) {
          issues.push(ev(p.sectionLine, "[Peer] has no valid AllowedIPs"));
        }
      });
      if (issues.length > 0) {
        return makeFinding(rule, "fail", issues, `${issues.length} peer structure issue(s) were found.`);
      }
      return makeFinding(rule, "pass", [], "All peers have a valid PublicKey and AllowedIPs.");
    }

    case "PQ-001": {
      if (model.peers.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No [Peer] section was found.");
      }
      const missing = model.peers.filter((p) => !p.presharedKey.present);
      if (missing.length > 0) {
        const evidence = missing.map((p) => ev(p.sectionLine, "[Peer] has no PresharedKey (symmetric post-quantum mitigation)"));
        return makeFinding(rule, "warning", evidence,
          `${missing.length} of ${model.peers.length} peer(s) have no PresharedKey. WireGuard has no hybrid post-quantum key exchange.`);
      }
      return makeFinding(rule, "pass", [],
        "All peers have a PresharedKey. This adds symmetric post-quantum protection, but WireGuard has no hybrid post-quantum key exchange.");
    }

    case "DR-001": {
      if (model.peers.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No [Peer] section was found.");
      }
      const issues = [];
      for (const p of model.peers) {
        if (!p.presharedKey.present) {
          issues.push(ev(p.sectionLine, "[Peer] has no PresharedKey (DR hardening)"));
        }
      }
      const full = model.peers.filter((p) => p.allowedIPs.fullTunnel);
      if (full.length > 0 && !model.interface.dns.present) {
        for (const p of full) {
          issues.push(ev(p.sectionLine, "[Peer] routes all traffic but [Interface] has no DNS (DR hardening)"));
        }
      }
      if (meta.fileMode != null) {
        const mode = meta.fileMode & 0o777;
        if ((mode & 0o077) !== 0) {
          issues.push(ev(0, `File mode ${mode.toString(8).padStart(3, "0")} allows group or other access (DR hardening)`));
        }
      }
      if (issues.length > 0) {
        return makeFinding(rule, "fail", issues,
          `${issues.length} restricted-diffusion hardening issue(s) were found.`);
      }
      return makeFinding(rule, "pass", [],
        "All peers have a PresharedKey, full-tunnel routing has DNS, and no loose file mode was found.");
    }

    default:
      return makeFinding(rule, "not_applicable", [], "No evaluator is defined for this rule.");
  }
}

function proposalHasPfs(tokens) {
  if (tokens.includes("default")) return false;
  if (tokens.includes("none")) return false;
  return tokens.some((t) => DH_GROUPS.has(t));
}

const PQ_KEX = new Set(["mlkem512", "mlkem768", "mlkem1024"]);

// Observable proposal profiles for the referential-specific alignment rules.
// Each list is a project interpretation of public guidance; see docs/RULES.md.
const ALIGNMENT_PROFILES = {
  "ANSSI-001": {
    label: "ANSSI-aligned",
    ciphers: ["aes256gcm16", "aes256"],
    integrity: ["sha256", "sha384", "sha512"],
    prf: ["prfsha256", "prfsha384", "prfsha512"],
    dh: ["ecp256", "ecp384", "ecp521", "modp3072", "modp4096", "modp6144", "modp8192"],
  },
  "NIST-001": {
    label: "NIST-aligned",
    ciphers: ["aes128gcm16", "aes192gcm16", "aes256gcm16", "aes128", "aes192", "aes256"],
    integrity: ["sha256", "sha384", "sha512"],
    prf: ["prfsha256", "prfsha384", "prfsha512"],
    dh: [
      "modp2048", "modp2048s256", "modp3072", "modp4096", "modp6144", "modp8192",
      "ecp256", "ecp384", "ecp521", "curve25519", "curve448", "x25519", "x448",
    ],
  },
  "BSI-001": {
    label: "BSI-aligned",
    ciphers: ["aes128gcm16", "aes256gcm16"],
    integrity: [],
    prf: ["prfsha256", "prfsha384", "prfsha512"],
    dh: ["ecp256", "ecp384", "ecp521", "modp3072", "modp4096"],
  },
  "CNSA-001": {
    label: "observable CNSA 2.0",
    ciphers: ["aes256gcm16", "aes256"],
    integrity: ["sha384", "sha512"],
    prf: ["prfsha384", "prfsha512"],
    dh: ["ecp384", "modp3072", "modp4096"],
  },
  "DR-002": {
    label: "restricted-diffusion hardening",
    ciphers: ["aes256gcm16", "aes256"],
    integrity: ["sha384", "sha512"],
    prf: ["prfsha384", "prfsha512"],
    dh: ["ecp384", "ecp521", "modp3072", "modp4096"],
  },
};
const WEAK_ALIGN_TOKEN = /^(des|3des|blowfish.*|cast128|rc4|null|md5|md5_128|sha1|sha1_160|sha|prfsha1|prfmd5|modp(768|1024|1024s160|1536)|ecp192|ecp224)$/;
const CIPHER_TOKEN = /^(aes\d*gcm\d*|aes\d+|des|3des|blowfish.*|cast128|rc4|null|camellia.*|chacha20.*)$/;
const DH_TOKEN = /^(modp\d+.*|ecp\d+|curve25519|curve448|x25519|x448|brainpool.*)$/;
const PRF_TOKEN = /^prfsha\d+$/;
const INTEGRITY_TOKEN = /^sha\d+(_\d+)?$/;
const MLKEM_TOKEN = /^mlkem\d+$/;

// Returns a list of reasons why one parsed proposal does not match an
// observable proposal profile. An empty list means the proposal is aligned.
function alignmentIssues(tokens, kind, ruleId, requirePqc) {
  const profile = ALIGNMENT_PROFILES[ruleId];
  const issues = [];
  if (tokens.includes("default") || tokens.includes("none")) {
    return ["default or none is not allowed"];
  }
  const allowedCiphers = new Set(profile.ciphers);
  const allowedDh = new Set(profile.dh);
  const allowedIntegrity = new Set(profile.integrity);
  const allowedPrf = new Set(profile.prf);
  for (const t of tokens) {
    if (WEAK_ALIGN_TOKEN.test(t)) { issues.push(`disallowed keyword ${t}`); continue; }
    if (MLKEM_TOKEN.test(t)) {
      if (ruleId === "CNSA-001" && t !== "mlkem1024") issues.push(`disallowed keyword ${t}`);
      continue;
    }
    if (CIPHER_TOKEN.test(t)) {
      if (!allowedCiphers.has(t)) issues.push(`disallowed cipher ${t}`);
      continue;
    }
    if (DH_TOKEN.test(t)) {
      if (!allowedDh.has(t)) issues.push(`disallowed DH group ${t}`);
      continue;
    }
    if (PRF_TOKEN.test(t)) {
      if (!allowedPrf.has(t)) issues.push(`disallowed PRF ${t}`);
      continue;
    }
    if (INTEGRITY_TOKEN.test(t)) {
      if (!allowedIntegrity.has(t)) issues.push(`disallowed integrity ${t}`);
      continue;
    }
  }
  const cipherTokens = tokens.filter((t) => allowedCiphers.has(t));
  if (cipherTokens.length === 0) {
    issues.push(`missing allowed cipher (${profile.ciphers.join(", ")})`);
  } else {
    const hasAead = cipherTokens.some((t) => /gcm/.test(t));
    const hasCbc = cipherTokens.some((t) => !/gcm/.test(t));
    const hasIntegrity = tokens.some((t) => allowedIntegrity.has(t));
    const hasPrf = tokens.some((t) => allowedPrf.has(t));
    if (kind === "ike") {
      if (hasAead && !hasPrf) issues.push(`missing PRF (${profile.prf.join(", ")})`);
      if (hasCbc && profile.integrity.length > 0 && !hasIntegrity) {
        issues.push(`missing integrity (${profile.integrity.join(", ")})`);
      }
      if (hasCbc && !hasPrf) issues.push(`missing PRF (${profile.prf.join(", ")})`);
    } else if (hasCbc && profile.integrity.length > 0 && !hasIntegrity) {
      issues.push(`missing integrity (${profile.integrity.join(", ")})`);
    }
  }
  if (!tokens.some((t) => allowedDh.has(t))) {
    issues.push(`missing allowed DH group (${profile.dh.join(", ")})`);
  }
  if (ruleId === "CNSA-001" && kind === "ike" && requirePqc && !tokens.includes("mlkem1024")) {
    issues.push("missing ML-KEM-1024 (mlkem1024)");
  }
  return issues;
}

function evaluateProposalProfile(rule, model, content, meta, options = {}) {
  const profile = ALIGNMENT_PROFILES[rule.id];
  const requirePqc = rule.id === "CNSA-001" ? Boolean(options.pqc) : false;
  if (model.connections.length === 0) {
    return makeFinding(rule, "not_applicable", [], "No connection was found.");
  }
  const ev = (line, text) => ({ file: meta.filename ?? null, line: line > 0 ? line : 0, text });
  const hits = [];
  let checked = 0;
  for (const c of model.connections) {
    if (!c.proposals) {
      hits.push(ev(c.line, `connection ${c.name}: no explicit proposals (default proposals apply)`));
    } else {
      checked++;
      const issues = [];
      for (const tokens of c.proposals.proposals) {
        const bad = alignmentIssues(tokens, "ike", rule.id, requirePqc);
        if (bad.length > 0) issues.push(`${tokens.join("-") || "(empty)"}: ${bad.join(", ")}`);
      }
      if (issues.length > 0) {
        hits.push(ev(c.proposals.line, `${lineAt(content, c.proposals.line)} (${issues.join("; ")})`));
      }
    }
    for (const child of c.children) {
      const p = child.espProposals;
      if (!p) {
        hits.push(ev(child.line, `child ${child.name}: no explicit esp_proposals (default proposals apply)`));
        continue;
      }
      checked++;
      const issues = [];
      for (const tokens of p.proposals) {
        const bad = alignmentIssues(tokens, "esp", rule.id, requirePqc);
        if (bad.length > 0) issues.push(`${tokens.join("-") || "(empty)"}: ${bad.join(", ")}`);
      }
      if (issues.length > 0) {
        hits.push(ev(p.line, `${lineAt(content, p.line)} (${issues.join("; ")})`));
      }
    }
  }
  if (hits.length > 0) {
    return makeFinding(rule, "fail", hits,
      `${hits.length} proposal item(s) do not match the ${profile.label} proposal profile.`);
  }
  return makeFinding(rule, "pass", [],
    `${checked} explicit proposal directive(s) match the ${profile.label} proposal profile. Certificate/signature algorithms and runtime negotiation were not inspected.`);
}

function evaluateStrongSwanRule(rule, model, content, meta, options = {}) {
  const ev = (line, text) => ({ file: meta.filename ?? null, line: line > 0 ? line : 0, text });
  const diagEv = (d) => ev(d.line, `[${d.code}] ${d.message}`);

  switch (rule.id) {
    case "SW-001": {
      const hits = [];
      let checked = 0;
      for (const c of model.connections) {
        for (const [label, p] of [["proposals", c.proposals]]) {
          if (!p) continue;
          checked++;
          const weak = [...new Set(p.proposals.flat().filter((t) => WEAK_ALGORITHMS.has(t)))];
          if (weak.length > 0) {
            hits.push({ ...ev(p.line, lineAt(content, p.line)), label, weak });
          }
        }
        for (const child of c.children) {
          for (const [label, p] of [["esp_proposals", child.espProposals], ["ah_proposals", child.ahProposals]]) {
            if (!p) continue;
            checked++;
            const weak = [...new Set(p.proposals.flat().filter((t) => WEAK_ALGORITHMS.has(t)))];
            if (weak.length > 0) {
              hits.push({ ...ev(p.line, lineAt(content, p.line)), label, weak });
            }
          }
        }
      }
      if (checked === 0) {
        return makeFinding(rule, "not_applicable", [], "No explicit proposals, esp_proposals or ah_proposals directive was found.");
      }
      if (hits.length > 0) {
        const evidence = hits.map((h) => ev(h.line, `${h.label}: ${h.text} (weak: ${h.weak.join(", ")})`));
        return makeFinding(rule, "fail", evidence,
          `${hits.length} proposal directive(s) contain weak or deprecated algorithm keywords.`);
      }
      return makeFinding(rule, "pass", [], `${checked} explicit proposal directive(s) contain no weak keyword.`);
    }

    case "SW-002": {
      const hits = [];
      let checked = 0;
      for (const c of model.connections) {
        for (const child of c.children) {
          const p = child.espProposals;
          if (!p) continue;
          checked++;
          const bad = [];
          for (const tokens of p.proposals) {
            if (tokens.includes("default")) bad.push("default (includes none)");
            else if (!proposalHasPfs(tokens)) bad.push(tokens.join("-") || "(empty)");
          }
          if (bad.length > 0) {
            hits.push({ line: p.line, bad });
          }
        }
      }
      if (checked === 0) {
        return makeFinding(rule, "not_applicable", [],
          "No explicit esp_proposals was found. strongSwan default proposals apply and were not inspected.");
      }
      if (hits.length > 0) {
        const evidence = hits.map((h) => ev(h.line, `${lineAt(content, h.line)} (no PFS: ${h.bad.join("; ")})`));
        return makeFinding(rule, "warning", evidence,
          `${hits.length} esp_proposals directive(s) allow a proposal without a DH group, so PFS is not guaranteed.`);
      }
      return makeFinding(rule, "pass", [], `${checked} explicit esp_proposals directive(s) always use a DH group.`);
    }

    case "SW-003": {
      const hits = [];
      for (const c of model.connections) {
        if (c.version && (c.version.value === "1" || c.version.value === "0")) {
          hits.push({ line: c.version.line, kind: c.version.value === "1" ? "version = 1 (IKEv1)" : "version = 0 (accepts IKEv1)" });
        }
        if (c.aggressive) hits.push({ line: c.aggressive.line, kind: "aggressive = yes" });
      }
      if (model.connections.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No connection was found.");
      }
      if (hits.length > 0) {
        const evidence = hits.map((h) => ev(h.line, `${lineAt(content, h.line)} (${h.kind})`));
        return makeFinding(rule, "warning", evidence,
          `${hits.length} connection setting(s) enable IKEv1 or aggressive mode.`);
      }
      return makeFinding(rule, "pass", [], "No connection sets IKEv1, version = 0 or aggressive mode.");
    }

    case "SW-004": {
      const hits = [];
      for (const c of model.connections) {
        for (const side of [c.local, c.remote]) {
          for (const b of side) {
            if (b.auth.some((a) => a === "psk" || a.startsWith("psk-"))) {
              hits.push({ line: b.authLine });
            }
          }
        }
      }
      if (model.connections.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No connection was found.");
      }
      if (hits.length > 0) {
        const evidence = hits.map((h) => ev(h.line, `${lineAt(content, h.line)} (psk authentication)`));
        return makeFinding(rule, "warning", evidence,
          `${hits.length} authentication block(s) use pre-shared key authentication.`);
      }
      return makeFinding(rule, "pass", [], "No authentication block sets auth = psk.");
    }

    case "SW-005": {
      if (model.secrets.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No secrets block was found.");
      }
      const inline = model.secrets.filter((s) => s.inlineSecret);
      const mode = meta.fileMode == null ? null : (meta.fileMode & 0o777);
      const looseMode = mode != null && (mode & 0o077) !== 0;
      const evidence = [];
      if (mode != null && looseMode) {
        evidence.push(ev(0, `File mode ${mode.toString(8).padStart(3, "0")} allows group or other access`));
      }
      for (const s of inline) {
        evidence.push(ev(s.inlineSecret.line, "secret = [REDACTED] (inline value)"));
      }
      if (inline.length > 0 || (mode != null && looseMode)) {
        const parts = [];
        if (inline.length > 0) parts.push(`${inline.length} inline secret value(s)`);
        if (looseMode) parts.push(`file mode ${mode.toString(8).padStart(3, "0")}`);
        return makeFinding(rule, "warning", evidence, `Secret material exposure: ${parts.join(" and ")}.`);
      }
      if (mode == null) {
        return makeFinding(rule, "not_applicable", [],
          "No inline secret was found, and file permission metadata was not supplied (for example, browser input).");
      }
      return makeFinding(rule, "pass", [], `No inline secret; file mode is ${mode.toString(8).padStart(3, "0")}.`);
    }

    case "SW-006": {
      const bad = model.diagnostics.filter((d) => d.status === "inconclusive" || d.status === "error");
      if (bad.length > 0) {
        return makeFinding(rule, "inconclusive", bad.map(diagEv),
          `${bad.length} ambiguous, malformed or inherited item(s) prevent a definitive result.`);
      }
      return makeFinding(rule, "pass", [], "No conflicting, malformed or inherited item was found.");
    }

    case "SW-007": {
      if (model.unsupported.length === 0 && model.includes.length === 0) {
        return makeFinding(rule, "pass", [], "All settings are in the supported set and no include directive is present.");
      }
      const evidence = [];
      for (const u of model.unsupported) {
        evidence.push(ev(u.line, `${lineAt(content, u.line) || `[${u.context}] ${u.key}`} (not evaluated)`));
      }
      for (const inc of model.includes) {
        evidence.push(ev(inc.line, `${lineAt(content, inc.line) || "include"} (not resolved)`));
      }
      const parts = [];
      if (model.unsupported.length > 0) parts.push(`${model.unsupported.length} unsupported setting(s)`);
      if (model.includes.length > 0) parts.push(`${model.includes.length} include directive(s) not resolved`);
      return makeFinding(rule, "unsupported", evidence, `${parts.join(" and ")} were not evaluated.`);
    }

    case "PQ-002": {
      if (model.connections.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No connection was found.");
      }
      const missing = [];
      for (const c of model.connections) {
        const p = c.proposals;
        const hasPq = p && p.proposals.some((tokens) => tokens.some((t) => PQ_KEX.has(t)));
        if (!hasPq) missing.push({ line: p ? p.line : c.line, label: p ? lineAt(content, p.line) : "(no explicit proposals)" });
      }
      if (missing.length > 0) {
        const evidence = missing.map((m) => ev(m.line, `${m.label} (no ML-KEM keyword)`));
        return makeFinding(rule, "warning", evidence,
          `${missing.length} of ${model.connections.length} connection(s) lack an explicit IKE proposal with ML-KEM.`);
      }
      return makeFinding(rule, "pass", [],
        "All connections have an explicit IKE proposal with an ML-KEM keyword. Keyword presence only; plugin support and negotiation were not verified.");
    }

    case "ANSSI-001":
    case "NIST-001":
    case "BSI-001":
    case "CNSA-001":
      return evaluateProposalProfile(rule, model, content, meta, options);

    case "DR-002": {
      if (model.connections.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No connection was found.");
      }
      const issues = [];
      const addIssues = (line, label, tokens, kind) => {
        const bad = alignmentIssues(tokens, kind, rule.id, false);
        if (bad.length > 0) {
          issues.push(ev(line, `${label}: ${tokens.join("-") || "(empty)"} (${bad.join(", ")})`));
        }
      };
      for (const c of model.connections) {
        if (!c.version || c.version.value !== "2") {
          issues.push(ev(c.version ? c.version.line : c.line,
            c.version ? `${lineAt(content, c.version.line)} (version must be 2)` : `connection ${c.name}: no explicit version = 2`));
        }
        if (c.aggressive) issues.push(ev(c.aggressive.line, `${lineAt(content, c.aggressive.line)} (aggressive must be off)`));
        for (const side of [c.local, c.remote]) {
          for (const b of side) {
            if (b.auth.some((a) => a === "psk" || a.startsWith("psk-"))) {
              issues.push(ev(b.authLine, `${lineAt(content, b.authLine)} (PSK authentication not allowed)`));
            }
          }
        }
        if (!c.proposals) {
          issues.push(ev(c.line, `connection ${c.name}: no explicit proposals (default proposals apply)`));
        } else {
          for (const tokens of c.proposals.proposals) addIssues(c.proposals.line, "proposals", tokens, "ike");
        }
        for (const child of c.children) {
          if (!child.espProposals) {
            issues.push(ev(child.line, `child ${child.name}: no explicit esp_proposals (default proposals apply)`));
            continue;
          }
          for (const tokens of child.espProposals.proposals) {
            addIssues(child.espProposals.line, "esp_proposals", tokens, "esp");
          }
        }
      }
      if (issues.length > 0) {
        return makeFinding(rule, "fail", issues,
          `${issues.length} restricted-diffusion hardening issue(s) were found.`);
      }
      return makeFinding(rule, "pass", [],
        "All connections use version = 2 without PSK or aggressive mode, and explicit proposals match the restricted-diffusion hardening profile.");
    }

    default:
      return makeFinding(rule, "not_applicable", [], "No evaluator is defined for this rule.");
  }
}

const FG_WEAK_TOKENS = new Set([
  "des", "3des", "md5", "sha1", "sha1_160", "null", "blowfish", "blowfish128",
  "blowfish192", "blowfish256", "cast128", "rc4",
]);
const FG_WEAK_DH = new Set(["1", "2", "5"]);
const PF_WEAK_ENC = new Set(["des", "3des", "blowfish", "cast128", "null", "rc4"]);
const PF_WEAK_HASH = new Set(["md5", "sha1", "hmac_md5", "hmac_sha1"]);
const PF_WEAK_DH = new Set(["1", "2", "5"]);

function tokenList(value) {
  return String(value).toLowerCase().split(/[-\s,]+/).filter(Boolean);
}

function evaluateFortiGateRule(rule, model, content, meta) {
  const ev = (line, text) => ({ file: meta.filename ?? null, line: line > 0 ? line : 0, text });
  const diagEv = (d) => ev(d.line, `[${d.code}] ${d.message}`);
  switch (rule.id) {
    case "FG-001": {
      if (model.phase1.length === 0) return makeFinding(rule, "not_applicable", [], "No IPsec phase1 entry was found.");
      const hits = model.phase1.filter((p) => p.ikeVersion && p.ikeVersion.value === "1");
      if (hits.length > 0) {
        return makeFinding(rule, "fail", hits.map((p) => ev(p.ikeVersion.line, `phase1 ${p.name}: ike-version = 1 (IKEv1)`)),
          `${hits.length} phase1 entry(ies) use IKEv1.`);
      }
      return makeFinding(rule, "pass", [], "No phase1 entry sets ike-version 1.");
    }
    case "FG-002": {
      const hits = [];
      let checked = 0;
      for (const p of model.phase1) {
        if (p.proposal) {
          checked++;
          const weak = tokenList(p.proposal.value).filter((t) => FG_WEAK_TOKENS.has(t));
          if (weak.length > 0) hits.push(ev(p.proposal.line, `${lineAt(content, p.proposal.line)} (weak: ${weak.join(", ")})`));
        }
        if (p.dhgrp) {
          checked++;
          const weak = tokenList(p.dhgrp.value).filter((t) => FG_WEAK_DH.has(t));
          if (weak.length > 0) hits.push(ev(p.dhgrp.line, `${lineAt(content, p.dhgrp.line)} (weak DH group)`));
        }
      }
      for (const p of model.phase2) {
        if (p.proposal) {
          checked++;
          const weak = tokenList(p.proposal.value).filter((t) => FG_WEAK_TOKENS.has(t));
          if (weak.length > 0) hits.push(ev(p.proposal.line, `${lineAt(content, p.proposal.line)} (weak: ${weak.join(", ")})`));
        }
        if (p.dhgrp) {
          checked++;
          const weak = tokenList(p.dhgrp.value).filter((t) => FG_WEAK_DH.has(t));
          if (weak.length > 0) hits.push(ev(p.dhgrp.line, `${lineAt(content, p.dhgrp.line)} (weak DH group)`));
        }
      }
      if (checked === 0) return makeFinding(rule, "not_applicable", [], "No explicit proposal or dhgrp directive was found in IPsec entries.");
      if (hits.length > 0) return makeFinding(rule, "fail", hits, `${hits.length} explicit proposal or DH group setting(s) contain weak keywords.`);
      return makeFinding(rule, "pass", [], `${checked} explicit proposal or DH group setting(s) contain no weak keyword.`);
    }
    case "FG-003": {
      if (model.phase2.length === 0) return makeFinding(rule, "not_applicable", [], "No IPsec phase2 entry was found.");
      const hits = model.phase2.filter((p) => p.pfs && p.pfs.value === "disable");
      if (hits.length > 0) {
        return makeFinding(rule, "warning", hits.map((p) => ev(p.pfs.line, `phase2 ${p.name}: pfs = disable`)),
          `${hits.length} phase2 entry(ies) disable PFS.`);
      }
      return makeFinding(rule, "pass", [], "No phase2 entry sets pfs disable.");
    }
    case "FG-004": {
      const pskEntries = model.phase1.filter((p) => p.psksecret);
      if (pskEntries.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No psksecret directive was found in phase1 entries.");
      }
      const mode = meta.fileMode == null ? null : (meta.fileMode & 0o777);
      const loose = mode != null && (mode & 0o077) !== 0;
      const evidence = [];
      if (loose) evidence.push(ev(0, `File mode ${mode.toString(8).padStart(3, "0")} allows group or other access`));
      for (const p of pskEntries) {
        evidence.push(ev(p.psksecret.line, "set psksecret = [REDACTED] (inline value)"));
      }
      const parts = [`${pskEntries.length} inline pre-shared key value(s)`];
      if (loose) parts.push(`file mode ${mode.toString(8).padStart(3, "0")}`);
      return makeFinding(rule, "warning", evidence, `Secret material exposure: ${parts.join(" and ")}.`);
    }
    case "FG-005": {
      const bad = model.diagnostics.filter((d) => d.status === "inconclusive" || d.status === "error");
      if (bad.length > 0) {
        return makeFinding(rule, "inconclusive", bad.map(diagEv),
          `${bad.length} conflicting or malformed item(s) prevent a definitive result.`);
      }
      return makeFinding(rule, "pass", [], "No conflicting or malformed item was found.");
    }
    case "FG-006": {
      if (model.unsupported.length === 0) return makeFinding(rule, "pass", [], "All settings in IPsec entries are in the supported set.");
      return makeFinding(rule, "unsupported",
        model.unsupported.map((u) => ev(u.line, `[${u.section}] ${u.key} = [not evaluated]`)),
        `${model.unsupported.length} setting(s) are not supported and were not evaluated.`);
    }
    default:
      return makeFinding(rule, "not_applicable", [], "No evaluator is defined for this rule.");
  }
}

function evaluatePfSenseRule(rule, model, content, meta) {
  const ev = (line, text) => ({ file: meta.filename ?? null, line: line > 0 ? line : 0, text });
  const diagEv = (d) => ev(d.line, `[${d.code}] ${d.message}`);
  switch (rule.id) {
    case "PF-001": {
      const hits = [];
      let checked = 0;
      const checkItem = (item, isP1) => {
        for (const alg of item.encAlgs) {
          checked++;
          const base = alg.value.split("-")[0];
          if (PF_WEAK_ENC.has(base)) hits.push(ev(alg.line, `encryption algorithm ${alg.value} is weak`));
        }
        for (const h of item.hashAlgs) {
          checked++;
          if (PF_WEAK_HASH.has(h.value)) hits.push(ev(h.line, `hash algorithm ${h.value} is weak`));
        }
        if (isP1) {
          for (const dh of item.dhgroups) {
            checked++;
            if (PF_WEAK_DH.has(dh.value)) hits.push(ev(dh.line, `DH group ${dh.value} is weak`));
          }
        } else if (item.pfsgroup) {
          checked++;
          if (PF_WEAK_DH.has(item.pfsgroup.value)) hits.push(ev(item.line, `phase2 ${item.name}: PFS group ${item.pfsgroup.value} is weak`));
        }
      };
      for (const p of model.phase1) checkItem(p, true);
      for (const p of model.phase2) checkItem(p, false);
      if (checked === 0) return makeFinding(rule, "not_applicable", [], "No explicit algorithm or DH group element was found in IPsec entries.");
      if (hits.length > 0) return makeFinding(rule, "fail", hits, `${hits.length} explicit algorithm or group setting(s) are weak.`);
      return makeFinding(rule, "pass", [], `${checked} explicit algorithm or group setting(s) contain no weak keyword.`);
    }
    case "PF-002": {
      if (model.phase1.length === 0) return makeFinding(rule, "not_applicable", [], "No IPsec phase1 entry was found.");
      const hits = model.phase1.filter((p) => p.ikeType && ["ikev1", "auto"].includes(p.ikeType.value));
      if (hits.length > 0) {
        return makeFinding(rule, "warning", hits.map((p) => ev(p.ikeType.line, `phase1 ${p.name}: iketype = ${p.ikeType.value}`)),
          `${hits.length} phase1 entry(ies) allow IKEv1.`);
      }
      return makeFinding(rule, "pass", [], "No phase1 entry sets iketype ikev1 or auto.");
    }
    case "PF-003": {
      if (model.phase2.length === 0) return makeFinding(rule, "not_applicable", [], "No IPsec phase2 entry was found.");
      const hits = model.phase2.filter((p) => !p.pfsgroup || p.pfsgroup.value === "0" || p.pfsgroup.value === "");
      if (hits.length > 0) {
        return makeFinding(rule, "warning", hits.map((p) => ev(p.line, `phase2 ${p.name}: PFS disabled or pfsgroup missing`)),
          `${hits.length} phase2 entry(ies) disable PFS or omit pfsgroup.`);
      }
      return makeFinding(rule, "pass", [], "All phase2 entries set a PFS group.");
    }
    case "PF-004": {
      const pskEntries = model.phase1.filter((p) => p.psk || (p.authMethod && /psk|pre_shared_key|pre-shared-key/.test(p.authMethod.value)));
      if (pskEntries.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No pre-shared key authentication or pre-shared-key element was found.");
      }
      const mode = meta.fileMode == null ? null : (meta.fileMode & 0o777);
      const loose = mode != null && (mode & 0o077) !== 0;
      const evidence = [];
      if (loose) evidence.push(ev(0, `File mode ${mode.toString(8).padStart(3, "0")} allows group or other access`));
      for (const p of pskEntries) {
        evidence.push(ev(p.psk ? p.psk.line : p.line, `phase1 ${p.name}: pre-shared-key = [REDACTED] (inline value)`));
      }
      const parts = [`${pskEntries.length} pre-shared key phase1 entry(ies)`];
      if (loose) parts.push(`file mode ${mode.toString(8).padStart(3, "0")}`);
      return makeFinding(rule, "warning", evidence, `Secret material exposure: ${parts.join(" and ")}.`);
    }
    case "PF-005": {
      const bad = model.diagnostics.filter((d) => d.status === "inconclusive" || d.status === "error");
      if (bad.length > 0) {
        return makeFinding(rule, "inconclusive", bad.map(diagEv),
          `${bad.length} conflicting or malformed item(s) prevent a definitive result.`);
      }
      return makeFinding(rule, "pass", [], "No conflicting or malformed item was found.");
    }
    case "PF-006": {
      if (model.unsupported.length === 0) return makeFinding(rule, "pass", [], "All elements in IPsec entries are in the supported set.");
      return makeFinding(rule, "unsupported",
        model.unsupported.map((u) => ev(u.line, `[${u.context}] <${u.key}> = [not evaluated]`)),
        `${model.unsupported.length} element(s) are not supported and were not evaluated.`);
    }
    default:
      return makeFinding(rule, "not_applicable", [], "No evaluator is defined for this rule.");
  }
}

const EVALUATORS = {
  wireguard: evaluateWireGuardRule,
  strongswan: evaluateStrongSwanRule,
  fortigate: evaluateFortiGateRule,
  pfsense: evaluatePfSenseRule,
};

function normalizeReferential(referentialId, registry = REFERENTIALS) {
  return Object.prototype.hasOwnProperty.call(registry, referentialId)
    ? registry[referentialId]
    : registry[DEFAULT_REFERENTIAL];
}

export function analyze(input, options = {}) {
  const content = typeof input === "string" ? input : (input?.content ?? "");
  const meta = {
    filename: typeof input === "object" && input?.filename ? String(input.filename).split(/[\\/]/).pop() : null,
    fileMode: typeof input === "object" && Number.isInteger(input?.fileMode) ? input.fileMode : null,
  };
  const registry = buildRegistry(options.referentials);
  const requestedReferential = options.referential ?? options.baseline ?? options.profile ?? DEFAULT_REFERENTIAL;
  const referential = normalizeReferential(requestedReferential, registry);
  const sourceType = options.referentialSource?.type === "remote" ? "remote" : "embedded";
  const sourceUrl = typeof options.referentialSource?.url === "string"
    ? options.referentialSource.url.slice(0, 500) : null;
  const pqc = options.pqc === undefined ? DEFAULT_OPTIONS.pqc : Boolean(options.pqc);
  const dr = options.dr === undefined ? DEFAULT_OPTIONS.dr : Boolean(options.dr);
  const formatId = detectFormat(content, meta.filename ?? "");
  const ruleIdSet = new Set(referential.rules);
  if (pqc) { ruleIdSet.add("PQ-001"); ruleIdSet.add("PQ-002"); }
  if (dr) { ruleIdSet.add("DR-001"); ruleIdSet.add("DR-002"); }
  const activeRules = RULES.filter((r) => ruleIdSet.has(r.id));

  const base = {
    scannerVersion: SCANNER_VERSION,
    ruleSetId: RULE_SET.id,
    ruleSetVersion: RULE_SET.version,
    profile: {
      id: referential.id,
      version: referential.version,
      publisher: referential.publisher,
      title: referential.title,
      published: referential.published,
      retrieved: referential.retrieved,
      requested: requestedReferential,
      fallbackToDefault: requestedReferential !== referential.id,
      source: { type: sourceType, url: sourceType === "remote" ? sourceUrl : null },
    },
    options: { pqc, dr },
    limitationNotice: LIMITATION_NOTICE,
  };

  if (!formatId) {
    return {
      ...base,
      input: { filename: meta.filename, recognizedFormat: null, supported: false },
      analysisStatus: "unsupported",
      findings: [],
      skippedChecks: activeRules.map((r) => ({
        ruleId: r.id, title: r.title, status: "not_applicable", reason: "No supported VPN format was recognized.",
      })),
      parserDiagnostics: [],
    };
  }

  const model = PARSERS[formatId](content);
  const baseRulesForFormat = RULES.filter((r) => referential.rules.includes(r.id) && r.appliesTo === formatId);
  const rules = activeRules.filter((r) => r.appliesTo === formatId);
  const evaluate = EVALUATORS[formatId];

  if (baseRulesForFormat.length === 0) {
    return {
      ...base,
      input: {
        filename: meta.filename,
        recognizedFormat: model.format,
        formatLabel: FORMATS[model.format].label,
        parserVersion: model.parserVersion,
        supported: true,
        lineCount: model.lineCount,
      },
      analysisStatus: "unsupported",
      findings: [],
      skippedChecks: activeRules.map((r) => ({
        ruleId: r.id,
        title: r.title,
        status: "not_applicable",
        reason: `The selected referential "${referential.id}" has no rule for the detected format ${model.format}.`,
      })),
      parserDiagnostics: model.diagnostics.map((d) => ({
        code: d.code, status: d.status, severity: d.severity, line: d.line,
        message: d.message,
      })),
      meta: {
        baselineNotApplicable: `The selected referential "${referential.id}" has no rule for the detected format ${model.format}. No rule was evaluated.`,
      },
    };
  }

  const findings = rules.map((r) => evaluate(r, model, content, meta, { pqc, dr }));

  const hasInconclusive = findings.some((f) => f.status === "inconclusive") || model.status === "inconclusive";
  const analysisStatus = model.status === "error" ? "error" : hasInconclusive ? "inconclusive" : "completed";

  let metaExtra;
  if (formatId === "wireguard") {
    metaExtra = {
      hooksPresent: model.hooks.present,
      hooksNotExecuted: model.hooks.present
        ? "Hook directives (PreUp, PostUp, PreDown, PostDown) were recorded but not executed or evaluated."
        : null,
      pqcNote: "WireGuard has no hybrid post-quantum key exchange. PresharedKey is its only static symmetric mitigation; external mechanisms such as Rosenpass are not inspected.",
    };
  } else if (formatId === "strongswan") {
    metaExtra = {
      includesNotResolved: model.includes.length > 0
        ? "Include directives were recorded but not resolved. Run the scanner on each included file."
        : null,
      templatesPresent: model.templates.length > 0,
      pqcNote: "Post-quantum checks inspect proposal keywords only. strongSwan version, ML-KEM plugin/backend availability, certificate/signature algorithms and the negotiated key exchange are not verified.",
    };
  } else if (formatId === "fortigate") {
    metaExtra = {
      pqcNote: "No post-quantum rule is defined for FortiGate configurations in this version. Proposal and secret settings outside vpn ipsec phase1/phase2 are not inspected.",
    };
  } else {
    metaExtra = {
      pqcNote: "No post-quantum rule is defined for pfSense/OPNsense config.xml in this version. Only <ipsec> phase1/phase2 entries are inspected.",
    };
  }

  return {
    ...base,
    input: {
      filename: meta.filename,
      recognizedFormat: model.format,
      formatLabel: FORMATS[model.format].label,
      parserVersion: model.parserVersion,
      supported: true,
      lineCount: model.lineCount,
    },
    analysisStatus,
    findings,
    skippedChecks: findings
      .filter((f) => ["not_applicable", "unsupported", "inconclusive"].includes(f.status))
      .map((f) => ({ ruleId: f.ruleId, title: f.title, status: f.status, reason: f.detail })),
    parserDiagnostics: model.diagnostics.map((d) => ({
      code: d.code, status: d.status, severity: d.severity, line: d.line,
      message: d.message,
    })),
    meta: metaExtra,
  };
}

export { RULES, RULES_BY_ID };
