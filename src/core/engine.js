import { parseWireGuard } from "./parser-wireguard.js";
import { parseStrongSwan, WEAK_ALGORITHMS, DH_GROUPS } from "./parser-strongswan.js";
import { RULES, RULES_BY_ID } from "./rules.js";
import { redactDirectiveLine } from "./redact.js";
import {
  BASELINES, DEFAULT_BASELINE, LIMITATION_NOTICE, RULE_SET, SCANNER_VERSION, FORMATS,
} from "./version.js";

const PARSERS = {
  wireguard: parseWireGuard,
  strongswan: parseStrongSwan,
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

function evaluateWireGuardRule(rule, model, content, meta) {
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

    default:
      return makeFinding(rule, "not_applicable", [], "No evaluator is defined for this rule.");
  }
}

// Returns "weak", "ok" or "default" for one parsed proposal token list.
function classifyProposal(tokens) {
  if (tokens.includes("default")) return "default";
  return tokens.some((t) => WEAK_ALGORITHMS.has(t)) ? "weak" : "ok";
}

function proposalHasPfs(tokens) {
  if (tokens.includes("default")) return false;
  if (tokens.includes("none")) return false;
  return tokens.some((t) => DH_GROUPS.has(t));
}

const PQ_KEX = new Set(["mlkem512", "mlkem768", "mlkem1024"]);
const CNSA_ALLOWED_DH = new Set(["ecp384", "modp3072", "modp4096"]);
const CNSA_BAD_TOKEN = /^(des|3des|blowfish.*|cast128|rc4|null|md5|md5_128|sha1|sha1_160|sha|modp(768|1024|1024s160|1536|2048|2048s224|2048s256)|ecp(192|224|256|521)|curve25519|curve448|x25519|x448|mlkem512|mlkem768|aes128|aes192|camellia.*|chacha20poly1305.*|aes(128|192)gcm\d*)$/;

// Returns a list of reasons why one parsed proposal does not match the
// observable CNSA 2.0 profile. An empty list means the proposal is aligned.
function cnsaProposalIssues(tokens, kind) {
  const issues = [];
  if (tokens.includes("default") || tokens.includes("none")) {
    return ["default or none is not allowed"];
  }
  for (const t of tokens) {
    if (CNSA_BAD_TOKEN.test(t)) issues.push(`disallowed keyword ${t}`);
  }
  const aead = tokens.includes("aes256gcm16");
  const cbc = tokens.includes("aes256");
  if (!aead && !cbc) issues.push("missing AES-256 (aes256gcm16 or aes256)");
  const hasSha = tokens.includes("sha384") || tokens.includes("sha512");
  const hasPrf = tokens.includes("prfsha384") || tokens.includes("prfsha512");
  if (kind === "ike") {
    if (aead && !hasPrf) issues.push("missing prfsha384 or prfsha512");
    if (cbc && (!hasSha || !hasPrf)) issues.push("missing SHA-384/SHA-512 integrity and PRF");
  } else if (cbc && !hasSha) {
    issues.push("missing SHA-384/SHA-512 integrity");
  }
  if (!tokens.some((t) => CNSA_ALLOWED_DH.has(t))) issues.push("missing ecp384, modp3072 or modp4096");
  if (kind === "ike" && !tokens.includes("mlkem1024")) {
    issues.push("missing ML-KEM-1024 (mlkem1024)");
  }
  return issues;
}

function evaluateStrongSwanRule(rule, model, content, meta) {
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

    case "CNSA-001": {
      if (model.connections.length === 0) {
        return makeFinding(rule, "not_applicable", [], "No connection was found.");
      }
      const hits = [];
      let checked = 0;
      for (const c of model.connections) {
        if (!c.proposals) {
          hits.push(ev(c.line, `connection ${c.name}: no explicit proposals (default proposals apply)`));
        } else {
          checked++;
          const issues = [];
          for (const tokens of c.proposals.proposals) {
            const bad = cnsaProposalIssues(tokens, "ike");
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
            const bad = cnsaProposalIssues(tokens, "esp");
            if (bad.length > 0) issues.push(`${tokens.join("-") || "(empty)"}: ${bad.join(", ")}`);
          }
          if (issues.length > 0) {
            hits.push(ev(p.line, `${lineAt(content, p.line)} (${issues.join("; ")})`));
          }
        }
      }
      if (hits.length > 0) {
        return makeFinding(rule, "fail", hits,
          `${hits.length} proposal item(s) do not match the observable CNSA 2.0 profile.`);
      }
      return makeFinding(rule, "pass", [],
        `${checked} explicit proposal directive(s) match the observable CNSA 2.0 profile. Certificate/signature algorithms and runtime negotiation were not inspected.`);
    }

    default:
      return makeFinding(rule, "not_applicable", [], "No evaluator is defined for this rule.");
  }
}

const EVALUATORS = {
  wireguard: evaluateWireGuardRule,
  strongswan: evaluateStrongSwanRule,
};

function normalizeProfile(baselineId) {
  return Object.prototype.hasOwnProperty.call(BASELINES, baselineId) ? BASELINES[baselineId] : BASELINES[DEFAULT_BASELINE];
}

export function analyze(input, options = {}) {
  const content = typeof input === "string" ? input : (input?.content ?? "");
  const meta = {
    filename: typeof input === "object" && input?.filename ? String(input.filename).split(/[\\/]/).pop() : null,
    fileMode: typeof input === "object" && Number.isInteger(input?.fileMode) ? input.fileMode : null,
  };
  const requestedBaseline = options.baseline ?? options.profile ?? DEFAULT_BASELINE;
  const profile = normalizeProfile(requestedBaseline);
  const profileRequested = requestedBaseline;
  const formatId = detectFormat(content, meta.filename ?? "");

  const base = {
    scannerVersion: SCANNER_VERSION,
    ruleSetId: RULE_SET.id,
    ruleSetVersion: RULE_SET.version,
    profile: {
      id: profile.id,
      version: profile.version,
      publisher: profile.publisher,
      title: profile.title,
      published: profile.published,
      retrieved: profile.retrieved,
      requested: profileRequested,
      fallbackToDefault: profileRequested !== profile.id,
    },
    limitationNotice: LIMITATION_NOTICE,
  };

  if (!formatId) {
    return {
      ...base,
      input: { filename: meta.filename, recognizedFormat: null, supported: false },
      analysisStatus: "unsupported",
      findings: [],
      skippedChecks: RULES.filter((r) => profile.rules.includes(r.id)).map((r) => ({
        ruleId: r.id, title: r.title, status: "not_applicable", reason: "No supported VPN format was recognized.",
      })),
      parserDiagnostics: [],
    };
  }

  const model = PARSERS[formatId](content);
  const rules = RULES.filter((r) => profile.rules.includes(r.id) && r.appliesTo === formatId);
  const evaluate = EVALUATORS[formatId];

  if (rules.length === 0) {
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
      skippedChecks: profile.rules.map((id) => ({
        ruleId: id,
        title: RULES_BY_ID[id]?.title ?? id,
        status: "not_applicable",
        reason: `The selected baseline "${profile.id}" has no rule for the detected format ${model.format}.`,
      })),
      parserDiagnostics: model.diagnostics.map((d) => ({
        code: d.code, status: d.status, severity: d.severity, line: d.line,
        message: d.message,
      })),
      meta: {
        baselineNotApplicable: `The selected baseline "${profile.id}" has no rule for the detected format ${model.format}. No rule was evaluated.`,
      },
    };
  }

  const findings = rules.map((r) => evaluate(r, model, content, meta));

  const hasInconclusive = findings.some((f) => f.status === "inconclusive") || model.status === "inconclusive";
  const analysisStatus = model.status === "error" ? "error" : hasInconclusive ? "inconclusive" : "completed";

  const metaExtra = formatId === "wireguard"
    ? {
        hooksPresent: model.hooks.present,
        hooksNotExecuted: model.hooks.present
          ? "Hook directives (PreUp, PostUp, PreDown, PostDown) were recorded but not executed or evaluated."
          : null,
        pqcNote: "WireGuard has no hybrid post-quantum key exchange. PresharedKey is its only static symmetric mitigation; external mechanisms such as Rosenpass are not inspected.",
      }
    : {
        includesNotResolved: model.includes.length > 0
          ? "Include directives were recorded but not resolved. Run the scanner on each included file."
          : null,
        templatesPresent: model.templates.length > 0,
        pqcNote: "Post-quantum checks inspect proposal keywords only. strongSwan version, ML-KEM plugin/backend availability, certificate/signature algorithms and the negotiated key exchange are not verified.",
      };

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
