function pad(text, width) {
  return String(text).padEnd(width, " ");
}

// Deterministic text report. Contains no timestamps that vary between runs.
export function formatTextReport(report) {
  const out = [];
  out.push("VPN Configuration Scanner - static analysis report");
  out.push(`Scanner version: ${report.scannerVersion}`);
  out.push(`Rule set: ${report.ruleSetId} ${report.ruleSetVersion}`);
  out.push(`Referential: ${report.profile.id} (${report.profile.version}) - ${report.profile.title}`);
  if (report.profile.source?.type === "remote" && report.profile.source.url) {
    out.push(`Referential source: remote (${report.profile.source.url})`);
  } else {
    out.push("Referential source: embedded");
  }
  const opts = report.options ?? {};
  out.push(`Options: PQC ${opts.pqc ? "enabled" : "disabled"}, DR ${opts.dr ? "enabled" : "disabled"}`);
  if (report.profile.fallbackToDefault && report.profile.requested !== "default") {
    out.push(`Requested referential "${report.profile.requested}" is not available. The default referential was used.`);
  }
  out.push("");
  out.push("Input");
  out.push(`  File: ${report.input.filename ?? "(pasted content)"}`);
  out.push(`  Recognized format: ${report.input.recognizedFormat ?? "none (unsupported)"}`);
  if (report.input.parserVersion) out.push(`  Parser version: ${report.input.parserVersion}`);
  out.push(`  Analysis status: ${report.analysisStatus}`);
  out.push("");
  if (report.findings.length === 0) {
    out.push("No rule was evaluated.");
  } else {
    const statusW = Math.max(8, ...report.findings.map((f) => f.status.length));
    const idW = Math.max(8, ...report.findings.map((f) => f.ruleId.length + 2));
    out.push(`${pad("RULE", idW)}${pad("STATUS", statusW + 2)}${pad("SEVERITY", 10)}TITLE`);
    for (const f of report.findings) {
      out.push(`${pad(f.ruleId, idW)}${pad(f.status, statusW + 2)}${pad(f.severity, 10)}${f.title}`);
    }
    out.push("");
    for (const f of report.findings) {
      out.push(`[${f.ruleId}] ${f.title} - ${f.status} (severity: ${f.severity})`);
      if (f.detail) out.push(`  Detail: ${f.detail}`);
      if (f.evidence.length > 0) {
        for (const e of f.evidence) {
          const loc = e.line > 0 ? `${e.file ?? "(input)"}:${e.line}` : (e.file ?? "(input)");
          out.push(`  Evidence: ${loc} | ${e.text}`);
        }
      }
      if (f.status === "fail" || f.status === "warning" || f.status === "inconclusive") {
        out.push(`  Impact: ${f.impact}`);
        out.push(`  Remediation: ${f.remediation}`);
      }
      out.push(`  Limitation: ${f.limitations}`);
      out.push("");
    }
  }
  const pqcFindings = report.findings.filter((f) => /^(PQ-|CNSA-)/.test(f.ruleId));
  out.push("Post-quantum readiness");
  if (pqcFindings.length === 0) {
    out.push("  No PQC or CNSA rule was evaluated for this input and baseline.");
  } else {
    for (const f of pqcFindings) {
      out.push(`  ${f.ruleId}: ${f.status} (severity: ${f.severity}) - ${f.title}`);
      if (f.detail) out.push(`    ${f.detail}`);
    }
  }
  if (report.meta?.pqcNote) out.push(`  Note: ${report.meta.pqcNote}`);
  out.push("");
  if (report.skippedChecks.length > 0) {
    out.push("Skipped, unsupported or inconclusive checks");
    for (const s of report.skippedChecks) {
      out.push(`  ${s.ruleId} (${s.status}): ${s.reason}`);
    }
    out.push("");
  }
  if (report.meta?.baselineNotApplicable) {
    out.push(report.meta.baselineNotApplicable);
    out.push("");
  }
  if (report.meta?.hooksNotExecuted) {
    out.push(report.meta.hooksNotExecuted);
    out.push("");
  }
  if (report.meta?.includesNotResolved) {
    out.push(report.meta.includesNotResolved);
    out.push("");
  }
  out.push("Limitations");
  out.push(`  ${report.limitationNotice}`);
  return out.join("\n");
}
