function pad(text, width) {
  return String(text).padEnd(width, " ");
}

// Deterministic text report. Contains no timestamps that vary between runs.
export function formatTextReport(report) {
  const out = [];
  out.push("VPN Configuration Scanner - static analysis report");
  out.push(`Scanner version: ${report.scannerVersion}`);
  out.push(`Rule set: ${report.ruleSetId} ${report.ruleSetVersion}`);
  out.push(`Profile: ${report.profile.id} (${report.profile.version}) - ${report.profile.title}`);
  if (report.profile.fallbackToDefault && report.profile.requested !== "default") {
    out.push(`Requested profile "${report.profile.requested}" is not available. The default profile was used.`);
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
    out.push(`${pad("RULE", 8)}${pad("STATUS", statusW + 2)}${pad("SEVERITY", 10)}TITLE`);
    for (const f of report.findings) {
      out.push(`${pad(f.ruleId, 8)}${pad(f.status, statusW + 2)}${pad(f.severity, 10)}${f.title}`);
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
  if (report.skippedChecks.length > 0) {
    out.push("Skipped, unsupported or inconclusive checks");
    for (const s of report.skippedChecks) {
      out.push(`  ${s.ruleId} (${s.status}): ${s.reason}`);
    }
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
