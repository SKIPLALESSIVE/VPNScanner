import { analyze } from "/src/core/index.js";

const fileInput = document.getElementById("file-input");
const contentInput = document.getElementById("content-input");
const scanBtn = document.getElementById("scan-btn");
const clearBtn = document.getElementById("clear-btn");
const errorEl = document.getElementById("error");
const reportSection = document.getElementById("report-section");
const metaEl = document.getElementById("report-meta");
const findingsEl = document.getElementById("report-findings");
const skippedEl = document.getElementById("report-skipped");
const limitsEl = document.getElementById("report-limits");

const MAX_BYTES = 64 * 1024;
let loadedFilename = null;

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("data-")) node.setAttribute(k, v);
    else node[k] = v;
  }
  if (text !== undefined) node.textContent = text;
  return node;
}

function showError(message) {
  errorEl.textContent = message;
  errorEl.hidden = false;
}

function clearReport() {
  reportSection.hidden = true;
  metaEl.replaceChildren();
  findingsEl.replaceChildren();
  skippedEl.replaceChildren();
  limitsEl.replaceChildren();
}

fileInput.addEventListener("change", async () => {
  const file = fileInput.files?.[0];
  if (!file) return;
  if (file.size > MAX_BYTES) {
    showError(`The file exceeds the ${MAX_BYTES} byte limit.`);
    return;
  }
  loadedFilename = file.name;
  contentInput.value = await file.text();
  errorEl.hidden = true;
});

clearBtn.addEventListener("click", () => {
  fileInput.value = "";
  contentInput.value = "";
  loadedFilename = null;
  errorEl.hidden = true;
  clearReport();
});

scanBtn.addEventListener("click", () => {
  const content = contentInput.value;
  if (!content.trim()) {
    showError("Provide a configuration file or paste configuration text.");
    return;
  }
  errorEl.hidden = true;
  try {
    const report = analyze({ content, filename: loadedFilename });
    renderReport(report);
  } catch {
    clearReport();
    showError("The analysis failed. The input may be malformed.");
  }
});

function renderReport(report) {
  metaEl.replaceChildren();
  findingsEl.replaceChildren();
  skippedEl.replaceChildren();
  limitsEl.replaceChildren();

  const dl = el("dl", { class: "meta" });
  const addRow = (k, v) => { dl.append(el("dt", {}, k), el("dd", {}, v)); };
  addRow("Scanner version", report.scannerVersion);
  addRow("Rule set", `${report.ruleSetId} ${report.ruleSetVersion}`);
  addRow("Profile", `${report.profile.id} (${report.profile.version}) - ${report.profile.title}`);
  addRow("Recognized format", report.input.recognizedFormat ?? "none (unsupported)");
  addRow("Analysis status", report.analysisStatus);
  metaEl.append(dl);

  if (report.profile.fallbackToDefault && report.profile.requested !== "default") {
    metaEl.append(el("p", { class: "error" }, `Requested profile "${report.profile.requested}" is not available. The default profile was used.`));
  }

  metaEl.append(el("h3", {}, "Findings"));
  if (report.findings.length === 0) {
    findingsEl.append(el("p", {}, "No rule was evaluated."));
  }
  for (const f of report.findings) {
    const card = el("article", { class: `finding status-${f.status}` });
    const head = el("div", { class: "finding-head" });
    head.append(
      el("span", { class: "rule-id" }, f.ruleId),
      el("span", { class: `badge status-${f.status}` }, f.status),
      el("span", { class: "badge severity" }, `severity: ${f.severity}`),
      el("strong", {}, f.title),
    );
    card.append(head);
    if (f.detail) card.append(el("p", {}, f.detail));

    if (f.evidence.length > 0) {
      const ul = el("ul", { class: "evidence" });
      for (const e of f.evidence) {
        const loc = e.line > 0 ? `${e.file ?? "(input)"}:${e.line}` : (e.file ?? "(input)");
        ul.append(el("li", {}, `${loc} | ${e.text}`));
      }
      card.append(el("h4", {}, "Evidence (redacted)"), ul);
    }
    if (["fail", "warning", "inconclusive"].includes(f.status)) {
      card.append(el("h4", {}, "Impact"), el("p", {}, f.impact));
      card.append(el("h4", {}, "Remediation"), el("p", {}, f.remediation));
    }
    card.append(el("h4", {}, "Limitation"), el("p", {}, f.limitations));
    const refs = el("ul", { class: "refs" });
    for (const r of f.references) {
      const li = el("li");
      const a = el("a", { href: r.url, target: "_blank", rel: "noopener noreferrer" }, r.title);
      li.append(a, document.createTextNode(` (retrieved ${r.retrieved})`));
      refs.append(li);
    }
    card.append(el("h4", {}, "References"), refs);
    findingsEl.append(card);
  }

  if (report.skippedChecks.length > 0) {
    skippedEl.append(el("h3", {}, "Skipped, unsupported or inconclusive checks"));
    const ul = el("ul");
    for (const s of report.skippedChecks) {
      ul.append(el("li", {}, `${s.ruleId} (${s.status}): ${s.reason}`));
    }
    skippedEl.append(ul);
  }

  if (report.meta?.hooksNotExecuted) {
    limitsEl.append(el("p", {}, report.meta.hooksNotExecuted));
  }
  if (report.meta?.includesNotResolved) {
    limitsEl.append(el("p", {}, report.meta.includesNotResolved));
  }
  limitsEl.append(el("h3", {}, "Limitations"), el("p", { class: "notice" }, report.limitationNotice));
  reportSection.hidden = false;
}
