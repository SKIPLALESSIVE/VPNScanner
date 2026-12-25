import {
  analyze, BASELINES, DEFAULT_BASELINE, generateConfig, reorderConfig,
  RULES_BY_ID, TEMPLATES,
} from "/src/core/index.js";

const fileInput = document.getElementById("file-input");
const contentInput = document.getElementById("content-input");
const baselineSelect = document.getElementById("baseline-select");
const baselinePanel = document.getElementById("baseline-panel");
const baselineTitle = document.getElementById("baseline-title");
const baselineVersion = document.getElementById("baseline-version");
const baselinePublisher = document.getElementById("baseline-publisher");
const baselinePublished = document.getElementById("baseline-published");
const baselineRules = document.getElementById("baseline-rules");
const scanBtn = document.getElementById("scan-btn");
const reorderBtn = document.getElementById("reorder-btn");
const clearBtn = document.getElementById("clear-btn");
const errorEl = document.getElementById("error");
const reorderResult = document.getElementById("reorder-result");
const reorderOutput = document.getElementById("reorder-output");
const copyReorderBtn = document.getElementById("copy-reorder-btn");
const copyReorderStatus = document.getElementById("copy-reorder-status");
const reportSection = document.getElementById("report-section");
const metaEl = document.getElementById("report-meta");
const summaryEl = document.getElementById("report-summary");
const findingsEl = document.getElementById("report-findings");
const pqcEl = document.getElementById("report-pqc");
const skippedEl = document.getElementById("report-skipped");
const limitsEl = document.getElementById("report-limits");
const templateSelect = document.getElementById("template-select");
const generateBtn = document.getElementById("generate-btn");
const generatorError = document.getElementById("generator-error");
const generatorOutput = document.getElementById("generator-output");
const copyGeneratorBtn = document.getElementById("copy-generator-btn");
const copyGeneratorStatus = document.getElementById("copy-generator-status");

const MAX_BYTES = 64 * 1024;
let loadedFilename = null;

for (const b of Object.values(BASELINES)) {
  const opt = document.createElement("option");
  opt.value = b.id;
  opt.textContent = `${b.id} (${b.version}) - ${b.title}`;
  baselineSelect.append(opt);
}
baselineSelect.value = DEFAULT_BASELINE;

for (const t of TEMPLATES) {
  const opt = document.createElement("option");
  opt.value = t.id;
  opt.textContent = `${t.id} - ${t.label}`;
  templateSelect.append(opt);
}

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("data-")) node.setAttribute(k, v);
    else if (k === "title") node.title = v;
    else node[k] = v;
  }
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderBaselineCard(baselineId) {
  const b = BASELINES[baselineId] ?? BASELINES[DEFAULT_BASELINE];
  baselinePanel.dataset.baseline = b.id;
  baselineTitle.textContent = b.title;
  baselineVersion.textContent = b.version;
  baselinePublisher.textContent = b.publisher;
  baselinePublished.textContent = b.published;
  baselineRules.replaceChildren();
  for (const id of b.rules) {
    const title = RULES_BY_ID[id]?.title ?? id;
    baselineRules.append(el("span", { class: "rule-chip", title }, id));
  }
}

renderBaselineCard(DEFAULT_BASELINE);
baselineSelect.addEventListener("change", () => renderBaselineCard(baselineSelect.value));

function showError(message) {
  errorEl.textContent = message;
  errorEl.hidden = false;
}

function clearReport() {
  reportSection.hidden = true;
  metaEl.replaceChildren();
  summaryEl.replaceChildren();
  findingsEl.replaceChildren();
  pqcEl.replaceChildren();
  skippedEl.replaceChildren();
  limitsEl.replaceChildren();
}

async function copyOutput(textarea, statusEl) {
  if (!textarea.value) {
    statusEl.textContent = "Nothing to copy yet.";
    return;
  }
  try {
    await navigator.clipboard.writeText(textarea.value);
    statusEl.textContent = "Copied to clipboard.";
  } catch {
    textarea.select();
    statusEl.textContent = "Automatic copy failed. The text is selected: press Ctrl+C.";
  }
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
  reorderOutput.value = "";
  reorderResult.hidden = true;
  copyReorderStatus.textContent = "";
  loadedFilename = null;
  errorEl.hidden = true;
  clearReport();
});

reorderBtn.addEventListener("click", () => {
  const content = contentInput.value;
  if (!content.trim()) {
    showError("Provide a configuration file or paste configuration text.");
    return;
  }
  errorEl.hidden = true;
  reorderResult.hidden = true;
  reorderOutput.value = "";
  copyReorderStatus.textContent = "";
  try {
    const result = reorderConfig({ content, filename: loadedFilename });
    if (!result.ok) {
      const details = result.diagnostics.map((d) => d.message).join(" ");
      showError(`Reorder refused (${result.status}). ${details}`);
      return;
    }
    reorderOutput.value = result.content;
    reorderResult.hidden = false;
  } catch {
    showError("The reorder failed. The input may be malformed.");
  }
});

copyReorderBtn.addEventListener("click", () => copyOutput(reorderOutput, copyReorderStatus));

generateBtn.addEventListener("click", () => {
  generatorError.hidden = true;
  generatorOutput.value = "";
  copyGeneratorStatus.textContent = "";
  try {
    const result = generateConfig(templateSelect.value, { baseline: baselineSelect.value });
    if (!result.ok) {
      generatorError.textContent = result.error;
      generatorError.hidden = false;
      return;
    }
    generatorOutput.value = result.content;
  } catch {
    generatorError.textContent = "The template could not be generated.";
    generatorError.hidden = false;
  }
});

copyGeneratorBtn.addEventListener("click", () => copyOutput(generatorOutput, copyGeneratorStatus));

scanBtn.addEventListener("click", () => {
  const content = contentInput.value;
  if (!content.trim()) {
    showError("Provide a configuration file or paste configuration text.");
    return;
  }
  errorEl.hidden = true;
  try {
    const report = analyze({ content, filename: loadedFilename }, { baseline: baselineSelect.value });
    renderReport(report);
  } catch {
    clearReport();
    showError("The analysis failed. The input may be malformed.");
  }
});

function renderReport(report) {
  metaEl.replaceChildren();
  summaryEl.replaceChildren();
  findingsEl.replaceChildren();
  pqcEl.replaceChildren();
  skippedEl.replaceChildren();
  limitsEl.replaceChildren();

  const dl = el("dl", { class: "meta" });
  const addRow = (k, v) => { dl.append(el("dt", {}, k), el("dd", {}, v)); };
  addRow("Scanner version", report.scannerVersion);
  addRow("Rule set", `${report.ruleSetId} ${report.ruleSetVersion}`);
  addRow("Baseline (referential)", `${report.profile.id} (${report.profile.version}) - ${report.profile.title}`);
  addRow("Recognized format", report.input.recognizedFormat ?? "none (unsupported)");
  addRow("Analysis status", report.analysisStatus);
  metaEl.append(dl);

  if (report.profile.fallbackToDefault && report.profile.requested !== DEFAULT_BASELINE) {
    metaEl.append(el("p", { class: "alert error" },
      `Requested baseline "${report.profile.requested}" is not available. The default baseline was used.`));
  }

  const counts = new Map();
  for (const f of report.findings) counts.set(f.status, (counts.get(f.status) ?? 0) + 1);
  for (const status of ["fail", "warning", "inconclusive", "pass", "not_applicable", "unsupported"]) {
    if (!counts.has(status)) continue;
    summaryEl.append(el("span", { class: `stat status-${status}` }, `${counts.get(status)} ${status}`));
  }
  summaryEl.append(el("span", { class: "stat" }, `${report.findings.length} finding(s) evaluated`));

  findingsEl.append(el("h3", {}, "Findings"));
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

  const pqcFindings = report.findings.filter((f) => /^(PQ-|CNSA-)/.test(f.ruleId));
  pqcEl.append(el("h3", {}, "Post-quantum readiness"));
  if (pqcFindings.length === 0) {
    pqcEl.append(el("p", {}, "No PQC or CNSA rule was evaluated for this input and baseline."));
  } else {
    const ul = el("ul");
    for (const f of pqcFindings) {
      ul.append(el("li", {}, `${f.ruleId} (${f.status}, severity: ${f.severity}): ${f.detail}`));
    }
    pqcEl.append(ul);
  }
  if (report.meta?.pqcNote) {
    pqcEl.append(el("p", { class: "notice" }, report.meta.pqcNote));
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
  if (report.meta?.baselineNotApplicable) {
    limitsEl.append(el("p", { class: "notice" }, report.meta.baselineNotApplicable));
  }
  limitsEl.append(el("h3", {}, "Limitations"), el("p", { class: "notice" }, report.limitationNotice));
  reportSection.hidden = false;
  reportSection.scrollIntoView({ behavior: "smooth", block: "start" });
}
