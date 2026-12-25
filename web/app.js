import {
  analyze, REFERENTIALS, DEFAULT_REFERENTIAL, DEFAULT_OPTIONS, generateConfig,
  reorderConfig, RULES_BY_ID, TEMPLATES,
  validateReferentialManifest, buildRegistry,
} from "/src/core/index.js";

const fileInput = document.getElementById("file-input");
const contentInput = document.getElementById("content-input");
const referentialList = document.getElementById("referential-list");
const referentialSourceEl = document.getElementById("referential-source");
const referentialWarningEl = document.getElementById("referential-warning");
const baselinePanel = document.getElementById("baseline-panel");
const baselineTitle = document.getElementById("baseline-title");
const baselineVersion = document.getElementById("baseline-version");
const baselinePublisher = document.getElementById("baseline-publisher");
const baselinePublished = document.getElementById("baseline-published");
const baselineRules = document.getElementById("baseline-rules");
const baselineSources = document.getElementById("baseline-sources");
const pqcToggle = document.getElementById("pqc-toggle");
const drToggle = document.getElementById("dr-toggle");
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
const generatorContext = document.getElementById("generator-context");
const copyGeneratorBtn = document.getElementById("copy-generator-btn");
const copyGeneratorStatus = document.getElementById("copy-generator-status");
const openLibraryBtn = document.getElementById("open-library-btn");
const baselineLibraryBtn = document.getElementById("baseline-library-btn");
const libraryDialog = document.getElementById("library-dialog");
const libraryList = document.getElementById("library-list");
const libraryOrigin = document.getElementById("library-origin");
const libraryWarning = document.getElementById("library-warning");
const closeLibraryBtn = document.getElementById("close-library-btn");
const closeLibraryBtn2 = document.getElementById("close-library-btn-2");

const MAX_BYTES = 64 * 1024;
const BADGES = { default: "PJ", anssi: "AN", nist: "NI", bsi: "BS", cnsa2: "CN" };
let loadedFilename = null;
let currentReferential = DEFAULT_REFERENTIAL;
let registry = { ...REFERENTIALS };
let referentialSource = { type: "embedded", url: null };
let referentialWarning = null;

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

function badgeFor(r) {
  return BADGES[r.id] ?? String(r.short ?? r.id).slice(0, 2).toUpperCase();
}

function sourceHost(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "source";
  }
}

function buildReferentialCards() {
  referentialList.replaceChildren();
  for (const r of Object.values(registry)) {
    const label = el("label", { class: "ref-card" });
    label.dataset.ref = r.id;
    const input = el("input", { type: "radio", name: "referential", value: r.id });
    input.checked = r.id === currentReferential;
    const logo = el("span", { class: "ref-logo" }, badgeFor(r));
    logo.dataset.ref = r.id;
    const name = el("span", { class: "ref-name" }, r.label ?? r.id);
    const source = el("span", { class: "ref-source" }, r.sources?.[0]?.title ?? r.publisher);
    label.append(input, logo, name, source);
    input.addEventListener("change", () => {
      if (input.checked) selectReferential(r.id);
    });
    referentialList.append(label);
  }
}

function renderSourceLine() {
  referentialSourceEl.replaceChildren();
  const online = referentialSource.type === "remote" && referentialSource.url;
  const label = online ? "Referentials fetched remotely" : "Referentials embedded in this scanner";
  referentialSourceEl.append(
    el("strong", {}, label),
    document.createTextNode(online
      ? ` · ${referentialSource.url} · no configuration content is sent, nothing is stored.`
      : " · set REFERENTIALS_URL on the local server to fetch a fresh manifest."),
  );
  if (referentialWarning) {
    referentialWarningEl.textContent = referentialWarning;
    referentialWarningEl.hidden = false;
  } else {
    referentialWarningEl.hidden = true;
    referentialWarningEl.textContent = "";
  }
}

for (const t of TEMPLATES) {
  const opt = document.createElement("option");
  opt.value = t.id;
  opt.textContent = `${t.id} - ${t.label}`;
  templateSelect.append(opt);
}

function selectReferential(id) {
  const r = registry[id] ?? registry[DEFAULT_REFERENTIAL];
  currentReferential = r.id;
  baselinePanel.dataset.referential = r.id;
  baselineTitle.textContent = r.title;
  baselineVersion.textContent = r.version;
  baselinePublisher.textContent = r.publisher;
  baselinePublished.textContent = r.published;
  baselineRules.replaceChildren();
  for (const ruleId of r.rules) {
    const title = RULES_BY_ID[ruleId]?.title ?? ruleId;
    baselineRules.append(el("span", { class: "rule-chip", title }, ruleId));
  }
  baselineSources.replaceChildren();
  for (const source of r.sources ?? []) {
    baselineSources.append(el("a", {
      class: "source-chip",
      href: source.url,
      target: "_blank",
      rel: "noopener noreferrer",
      title: source.title,
    }, sourceHost(source.url)));
  }
  for (const card of referentialList.querySelectorAll(".ref-card")) {
    const active = card.dataset.ref === r.id;
    card.classList.toggle("selected", active);
    const input = card.querySelector("input");
    if (input) input.checked = active;
  }
  renderLibrary();
  updateGeneratorContext();
}

function updateGeneratorContext() {
  const pqc = pqcToggle.checked ? "enabled" : "disabled";
  const dr = drToggle.checked ? "enabled" : "disabled";
  generatorContext.textContent =
    `Template will use referential "${currentReferential}" with PQC ${pqc} and DR ${dr}. The template must support the selected referential.`;
}

function renderLibrary() {
  const online = referentialSource.type === "remote" && referentialSource.url;
  libraryOrigin.textContent = online
    ? `Source: remote manifest (${referentialSource.url})`
    : "Source: embedded referential registry";
  if (referentialWarning) {
    libraryWarning.textContent = referentialWarning;
    libraryWarning.hidden = false;
  } else {
    libraryWarning.hidden = true;
    libraryWarning.textContent = "";
  }
  libraryList.replaceChildren();
  for (const r of Object.values(registry)) {
    const card = el("article", { class: "library-card" });
    const top = el("div", { class: "library-card-top" });
    const logo = el("span", { class: "ref-logo" }, badgeFor(r));
    logo.dataset.ref = r.id;
    const main = el("div", { class: "library-card-main" });
    main.append(
      el("h3", { class: "library-card-title" }, r.label ?? r.id),
      el("p", { class: "library-card-desc" }, r.description ?? r.title),
      el("p", { class: "library-card-meta" },
        `${r.publisher} · version ${r.version} · published ${r.published}, retrieved ${r.retrieved}`),
    );
    const chips = el("div", { class: "rule-chips" });
    for (const ruleId of r.rules) {
      chips.append(el("span", { class: "rule-chip", title: RULES_BY_ID[ruleId]?.title ?? ruleId }, ruleId));
    }
    main.append(chips);
    top.append(logo, main);
    card.append(top);

    const sources = el("ul", { class: "library-sources" });
    for (const source of r.sources ?? []) {
      const li = el("li");
      const a = el("a", { href: source.url, target: "_blank", rel: "noopener noreferrer" }, source.title);
      li.append(a, el("span", {}, ` — ${sourceHost(source.url)}`));
      sources.append(li);
    }
    if ((r.sources ?? []).length === 0) {
      sources.append(el("li", {}, "No official source link is declared for this referential."));
    }
    card.append(sources);

    const useBtn = el("button", { type: "button", class: "btn small subtle library-use" }, "Use this referential");
    useBtn.addEventListener("click", () => {
      selectReferential(r.id);
      libraryDialog.close();
    });
    card.append(useBtn);
    libraryList.append(card);
  }
}

function openLibrary() {
  renderLibrary();
  if (typeof libraryDialog.showModal === "function") libraryDialog.showModal();
  else libraryDialog.setAttribute("open", "");
}

function closeLibrary() {
  if (typeof libraryDialog.close === "function") libraryDialog.close();
  else libraryDialog.removeAttribute("open");
}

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

async function loadReferentials() {
  try {
    const response = await fetch("/api/referentials", {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "omit",
      cache: "no-store",
    });
    if (!response.ok) throw new Error("bad status");
    const data = await response.json();
    const checked = validateReferentialManifest(data, { allowDefault: true });
    if (!checked.ok) throw new Error("invalid manifest");
    registry = buildRegistry(checked.referentials);
    const remote = data.source?.type === "remote" && typeof data.source.url === "string";
    referentialSource = remote
      ? { type: "remote", url: data.source.url }
      : { type: "embedded", url: null };
    referentialWarning = typeof data.warning === "string" ? data.warning : null;
    if (!registry[currentReferential]) currentReferential = DEFAULT_REFERENTIAL;
    buildReferentialCards();
    selectReferential(currentReferential);
    renderSourceLine();
  } catch {
    // Keep the embedded registry. The page stays usable offline.
    registry = { ...REFERENTIALS };
    referentialSource = { type: "embedded", url: null };
    referentialWarning = null;
    buildReferentialCards();
    selectReferential(currentReferential);
    renderSourceLine();
  }
}

buildReferentialCards();
selectReferential(DEFAULT_REFERENTIAL);
renderSourceLine();
pqcToggle.checked = DEFAULT_OPTIONS.pqc;
drToggle.checked = DEFAULT_OPTIONS.dr;
updateGeneratorContext();
loadReferentials();

openLibraryBtn.addEventListener("click", openLibrary);
baselineLibraryBtn.addEventListener("click", openLibrary);
closeLibraryBtn.addEventListener("click", closeLibrary);
closeLibraryBtn2.addEventListener("click", closeLibrary);
libraryDialog.addEventListener("click", (event) => {
  if (event.target === libraryDialog) closeLibrary();
});

pqcToggle.addEventListener("change", updateGeneratorContext);
drToggle.addEventListener("change", updateGeneratorContext);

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
    const result = generateConfig(templateSelect.value, {
      referential: currentReferential,
      pqc: pqcToggle.checked,
      dr: drToggle.checked,
      referentials: registry,
      referentialSource,
    });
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
    const report = analyze({ content, filename: loadedFilename }, {
      referential: currentReferential,
      pqc: pqcToggle.checked,
      dr: drToggle.checked,
      referentials: registry,
      referentialSource,
    });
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
  addRow("Referential", `${report.profile.id} (${report.profile.version}) - ${report.profile.title}`);
  addRow("Referential source", report.profile.source?.type === "remote" && report.profile.source.url
    ? `remote (${report.profile.source.url})`
    : "embedded");
  addRow("Options", `PQC ${report.options?.pqc ? "enabled" : "disabled"} · DR ${report.options?.dr ? "enabled" : "disabled"}`);
  addRow("Recognized format", report.input.recognizedFormat ?? "none (unsupported)");
  addRow("Analysis status", report.analysisStatus);
  metaEl.append(dl);

  if (report.profile.fallbackToDefault && report.profile.requested !== DEFAULT_REFERENTIAL) {
    metaEl.append(el("p", { class: "alert error" },
      `Requested referential "${report.profile.requested}" is not available. The default referential was used.`));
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

  pqcEl.append(el("h3", {}, "Post-quantum readiness"));
  if (!report.options?.pqc) {
    pqcEl.append(el("p", {}, "PQC option disabled for this scan. No post-quantum rule was evaluated."));
  } else {
    const pqcFindings = report.findings.filter((f) => /^PQ-|^CNSA-/.test(f.ruleId));
    if (pqcFindings.length === 0) {
      pqcEl.append(el("p", {}, "No PQC rule applies to this input and referential."));
    } else {
      const ul = el("ul");
      for (const f of pqcFindings) {
        ul.append(el("li", {}, `${f.ruleId} (${f.status}, severity: ${f.severity}): ${f.detail}`));
      }
      pqcEl.append(ul);
    }
  }
  if (report.meta?.pqcNote && report.options?.pqc) {
    pqcEl.append(el("p", { class: "notice" }, report.meta.pqcNote));
  }
  if (report.options?.dr) {
    const drFindings = report.findings.filter((f) => /^DR-/.test(f.ruleId));
    pqcEl.append(el("h3", {}, "Restricted-diffusion hardening (DR)"));
    if (drFindings.length > 0) {
      const ul = el("ul");
      for (const f of drFindings) {
        ul.append(el("li", {}, `${f.ruleId} (${f.status}, severity: ${f.severity}): ${f.detail}`));
      }
      pqcEl.append(ul);
    } else {
      pqcEl.append(el("p", {}, "No DR rule applies to this input and referential."));
    }
  }

  if (report.skippedChecks.length > 0) {
    skippedEl.append(el("h3", {}, "Skipped, unsupported or inconclusive checks"));
    const ul = el("ul");
    for (const s of report.skippedChecks) {
      ul.append(el("li", {}, `${s.ruleId} (${s.status}): ${s.reason}`));
    }
    skippedEl.append(ul);
  }

  if (report.meta?.hooksNotExecuted) limitsEl.append(el("p", {}, report.meta.hooksNotExecuted));
  if (report.meta?.includesNotResolved) limitsEl.append(el("p", {}, report.meta.includesNotResolved));
  if (report.meta?.baselineNotApplicable) {
    limitsEl.append(el("p", { class: "notice" }, report.meta.baselineNotApplicable));
  }
  limitsEl.append(el("h3", {}, "Limitations"), el("p", { class: "notice" }, report.limitationNotice));
  reportSection.hidden = false;
  reportSection.scrollIntoView({ behavior: "smooth", block: "start" });
}
