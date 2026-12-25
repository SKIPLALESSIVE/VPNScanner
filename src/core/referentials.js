import { REFERENTIALS, RULE_SET } from "./version.js";
import { RULES_BY_ID } from "./rules.js";

// Remote referentials carry metadata and rule identifiers only. They never
// carry executable code, regular expressions or configuration content.
// The manifest is validated strictly and is never written to disk.

export const MANIFEST_SCHEMA_VERSION = 1;
export const DEFAULT_FETCH_TIMEOUT_MS = 3000;
export const DEFAULT_MAX_BYTES = 256 * 1024;

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const ALLOWED_RULES = new Set(Object.keys(RULES_BY_ID));
const MAX_REFERENTIALS = 32;
const MAX_RULES = 64;
const MAX_SOURCES = 10;

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function boundedString(value, max, { required = true } = {}) {
  if (value === undefined || value === null) return required ? null : "";
  if (typeof value !== "string") return null;
  const s = value.trim();
  if (required && s.length === 0) return null;
  if (s.length > max) return null;
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(s)) return null;
  return s;
}

function validDate(value) {
  if (typeof value !== "string" || !DATE_RE.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === value;
}

function validateSource(source) {
  if (!isPlainObject(source)) return { ok: false, error: "A source must be an object." };
  const title = boundedString(source.title, 200);
  if (!title) return { ok: false, error: "A source title is missing or too long." };
  const url = boundedString(source.url, 500);
  if (!url) return { ok: false, error: `Source \"${title}\" has no URL.` };
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, error: `Source \"${title}\" has an invalid URL.` };
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    return { ok: false, error: `Source \"${title}\" URL must use https without credentials.` };
  }
  return { ok: true, source: { title, url } };
}

export function validateReferentialEntry(raw, expectedId = null, { allowDefault = false } = {}) {
  if (!isPlainObject(raw)) return { ok: false, error: "A referential entry must be an object." };
  if (typeof raw.id !== "string" || !ID_RE.test(raw.id)) {
    return { ok: false, error: "A referential id is missing or invalid." };
  }
  if (raw.id === "default" && !allowDefault) {
    return { ok: false, error: "The \"default\" referential is built in and cannot be replaced remotely." };
  }
  if (expectedId !== null && raw.id !== expectedId) {
    return { ok: false, error: `Referential key \"${expectedId}\" does not match id \"${raw.id}\".` };
  }
  const fields = {
    short: boundedString(raw.short, 24),
    label: boundedString(raw.label, 64),
    version: boundedString(raw.version, 32),
    publisher: boundedString(raw.publisher, 160),
    title: boundedString(raw.title, 200),
  };
  for (const [name, value] of Object.entries(fields)) {
    if (!value) return { ok: false, error: `Referential \"${raw.id}\" has a missing or invalid ${name}.` };
  }
  const description = boundedString(raw.description, 500, { required: false });
  if (description === null) return { ok: false, error: `Referential \"${raw.id}\" has an invalid description.` };
  if (!validDate(raw.published)) return { ok: false, error: `Referential \"${raw.id}\" has an invalid published date.` };
  if (!validDate(raw.retrieved)) return { ok: false, error: `Referential \"${raw.id}\" has an invalid retrieved date.` };
  const ruleSet = raw.ruleSet === undefined ? RULE_SET.id : boundedString(raw.ruleSet, 32);
  if (!ruleSet || ruleSet !== RULE_SET.id) {
    return { ok: false, error: `Referential \"${raw.id}\" must use rule set \"${RULE_SET.id}\".` };
  }
  if (!Array.isArray(raw.rules) || raw.rules.length === 0 || raw.rules.length > MAX_RULES) {
    return { ok: false, error: `Referential \"${raw.id}\" must declare 1 to ${MAX_RULES} rules.` };
  }
  const rules = [];
  for (const ruleId of raw.rules) {
    if (typeof ruleId !== "string" || !ALLOWED_RULES.has(ruleId)) {
      return { ok: false, error: `Referential \"${raw.id}\" lists an unknown rule identifier.` };
    }
    if (!rules.includes(ruleId)) rules.push(ruleId);
  }
  let sources = [];
  if (raw.sources !== undefined) {
    if (!Array.isArray(raw.sources) || raw.sources.length > MAX_SOURCES) {
      return { ok: false, error: `Referential \"${raw.id}\" must declare at most ${MAX_SOURCES} sources.` };
    }
    sources = [];
    for (const source of raw.sources) {
      const checked = validateSource(source);
      if (!checked.ok) return { ok: false, error: `Referential \"${raw.id}\": ${checked.error}` };
      sources.push(checked.source);
    }
  }
  return {
    ok: true,
    entry: {
      id: raw.id,
      short: fields.short,
      label: fields.label,
      description,
      version: fields.version,
      publisher: fields.publisher,
      title: fields.title,
      published: raw.published,
      retrieved: raw.retrieved,
      ruleSet,
      rules,
      sources,
    },
  };
}

export function validateReferentialManifest(raw, { allowDefault = false } = {}) {
  if (!isPlainObject(raw)) return { ok: false, error: "The referential manifest must be a JSON object." };
  if (raw.schemaVersion !== MANIFEST_SCHEMA_VERSION) {
    return { ok: false, error: `Unsupported manifest schemaVersion. Expected ${MANIFEST_SCHEMA_VERSION}.` };
  }
  if (raw.generated !== undefined && !validDate(raw.generated)) {
    return { ok: false, error: "The manifest generated date is invalid." };
  }
  if (raw.ruleSet !== undefined) {
    if (!isPlainObject(raw.ruleSet) || raw.ruleSet.id !== RULE_SET.id ||
        typeof raw.ruleSet.version !== "string" || raw.ruleSet.version.length === 0 ||
        raw.ruleSet.version.length > 32 || !validDate(raw.ruleSet.published)) {
      return { ok: false, error: "The manifest ruleSet block is invalid." };
    }
  }
  if (!Array.isArray(raw.referentials) || raw.referentials.length === 0 || raw.referentials.length > MAX_REFERENTIALS) {
    return { ok: false, error: `The manifest must list 1 to ${MAX_REFERENTIALS} referentials.` };
  }
  const referentials = {};
  for (const item of raw.referentials) {
    const checked = validateReferentialEntry(item, null, { allowDefault });
    if (!checked.ok) return checked;
    if (Object.prototype.hasOwnProperty.call(referentials, checked.entry.id)) {
      return { ok: false, error: `Referential \"${checked.entry.id}\" is listed more than once.` };
    }
    referentials[checked.entry.id] = checked.entry;
  }
  return { ok: true, referentials };
}

// Builds the active registry: embedded referentials, overlaid with validated
// remote entries. \"default\" always stays embedded so a fallback is available.
export function buildRegistry(remoteReferentials = null) {
  const registry = { ...REFERENTIALS };
  if (isPlainObject(remoteReferentials)) {
    for (const [key, entry] of Object.entries(remoteReferentials)) {
      const checked = validateReferentialEntry(entry, key);
      if (checked.ok) registry[key] = checked.entry;
    }
  }
  registry.default = REFERENTIALS.default;
  return registry;
}

export function embeddedManifestPayload(registry = REFERENTIALS) {
  return {
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    generated: RULE_SET.published,
    ruleSet: { ...RULE_SET },
    referentials: Object.values(registry).map((r) => ({
      id: r.id,
      short: r.short,
      label: r.label,
      description: r.description ?? "",
      version: r.version,
      publisher: r.publisher,
      title: r.title,
      published: r.published,
      retrieved: r.retrieved,
      ruleSet: r.ruleSet ?? RULE_SET.id,
      rules: [...r.rules],
      sources: (r.sources ?? []).map((s) => ({ ...s })),
    })),
  };
}

export function validateReferentialUrl(url, { allowLocalHttp = true } = {}) {
  if (typeof url !== "string" || url.trim().length === 0 || url.length > 500) {
    return { ok: false, error: "The referential URL is empty or too long." };
  }
  let parsed;
  try {
    parsed = new URL(url.trim());
  } catch {
    return { ok: false, error: "The referential URL is invalid." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "The referential URL must not contain credentials." };
  }
  parsed.hash = "";
  if (parsed.protocol === "https:") {
    return { ok: true, url: parsed.toString() };
  }
  if (allowLocalHttp && parsed.protocol === "http:" &&
      ["127.0.0.1", "localhost", "[::1]", "::1"].includes(parsed.hostname)) {
    return { ok: true, url: parsed.toString() };
  }
  return { ok: false, error: "The referential URL must use https (http is accepted only on loopback)." };
}

// Fetches and validates a manifest. It sends a GET request with no body, no
// credentials and no user configuration. Nothing is persisted.
export async function fetchReferentialManifest(url, options = {}) {
  const checkedUrl = validateReferentialUrl(url, { allowLocalHttp: options.allowLocalHttp !== false });
  if (!checkedUrl.ok) return { ok: false, error: checkedUrl.error };
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    return { ok: false, error: "No fetch implementation is available in this environment." };
  }
  const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 10000) : DEFAULT_FETCH_TIMEOUT_MS;
  const maxBytes = Number.isFinite(options.maxBytes) && options.maxBytes > 0
    ? Math.min(options.maxBytes, 1024 * 1024) : DEFAULT_MAX_BYTES;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetchImpl(checkedUrl.url, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "follow",
      credentials: "omit",
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    const timedOut = err && (err.name === "AbortError" || controller.signal.aborted);
    return { ok: false, error: timedOut ? "The referential fetch timed out." : "The referential fetch failed." };
  }
  clearTimeout(timer);
  if (!response || !response.ok) {
    return { ok: false, error: `The referential server returned HTTP ${response?.status ?? "error"}.` };
  }
  const finalUrl = validateReferentialUrl(response.url || checkedUrl.url, { allowLocalHttp: options.allowLocalHttp !== false });
  if (!finalUrl.ok) return { ok: false, error: "The referential server redirected to a disallowed URL." };
  const declaredLength = Number(response.headers?.get?.("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    return { ok: false, error: "The referential manifest is too large." };
  }
  let text;
  try {
    text = await response.text();
  } catch {
    return { ok: false, error: "The referential manifest could not be read." };
  }
  if (new TextEncoder().encode(text).length > maxBytes) {
    return { ok: false, error: "The referential manifest is too large." };
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, error: "The referential manifest is not valid JSON." };
  }
  const validated = validateReferentialManifest(parsed);
  if (!validated.ok) return { ok: false, error: validated.error };
  return { ok: true, referentials: validated.referentials, url: finalUrl.url };
}
