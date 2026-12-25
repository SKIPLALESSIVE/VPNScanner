import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { analyze, BASELINES, DEFAULT_BASELINE, RULES_BY_ID } from "../src/core/index.js";
import { ROOT, fixture } from "./helpers.js";

const SWS = join(ROOT, "fixtures", "strongswan");
const sw = (name) => readFileSync(join(SWS, name), "utf8");
const find = (report, id) => report.findings.find((f) => f.ruleId === id);

test("default baseline exists and every baseline has version metadata and valid rules", () => {
  assert.equal(DEFAULT_BASELINE, "default");
  assert.ok(BASELINES.default);
  for (const b of Object.values(BASELINES)) {
    assert.ok(b.version && b.publisher && b.title, `${b.id} metadata`);
    assert.match(b.published, /^\d{4}-\d{2}-\d{2}$/);
    assert.match(b.retrieved, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(Array.isArray(b.rules) && b.rules.length > 0, `${b.id} rules`);
    for (const id of b.rules) assert.ok(RULES_BY_ID[id], `${b.id} references known rule ${id}`);
  }
});

test("default baseline evaluates the PQC rules for the detected format", () => {
  const wg = analyze({ content: fixture("good.conf") });
  assert.equal(find(wg, "PQ-001").status, "pass");
  assert.equal(find(wg, "CNSA-001"), undefined);

  const strong = analyze({ content: sw("good.conf") });
  assert.equal(find(strong, "PQ-002").status, "warning");
  assert.equal(find(strong, "CNSA-001"), undefined);
});

test("PQ-001 warns when a WireGuard peer has no preshared key", () => {
  const report = analyze({ content: fixture("split-tunnel-no-psk.conf") });
  assert.equal(find(report, "PQ-001").status, "warning");
  assert.equal(find(report, "PQ-001").evidence.length, 1);
});

test("PQ-002 passes with a hybrid ML-KEM proposal and warns on default proposals", () => {
  const hybrid = analyze({ content: sw("pqc-hybrid.conf") });
  assert.equal(find(hybrid, "PQ-002").status, "pass");

  const implicit = analyze({ content: sw("good.conf").replace(/^\s*proposals = .*$/m, "") });
  assert.equal(find(implicit, "PQ-002").status, "warning");
});

test("cnsa2 baseline aligns with CNSA 2.0 keywords and fails non-aligned proposals", () => {
  const aligned = analyze({ content: sw("cnsa2-aligned.conf") }, { baseline: "cnsa2" });
  assert.equal(aligned.profile.id, "cnsa2");
  assert.equal(aligned.profile.fallbackToDefault, false);
  for (const id of ["SW-001", "SW-002", "SW-003", "SW-004", "PQ-002", "CNSA-001"]) {
    assert.equal(find(aligned, id).status, "pass", `${id} should pass`);
  }
  assert.deepEqual(aligned.findings.map((f) => f.ruleId),
    ["SW-001", "SW-002", "SW-003", "SW-004", "PQ-002", "CNSA-001"]);

  const hybrid768 = analyze({ content: sw("pqc-hybrid.conf") }, { baseline: "cnsa2" });
  assert.equal(find(hybrid768, "CNSA-001").status, "fail");
  assert.ok(find(hybrid768, "CNSA-001").evidence.some((e) => /mlkem1024/.test(e.text)));

  const defaults = analyze({ content: sw("good.conf") }, { baseline: "cnsa2" });
  assert.equal(find(defaults, "CNSA-001").status, "fail");
});

test("a baseline without rules for the format is unsupported, not a pass", () => {
  const report = analyze({ content: fixture("good.conf") }, { baseline: "cnsa2" });
  assert.equal(report.input.recognizedFormat, "wireguard");
  assert.equal(report.analysisStatus, "unsupported");
  assert.equal(report.findings.length, 0);
  assert.ok(report.skippedChecks.length === BASELINES.cnsa2.rules.length);
  assert.match(report.meta.baselineNotApplicable, /cnsa2/);
});

test("pqc baseline keeps only cryptographic and PQC readiness rules", () => {
  const report = analyze({ content: sw("good.conf") }, { baseline: "pqc" });
  assert.deepEqual(report.findings.map((f) => f.ruleId),
    ["SW-001", "SW-002", "SW-003", "SW-004", "PQ-002"]);
  const wg = analyze({ content: fixture("good.conf") }, { baseline: "pqc" });
  assert.deepEqual(wg.findings.map((f) => f.ruleId),
    ["WG-001", "WG-002", "WG-003", "WG-004", "WG-007", "PQ-001"]);
});

test("baseline option is accepted as an alias of profile and unknown names fall back", () => {
  const viaProfile = analyze({ content: sw("cnsa2-aligned.conf") }, { profile: "cnsa2" });
  const viaBaseline = analyze({ content: sw("cnsa2-aligned.conf") }, { baseline: "cnsa2" });
  assert.deepEqual(viaBaseline, viaProfile);
  const unknown = analyze({ content: sw("good.conf") }, { baseline: "nope" });
  assert.equal(unknown.profile.id, "default");
  assert.equal(unknown.profile.requested, "nope");
  assert.equal(unknown.profile.fallbackToDefault, true);
});
