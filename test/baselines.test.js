import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  analyze, REFERENTIALS, DEFAULT_REFERENTIAL, DEFAULT_OPTIONS, RULES_BY_ID,
} from "../src/core/index.js";
import { ROOT, fixture } from "./helpers.js";

const SWS = join(ROOT, "fixtures", "strongswan");
const sw = (name) => readFileSync(join(SWS, name), "utf8");
const find = (report, id) => report.findings.find((f) => f.ruleId === id);

test("referential registry has metadata, default and valid rules", () => {
  assert.equal(DEFAULT_REFERENTIAL, "default");
  assert.deepEqual(DEFAULT_OPTIONS, { pqc: true, dr: false });
  assert.equal(Object.keys(REFERENTIALS).length, 5);
  for (const id of ["default", "anssi", "nist", "bsi", "cnsa2"]) {
    assert.ok(REFERENTIALS[id], `${id} exists`);
  }
  for (const r of Object.values(REFERENTIALS)) {
    assert.ok(r.version && r.publisher && r.title, `${r.id} metadata`);
    assert.match(r.published, /^\d{4}-\d{2}-\d{2}$/);
    assert.match(r.retrieved, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(Array.isArray(r.rules) && r.rules.length > 0, `${r.id} rules`);
    for (const id of r.rules) assert.ok(RULES_BY_ID[id], `${r.id} references known rule ${id}`);
  }
});

test("default options enable PQC rules and disable DR rules", () => {
  const wg = analyze({ content: fixture("good.conf") });
  assert.deepEqual(wg.options, { pqc: true, dr: false });
  assert.equal(find(wg, "PQ-001").status, "pass");
  assert.equal(find(wg, "DR-001"), undefined);

  const strong = analyze({ content: sw("good.conf") });
  assert.equal(find(strong, "PQ-002").status, "warning");
  assert.equal(find(strong, "DR-002"), undefined);

  const noPqc = analyze({ content: fixture("good.conf") }, { pqc: false });
  assert.equal(find(noPqc, "PQ-001"), undefined);
  const withDr = analyze({ content: fixture("good.conf") }, { dr: true });
  assert.equal(find(withDr, "DR-001").status, "pass");
});

test("PQ-001 and PQ-002 follow the PQC option", () => {
  const wgWarn = analyze({ content: fixture("split-tunnel-no-psk.conf") });
  assert.equal(find(wgWarn, "PQ-001").status, "warning");

  const hybrid = analyze({ content: sw("pqc-hybrid.conf") });
  assert.equal(find(hybrid, "PQ-002").status, "pass");
  const implicit = analyze({ content: sw("good.conf").replace(/^\s*proposals = .*$/m, "") });
  assert.equal(find(implicit, "PQ-002").status, "warning");
  const noPqc = analyze({ content: sw("good.conf") }, { pqc: false });
  assert.equal(find(noPqc, "PQ-002"), undefined);
});

test("ANSSI, NIST and BSI alignment rules pass strong proposals and fail weak ones", () => {
  for (const [referential, ruleId] of [["anssi", "ANSSI-001"], ["nist", "NIST-001"], ["bsi", "BSI-001"]]) {
    const report = analyze({ content: sw("cnsa2-aligned.conf") }, { referential });
    assert.equal(report.profile.id, referential);
    assert.equal(find(report, ruleId).status, "pass", `${referential} passes`);
    assert.equal(find(report, "PQ-002").status, "pass", `${referential} PQC passes`);
    const weak = analyze({ content: sw("weak-algorithms.conf") }, { referential });
    assert.equal(find(weak, ruleId).status, "fail", `${referential} fails weak`);
  }
});

test("alignment profiles differ: BSI rejects CBC, ANSSI and NIST accept it", () => {
  const cbc = sw("cnsa2-aligned.conf").replace(
    "proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024",
    "proposals = aes256-sha256-prfsha256-ecp384",
  );
  assert.equal(find(analyze({ content: cbc }, { referential: "anssi" }), "ANSSI-001").status, "pass");
  assert.equal(find(analyze({ content: cbc }, { referential: "nist" }), "NIST-001").status, "pass");
  assert.equal(find(analyze({ content: cbc }, { referential: "bsi" }), "BSI-001").status, "fail");
});

test("cnsa2 requires ML-KEM-1024 only when the PQC option is enabled", () => {
  const withMlkem = analyze({ content: sw("cnsa2-aligned.conf") }, { referential: "cnsa2" });
  assert.equal(withMlkem.profile.id, "cnsa2");
  for (const id of ["SW-001", "SW-002", "SW-003", "SW-004", "PQ-002", "CNSA-001"]) {
    assert.equal(find(withMlkem, id).status, "pass", `${id} should pass`);
  }

  const hybrid768 = analyze({ content: sw("pqc-hybrid.conf") }, { referential: "cnsa2" });
  assert.equal(find(hybrid768, "CNSA-001").status, "fail");
  assert.ok(find(hybrid768, "CNSA-001").evidence.some((e) => /mlkem1024/.test(e.text)));

  const classical = sw("cnsa2-aligned.conf").replace(
    "proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024",
    "proposals = aes256gcm16-prfsha384-ecp384",
  );
  const pqcOn = analyze({ content: classical }, { referential: "cnsa2", pqc: true });
  assert.equal(find(pqcOn, "CNSA-001").status, "fail");
  const pqcOff = analyze({ content: classical }, { referential: "cnsa2", pqc: false });
  assert.equal(find(pqcOff, "CNSA-001").status, "pass");
  assert.equal(find(pqcOff, "PQ-002"), undefined);
});

test("a referential without rules for the format is unsupported, not a pass", () => {
  for (const options of [{}, { pqc: true }, { dr: true }]) {
    const report = analyze({ content: fixture("good.conf") }, { referential: "cnsa2", ...options });
    assert.equal(report.input.recognizedFormat, "wireguard");
    assert.equal(report.analysisStatus, "unsupported");
    assert.equal(report.findings.length, 0);
    assert.ok(report.skippedChecks.length > 0);
    assert.match(report.meta.baselineNotApplicable, /cnsa2/);
  }
});

test("DR option adds restricted-diffusion rules for both formats", () => {
  const wgPass = analyze({ content: fixture("good.conf") }, { dr: true });
  assert.equal(find(wgPass, "DR-001").status, "pass");
  const wgFail = analyze({ content: fixture("split-tunnel-no-psk.conf") }, { dr: true });
  assert.equal(find(wgFail, "DR-001").status, "fail");
  assert.ok(find(wgFail, "DR-001").evidence.some((e) => /PresharedKey/.test(e.text)));
  const wgMode = analyze({ content: fixture("good.conf"), filename: "good.conf", fileMode: 0o644 }, { dr: true });
  assert.equal(find(wgMode, "DR-001").status, "fail");
  assert.ok(find(wgMode, "DR-001").evidence.some((e) => /File mode 644/.test(e.text)));

  const swPass = analyze({ content: sw("cnsa2-aligned.conf") }, { dr: true });
  assert.equal(find(swPass, "DR-002").status, "pass");
  const swWeak = analyze({ content: sw("weak-algorithms.conf") }, { dr: true });
  assert.equal(find(swWeak, "DR-002").status, "fail");
  const swPsk = analyze({ content: sw("good.conf").replace("auth = pubkey", "auth = psk") }, { dr: true });
  assert.equal(find(swPsk, "DR-002").status, "fail");
  assert.ok(find(swPsk, "DR-002").evidence.some((e) => /PSK/.test(e.text)));
  const noDr = analyze({ content: sw("weak-algorithms.conf") });
  assert.equal(find(noDr, "DR-002"), undefined);
});

test("referential option aliases work and unknown names fall back to default", () => {
  const viaProfile = analyze({ content: sw("cnsa2-aligned.conf") }, { profile: "cnsa2" });
  const viaBaseline = analyze({ content: sw("cnsa2-aligned.conf") }, { baseline: "cnsa2" });
  const viaReferential = analyze({ content: sw("cnsa2-aligned.conf") }, { referential: "cnsa2" });
  assert.deepEqual(viaReferential, viaProfile);
  assert.deepEqual(viaReferential, viaBaseline);
  const unknown = analyze({ content: sw("good.conf") }, { referential: "nope" });
  assert.equal(unknown.profile.id, "default");
  assert.equal(unknown.profile.requested, "nope");
  assert.equal(unknown.profile.fallbackToDefault, true);
});
