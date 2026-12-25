import test from "node:test";
import assert from "node:assert/strict";
import { analyze, generateConfig, TEMPLATES } from "../src/core/index.js";
import { PRIVATE_KEY, PUBLIC_KEY, PSK } from "./helpers.js";

const find = (report, id) => report.findings.find((f) => f.ruleId === id);

function fillWireGuardPlaceholders(content) {
  return content.replace(/<REPLACE_WITH_[A-Z0-9_]*PRIVATE_KEY>/g, PRIVATE_KEY)
    .replace(/<REPLACE_WITH_[A-Z0-9_]*PUBLIC_KEY>/g, PUBLIC_KEY)
    .replace(/<REPLACE_WITH_[A-Z0-9_]*PRESHARED_KEY>/g, PSK);
}

test("templates are listed and generate placeholder-only configurations", () => {
  assert.deepEqual(TEMPLATES.map((t) => t.id), [
    "wireguard-client", "wireguard-site-to-site", "strongswan-site-to-site",
  ]);
  for (const t of TEMPLATES) {
    const baseline = t.format === "wireguard" ? "wireguard" : "strongswan";
    const res = generateConfig(t.id, { baseline });
    assert.equal(res.ok, true, t.id);
    assert.equal(res.template, t.id);
    assert.equal(res.baseline, baseline);
    assert.match(res.content, /<REPLACE_WITH_/);
    assert.equal(res.content.includes(PRIVATE_KEY), false);
    assert.equal(res.content.includes(PSK), false);
  }
});

test("generator rejects unknown templates, unknown baselines and mismatched baselines", () => {
  assert.equal(generateConfig("nope", { baseline: "default" }).ok, false);
  assert.equal(generateConfig("wireguard-client", { baseline: "nope" }).ok, false);
  assert.equal(generateConfig("wireguard-client", { baseline: "cnsa2" }).ok, false);
  assert.equal(generateConfig("strongswan-site-to-site", { baseline: "wireguard" }).ok, false);
  assert.equal(generateConfig("strongswan-site-to-site", { baseline: "cnsa2" }).ok, true);
});

test("generated strongSwan template passes SW and PQC rules for default, pqc and cnsa2", () => {
  for (const baseline of ["default", "pqc", "cnsa2"]) {
    const res = generateConfig("strongswan-site-to-site", { baseline });
    const report = analyze({ content: res.content }, { baseline });
    assert.equal(report.analysisStatus, "completed", baseline);
    for (const id of ["SW-001", "SW-002", "SW-003", "SW-004", "PQ-002"]) {
      assert.equal(find(report, id).status, "pass", `${baseline}: ${id}`);
    }
    if (baseline === "cnsa2") {
      assert.equal(find(report, "CNSA-001").status, "pass");
      assert.match(res.content, /mlkem1024/);
    } else {
      assert.match(res.content, /mlkem768/);
    }
    if (baseline === "default") {
      assert.equal(find(report, "SW-005").status, "not_applicable");
      assert.equal(find(report, "SW-006").status, "pass");
      assert.equal(find(report, "SW-007").status, "pass");
    }
  }
});

test("generated WireGuard templates pass WG and PQ rules once placeholders are replaced", () => {
  for (const id of ["wireguard-client", "wireguard-site-to-site"]) {
    for (const baseline of ["default", "pqc"]) {
      const res = generateConfig(id, { baseline });
      const filled = fillWireGuardPlaceholders(res.content);
      const report = analyze({ content: filled }, { baseline });
      assert.equal(report.analysisStatus, "completed", `${id}/${baseline}`);
      for (const ruleId of ["WG-001", "WG-002", "WG-003", "WG-004", "WG-007", "PQ-001"]) {
        assert.equal(find(report, ruleId).status, "pass", `${id}/${baseline}: ${ruleId}`);
      }
      if (baseline === "default") {
        assert.equal(find(report, "WG-006").status, "pass");
        assert.equal(find(report, "WG-005").status, "not_applicable");
      }
    }
  }
});

test("generated WireGuard templates are rejected while placeholders remain", () => {
  const res = generateConfig("wireguard-client", { baseline: "default" });
  const report = analyze({ content: res.content });
  assert.equal(find(report, "WG-001").status, "fail");
  assert.equal(report.analysisStatus, "inconclusive");
});
