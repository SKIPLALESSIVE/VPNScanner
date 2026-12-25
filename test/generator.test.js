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
    "fortigate-site-to-site", "pfsense-site-to-site",
  ]);
  for (const t of TEMPLATES) {
    const referential = t.format === "wireguard" ? "anssi" : "nist";
    const res = generateConfig(t.id, { referential });
    assert.equal(res.ok, true, t.id);
    assert.equal(res.template, t.id);
    assert.equal(res.referential, referential);
    assert.deepEqual(res.options, { pqc: true, dr: false });
    assert.match(res.content, /<REPLACE_WITH_/);
    assert.equal(res.content.includes(PRIVATE_KEY), false);
    assert.equal(res.content.includes(PSK), false);
  }
});

test("generator rejects unknown templates, unknown referentials and mismatches", () => {
  assert.equal(generateConfig("nope", { referential: "default" }).ok, false);
  assert.equal(generateConfig("wireguard-client", { referential: "nope" }).ok, false);
  assert.equal(generateConfig("wireguard-client", { referential: "cnsa2" }).ok, false);
  assert.equal(generateConfig("strongswan-site-to-site", { referential: "bogus" }).ok, false);
  assert.equal(generateConfig("strongswan-site-to-site", { referential: "cnsa2" }).ok, true);
  assert.equal(generateConfig("fortigate-site-to-site", { referential: "cnsa2" }).ok, false);
  assert.equal(generateConfig("pfsense-site-to-site", { referential: "cnsa2" }).ok, false);
  assert.equal(generateConfig("fortigate-site-to-site").ok, true);
  assert.equal(generateConfig("pfsense-site-to-site").ok, true);
});

test("generated strongSwan template passes each referential and option combination", () => {
  for (const referential of ["default", "anssi", "nist", "bsi", "cnsa2"]) {
    for (const pqc of [true, false]) {
      for (const dr of [true, false]) {
        const res = generateConfig("strongswan-site-to-site", { referential, pqc, dr });
        assert.equal(res.ok, true, `${referential}/${pqc}/${dr}`);
        assert.deepEqual(res.options, { pqc, dr });
        const report = analyze({ content: res.content }, { referential, pqc, dr });
        assert.equal(report.analysisStatus, "completed", `${referential}/${pqc}/${dr}`);
        for (const id of ["SW-001", "SW-002", "SW-003", "SW-004", "SW-006", "SW-007"]) {
          assert.equal(find(report, id).status, "pass", `${referential}/${pqc}/${dr}: ${id}`);
        }
        assert.equal(find(report, "SW-005").status, "not_applicable");
        if (pqc) assert.equal(find(report, "PQ-002").status, "pass");
        else assert.equal(find(report, "PQ-002"), undefined);
        if (dr) assert.equal(find(report, "DR-002").status, "pass");
        else assert.equal(find(report, "DR-002"), undefined);
        const alignId = { anssi: "ANSSI-001", nist: "NIST-001", bsi: "BSI-001", cnsa2: "CNSA-001" }[referential];
        if (alignId) assert.equal(find(report, alignId).status, "pass", `${referential}: ${alignId}`);
        if (pqc) {
          assert.match(res.content, referential === "cnsa2" ? /ke1_mlkem1024/ : /ke1_mlkem768/);
        } else {
          assert.equal(/mlkem/.test(res.content), false);
        }
      }
    }
  }
});

test("generated WireGuard templates pass each allowed referential and option combination", () => {
  for (const id of ["wireguard-client", "wireguard-site-to-site"]) {
    for (const referential of ["default", "anssi", "nist", "bsi"]) {
      for (const pqc of [true, false]) {
        for (const dr of [true, false]) {
          const res = generateConfig(id, { referential, pqc, dr });
          const filled = fillWireGuardPlaceholders(res.content);
          const report = analyze({ content: filled }, { referential, pqc, dr });
          assert.equal(report.analysisStatus, "completed", `${id}/${referential}/${pqc}/${dr}`);
          for (const ruleId of ["WG-001", "WG-002", "WG-003", "WG-004", "WG-006", "WG-007"]) {
            assert.equal(find(report, ruleId).status, "pass", `${id}/${referential}: ${ruleId}`);
          }
          assert.equal(find(report, "WG-005").status, "not_applicable");
          if (pqc) assert.equal(find(report, "PQ-001").status, "pass");
          else assert.equal(find(report, "PQ-001"), undefined);
          if (dr) assert.equal(find(report, "DR-001").status, "pass");
          else assert.equal(find(report, "DR-001"), undefined);
        }
      }
    }
  }
});

test("generated FortiGate and pfSense/OPNsense templates pass default and aligned referentials", () => {
  const cases = [
    { id: "fortigate-site-to-site", rules: ["FG-001", "FG-002", "FG-003", "FG-005", "FG-006"], na: "FG-004" },
    { id: "pfsense-site-to-site", rules: ["PF-001", "PF-002", "PF-003", "PF-005", "PF-006"], na: "PF-004" },
  ];
  for (const c of cases) {
    for (const referential of ["default", "anssi", "nist", "bsi"]) {
      for (const pqc of [true, false]) {
        for (const dr of [true, false]) {
          const res = generateConfig(c.id, { referential, pqc, dr });
          assert.equal(res.ok, true, `${c.id}/${referential}`);
          assert.match(res.content, /<REPLACE_WITH_/);
          const report = analyze({ content: res.content }, { referential, pqc, dr });
          assert.equal(report.analysisStatus, "completed", `${c.id}/${referential}/${pqc}/${dr}`);
          for (const ruleId of c.rules) {
            assert.equal(find(report, ruleId).status, "pass", `${c.id}/${referential}: ${ruleId}`);
          }
          assert.equal(find(report, c.na).status, "not_applicable", `${c.id}/${referential}: ${c.na}`);
          assert.equal(report.findings.some((f) => /^PQ-|^DR-/.test(f.ruleId)), false);
        }
      }
    }
  }
});

test("generated WireGuard templates are rejected while placeholders remain", () => {
  const res = generateConfig("wireguard-client", { referential: "default" });
  const report = analyze({ content: res.content });
  assert.equal(find(report, "WG-001").status, "fail");
  assert.equal(report.analysisStatus, "inconclusive");
});
