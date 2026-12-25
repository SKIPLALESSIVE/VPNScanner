import test from "node:test";
import assert from "node:assert/strict";
import { analyze, RULES } from "../src/core/engine.js";
import { fixture, PRIVATE_KEY, PUBLIC_KEY, PSK } from "./helpers.js";

const find = (report, id) => report.findings.find((f) => f.ruleId === id);

test("good fixture passes every structural rule", () => {
  const report = analyze({ content: fixture("good.conf"), filename: "good.conf" });
  assert.equal(report.analysisStatus, "completed");
  for (const id of ["WG-001", "WG-002", "WG-003", "WG-004", "WG-006", "WG-007"]) {
    assert.equal(find(report, id).status, "pass", `${id} should pass`);
  }
  assert.equal(find(report, "WG-005").status, "not_applicable");
  assert.match(report.limitationNotice, /not a security or compliance guarantee/i);
  for (const id of ["scannerVersion", "ruleSetVersion", "ruleSetId", "profile"]) {
    assert.ok(report[id], `report.${id} is required`);
  }
});

test("WG-001 fails without a private key and passes with a valid one", () => {
  const bad = analyze({ content: fixture("missing-privatekey.conf") });
  assert.equal(find(bad, "WG-001").status, "fail");
  const good = analyze({ content: fixture("good.conf") });
  assert.equal(find(good, "WG-001").status, "pass");
});

test("WG-002 warns when a peer has no preshared key", () => {
  const report = analyze({ content: fixture("split-tunnel-no-psk.conf") });
  assert.equal(find(report, "WG-002").status, "warning");
  assert.equal(find(report, "WG-003").status, "pass");
});

test("WG-003 warns on full tunnel without DNS", () => {
  const report = analyze({ content: fixture("full-tunnel-no-dns.conf") });
  assert.equal(find(report, "WG-003").status, "warning");
  const good = analyze({ content: fixture("good.conf") });
  assert.equal(find(good, "WG-003").status, "pass");
});

test("WG-004 is inconclusive on duplicate directives", () => {
  const report = analyze({ content: fixture("duplicate-directive.conf") });
  assert.equal(find(report, "WG-004").status, "inconclusive");
  assert.equal(report.analysisStatus, "inconclusive");
  assert.ok(report.skippedChecks.some((s) => s.ruleId === "WG-004"));
});

test("WG-005 checks file permissions when metadata is supplied", () => {
  const content = fixture("good.conf");
  assert.equal(find(analyze({ content }, {}), "WG-005").status, "not_applicable");
  const loose = analyze({ content, filename: "good.conf", fileMode: 0o644 });
  assert.equal(find(loose, "WG-005").status, "warning");
  const tight = analyze({ content, filename: "good.conf", fileMode: 0o600 });
  assert.equal(find(tight, "WG-005").status, "pass");
});

test("WG-006 marks unknown directives as unsupported", () => {
  const report = analyze({ content: fixture("malformed.conf") });
  assert.equal(find(report, "WG-006").status, "unsupported");
  assert.ok(report.skippedChecks.some((s) => s.ruleId === "WG-006"));
});

test("WG-007 fails when a peer lacks AllowedIPs", () => {
  const report = analyze({ content: fixture("peer-missing-allowedips.conf") });
  assert.equal(find(report, "WG-007").status, "fail");
  assert.equal(find(report, "WG-007").evidence.length, 1);
});

test("multiple peers with one missing preshared key are counted", () => {
  const content = `[Interface]
PrivateKey = ${PRIVATE_KEY}
DNS = 10.0.0.1
Address = 10.0.0.2/32

[Peer]
PublicKey = ${PUBLIC_KEY}
PresharedKey = ${PSK}
AllowedIPs = 0.0.0.0/0

[Peer]
PublicKey = ${PUBLIC_KEY}
AllowedIPs = 10.0.0.0/24
`;
  const report = analyze({ content });
  const wg002 = find(report, "WG-002");
  assert.equal(wg002.status, "warning");
  assert.equal(wg002.evidence.length, 1);
  assert.match(wg002.detail, /1 of 2/);
});

test("unknown input format is unsupported, not a pass", () => {
  const report = analyze({ content: "just some random text\n", filename: "notes.txt" });
  assert.equal(report.input.recognizedFormat, null);
  assert.equal(report.analysisStatus, "unsupported");
  assert.equal(report.findings.length, 0);
  assert.ok(report.skippedChecks.length > 0);
});

test("an unknown profile falls back to default and records the fallback", () => {
  const report = analyze({ content: fixture("good.conf") }, { profile: "does-not-exist" });
  assert.equal(report.profile.id, "default");
  assert.equal(report.profile.requested, "does-not-exist");
  assert.equal(report.profile.fallbackToDefault, true);
});

test("every evaluated rule has a definition with sources and remediation", () => {
  const ids = RULES.map((r) => r.id);
  assert.deepEqual(ids, [
    "WG-001", "WG-002", "WG-003", "WG-004", "WG-005", "WG-006", "WG-007",
    "SW-001", "SW-002", "SW-003", "SW-004", "SW-005", "SW-006", "SW-007",
    "PQ-001", "PQ-002", "CNSA-001", "ANSSI-001", "NIST-001", "BSI-001",
    "DR-001", "DR-002",
    "FG-001", "FG-002", "FG-003", "FG-004", "FG-005", "FG-006",
    "PF-001", "PF-002", "PF-003", "PF-004", "PF-005", "PF-006",
  ]);
  assert.ok(RULES.every((r) => ["wireguard", "strongswan", "fortigate", "pfsense"].includes(r.appliesTo)));
  for (const r of RULES) {
    assert.ok(r.title && r.severity && r.condition && r.limitations);
    assert.ok(r.impact && r.remediation);
    assert.ok(Array.isArray(r.references) && r.references.length > 0);
    for (const ref of r.references) assert.match(ref.retrieved, /^\d{4}-\d{2}-\d{2}$/);
  }
});
