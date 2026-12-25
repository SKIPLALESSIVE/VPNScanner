import test from "node:test";
import assert from "node:assert/strict";
import { analyze } from "../src/core/engine.js";
import { formatTextReport } from "../src/core/report.js";
import { fixture, assertNoSecrets } from "./helpers.js";

const find = (report, id) => report.findings.find((f) => f.ruleId === id);

test("text report is deterministic and contains no secrets", () => {
  const content = fixture("good.conf");
  const a = formatTextReport(analyze({ content, filename: "good.conf" }));
  const b = formatTextReport(analyze({ content, filename: "good.conf" }));
  assert.equal(a, b);
  for (const s of ["c3ludGhldGljLXByaXZhdGUta2V5LWZpeHR1cmUtMDE=", "c3ludGhldGljLXByZXNoYXJlZC1rZXktZml4dHVyZQA="]) {
    assert.ok(!a.includes(s), "secret leaked into text report");
  }
  assert.match(a, /Scanner version:/);
  assert.match(a, /Rule set:/);
  assert.match(a, /Referential:/);
  assert.match(a, /Options: PQC enabled, DR disabled/);
  assert.match(a, /Analysis status:/);
  assert.match(a, /Limitations/);
  assert.match(a, /static analysis is not a security or compliance guarantee/i);
});

test("text report of a malformed input stays safe and redacted", () => {
  const content = "[Interface]\nPrivateKey = c2VjcmV0LWJhZC1rZXk=\nPostUp = bad line here\n[Peer]\nPublicKey = nope\n";
  const report = analyze({ content });
  const text = formatTextReport(report);
  assertNoSecrets(assert, text);
  assert.ok(!text.includes("c2VjcmV0LWJhZC1rZXk="));
  assert.equal(find(report, "WG-004").status, "inconclusive");
});
