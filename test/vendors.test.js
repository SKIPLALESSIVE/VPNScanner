import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { analyze, detectFormat, formatTextReport } from "../src/core/index.js";
import { ROOT } from "./helpers.js";

const read = (rel) => readFileSync(join(ROOT, "fixtures", rel), "utf8");
const byId = (report, id) => report.findings.find((f) => f.ruleId === id);

test("FortiGate content is detected and mapped to the FortiGate rules", () => {
  const content = read("fortigate/good.conf");
  assert.equal(detectFormat(content, "gate.conf"), "fortigate");
  const report = analyze({ content, filename: "gate.conf" });
  assert.equal(report.input.recognizedFormat, "fortigate");
  assert.equal(report.analysisStatus, "completed");
  assert.deepEqual(report.findings.map((f) => f.ruleId), [
    "FG-001", "FG-002", "FG-003", "FG-004", "FG-005", "FG-006",
  ]);
  assert.equal(byId(report, "FG-001").status, "pass");
  assert.equal(byId(report, "FG-002").status, "pass");
  assert.equal(byId(report, "FG-003").status, "pass");
  assert.equal(byId(report, "FG-004").status, "not_applicable");
  assert.equal(byId(report, "FG-005").status, "pass");
  assert.equal(byId(report, "FG-006").status, "pass");
});

test("FortiGate risky fixture reports weak, IKEv1, PFS and secret findings without leaking the PSK", () => {
  const content = read("fortigate/risky.conf");
  const report = analyze({ content, filename: "risky.conf", fileMode: 0o644 });
  assert.equal(report.analysisStatus, "completed");
  assert.equal(byId(report, "FG-001").status, "fail");
  assert.equal(byId(report, "FG-002").status, "fail");
  assert.equal(byId(report, "FG-003").status, "warning");
  assert.equal(byId(report, "FG-004").status, "warning");
  assert.equal(byId(report, "FG-005").status, "pass");
  const text = formatTextReport(report);
  for (const output of [JSON.stringify(report), text]) {
    assert.ok(!output.includes("SYNTHETIC-SYNTHETIC"), "PSK value leaked");
    assert.match(output, /\[REDACTED\]/);
  }
  assert.match(text, /File mode 644/);
});

test("FortiGate malformed input fails closed with inconclusive diagnostics", () => {
  const content = read("fortigate/malformed.conf");
  const report = analyze({ content, filename: "malformed.conf" });
  assert.equal(report.analysisStatus, "error");
  assert.equal(byId(report, "FG-005").status, "inconclusive");
  const codes = report.parserDiagnostics.map((d) => d.code);
  assert.ok(codes.includes("DUPLICATE_KEY"));
  assert.ok(codes.some((c) => c === "UNCLOSED_EDIT" || c === "UNCLOSED_CONFIG"));
});

test("FortiGate unknown settings are reported as unsupported, not as pass", () => {
  const content = `
config vpn ipsec phase1-interface
    edit "peer"
        set ike-version 2
        set proposal aes256gcm
        set dhgrp 14
        set wizard-magic on
    next
end
`;
  const report = analyze({ content, filename: "x.conf" });
  assert.equal(byId(report, "FG-006").status, "unsupported");
  assert.match(byId(report, "FG-006").evidence[0].text, /wizard-magic/);
});

test("FortiGate files outside the IPsec sections are skipped safely", () => {
  const content = `
config system global
    set hostname "fw"
    set admintimeout 5
end
config vpn ipsec phase1-interface
    edit "peer"
        set ike-version 2
        set proposal aes256gcm
        set dhgrp 14
    next
end
`;
  const report = analyze({ content, filename: "full.conf" });
  assert.equal(report.analysisStatus, "completed");
  assert.equal(byId(report, "FG-001").status, "pass");
});

test("pfSense and OPNsense config.xml are detected and mapped to the pfSense rules", () => {
  for (const [file, name] of [["pfsense/good.xml", "config.xml"], ["pfsense/risky.xml", "opn.xml"]]) {
    const content = read(file);
    assert.equal(detectFormat(content, name), "pfsense");
  }
  const report = analyze({ content: read("pfsense/good.xml"), filename: "config.xml" });
  assert.equal(report.input.recognizedFormat, "pfsense");
  assert.equal(report.analysisStatus, "completed");
  assert.equal(byId(report, "PF-001").status, "pass");
  assert.equal(byId(report, "PF-002").status, "pass");
  assert.equal(byId(report, "PF-003").status, "pass");
  assert.equal(byId(report, "PF-004").status, "not_applicable");
  assert.equal(byId(report, "PF-005").status, "pass");
  assert.equal(byId(report, "PF-006").status, "pass");
});

test("pfSense/OPNsense risky fixture reports all issues and never leaks the PSK", () => {
  const content = read("pfsense/risky.xml");
  const report = analyze({ content, filename: "config.xml", fileMode: 0o644 });
  assert.equal(report.analysisStatus, "completed");
  assert.equal(byId(report, "PF-001").status, "fail");
  assert.equal(byId(report, "PF-002").status, "warning");
  assert.equal(byId(report, "PF-003").status, "warning");
  assert.equal(byId(report, "PF-004").status, "warning");
  assert.equal(byId(report, "PF-005").status, "pass");
  const output = JSON.stringify(report) + formatTextReport(report);
  assert.ok(!output.includes("SYNTHETIC-XML-PSK"));
  assert.match(output, /\[REDACTED\]/);
});

test("pfSense/OPNsense malformed XML and DOCTYPE fail closed", () => {
  const malformed = analyze({ content: read("pfsense/malformed.xml"), filename: "config.xml" });
  assert.equal(malformed.analysisStatus, "error");
  assert.equal(byId(malformed, "PF-005").status, "inconclusive");
  assert.ok(malformed.parserDiagnostics.some((d) => d.code === "MALFORMED_XML"));

  const doctype = `<?xml version="1.0"?>\n<!DOCTYPE pfsense [<!ENTITY x "y">]>\n<pfsense><ipsec><phase1><iketype>ikev2</iketype></phase1></ipsec></pfsense>`;
  const report = analyze({ content: doctype, filename: "config.xml" });
  assert.equal(report.analysisStatus, "error");
  assert.ok(report.parserDiagnostics.some((d) => d.code === "UNSUPPORTED_XML_DECLARATION"));
});

test("pfSense/OPNsense unsupported elements are reported as unsupported", () => {
  const content = `<pfsense><ipsec><phase1>
    <ikeid>1</ikeid><iketype>ikev2</iketype>
    <vpn-magic>on</vpn-magic>
  </phase1></ipsec></pfsense>`;
  const report = analyze({ content, filename: "config.xml" });
  assert.equal(byId(report, "PF-006").status, "unsupported");
  assert.match(byId(report, "PF-006").evidence[0].text, /vpn-magic/);
});

test("FortiGate and pfSense rules are not included in the CNSA 2.0 referential", () => {
  for (const [content, name] of [[read("fortigate/good.conf"), "gate.conf"], [read("pfsense/good.xml"), "config.xml"]]) {
    const report = analyze({ content, filename: name }, { referential: "cnsa2" });
    assert.equal(report.analysisStatus, "unsupported");
    assert.equal(report.findings.length, 0);
    assert.ok(report.meta.baselineNotApplicable);
  }
});

test("Vendor parsers reject oversized input", () => {
  const huge = "config vpn ipsec phase1-interface\n" + "x".repeat(70 * 1024);
  const fg = analyze({ content: huge, filename: "big.conf" });
  assert.equal(fg.analysisStatus, "error");
  assert.ok(fg.parserDiagnostics.some((d) => d.code === "TOO_LARGE"));
  const xml = "<pfsense>" + "x".repeat(70 * 1024) + "</pfsense>";
  const pf = analyze({ content: xml, filename: "big.xml" });
  assert.equal(pf.analysisStatus, "error");
  assert.ok(pf.parserDiagnostics.some((d) => d.code === "TOO_LARGE"));
});
