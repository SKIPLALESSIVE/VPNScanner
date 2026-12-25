import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync, copyFileSync, chmodSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseStrongSwan, parseProposals } from "../src/core/parser-strongswan.js";
import { analyze } from "../src/core/engine.js";
import { formatTextReport } from "../src/core/report.js";
import { ROOT } from "./helpers.js";

const SWS = join(ROOT, "fixtures", "strongswan");
const sw = (name) => readFileSync(join(SWS, name), "utf8");
const find = (report, id) => report.findings.find((f) => f.ruleId === id);
const SECRET = "SYNTHETIC-PLACEHOLDER-SECRET-0001";

test("parses swanctl connections, children, secrets and pools", () => {
  const m = parseStrongSwan(sw("secrets-inline.conf"));
  assert.equal(m.status, "ok");
  assert.equal(m.connections.length, 1);
  const c = m.connections[0];
  assert.equal(c.name, "site-to-site");
  assert.equal(c.version.value, "2");
  assert.equal(c.proposals.proposals[0].length, 3);
  assert.equal(c.local[0].auth[0], "pubkey");
  assert.equal(c.remote[0].auth[0], "pubkey");
  assert.equal(c.children.length, 1);
  assert.deepEqual(c.children[0].espProposals.proposals[0], ["aes256gcm16", "ecp384"]);
  assert.equal(m.secrets.length, 1);
  assert.equal(m.secrets[0].idCount, 2);
  assert.ok(m.secrets[0].inlineSecret);
  assert.equal(JSON.stringify(m).includes(SECRET), false);
});

test("proposal parser handles commas, default, keywords and keX_ prefixes", () => {
  const p = parseProposals("aes256gcm16-prfsha384-ecp384, default, aes128-sha256-modp1024, ke1_aes256-sha256-modp2048!, aes256-sha1");
  assert.deepEqual(p[0], ["aes256gcm16", "prfsha384", "ecp384"]);
  assert.deepEqual(p[1], ["default"]);
  assert.deepEqual(p[2], ["aes128", "sha256", "modp1024"]);
  assert.deepEqual(p[3], ["aes256", "sha256", "modp2048"]);
  assert.deepEqual(p[4], ["aes256", "sha1"]);
});

test("detects swanctl format and filters rules by format", () => {
  const report = analyze({ content: sw("good.conf") });
  assert.equal(report.input.recognizedFormat, "strongswan");
  assert.ok(report.findings.every((f) => f.appliesTo === "strongswan"));
  assert.equal(report.analysisStatus, "completed");
});

test("good strongSwan fixture passes SW-001..004, SW-006, SW-007", () => {
  const report = analyze({ content: sw("good.conf"), filename: "good.conf" });
  for (const id of ["SW-001", "SW-002", "SW-003", "SW-004", "SW-006", "SW-007"]) {
    assert.equal(find(report, id).status, "pass", `${id} should pass`);
  }
  assert.equal(find(report, "SW-005").status, "not_applicable");
  // The fixture has no ML-KEM keyword, so the PQC readiness rule warns.
  assert.equal(find(report, "PQ-002").status, "warning");
  assert.equal(report.findings.length, 8);
});

test("SW-001 fails on weak IKE and ESP algorithms", () => {
  const report = analyze({ content: sw("weak-algorithms.conf") });
  const f = find(report, "SW-001");
  assert.equal(f.status, "fail");
  assert.equal(f.evidence.length, 2);
  assert.match(f.evidence[0].text, /modp1024/);
  assert.match(f.evidence[1].text, /3des/);
});

test("SW-002 warns on an ESP proposal without PFS", () => {
  const report = analyze({ content: sw("esp-no-pfs.conf") });
  const f = find(report, "SW-002");
  assert.equal(f.status, "warning");
  assert.equal(f.evidence.length, 1);
  assert.equal(find(report, "SW-001").status, "pass");
});

test("SW-002 treats default and none as no guaranteed PFS", () => {
  const content = sw("esp-no-pfs.conf").replace("esp_proposals = aes256gcm16", "esp_proposals = aes256gcm16-ecp384, aes256gcm16-none");
  const report = analyze({ content });
  assert.equal(find(report, "SW-002").status, "warning");
});

test("SW-003 warns on IKEv1 and aggressive mode", () => {
  const legacy = analyze({ content: sw("weak-algorithms.conf") });
  assert.equal(find(legacy, "SW-003").status, "warning");
  const aggressive = analyze({
    content: sw("good.conf").replace("dpd_delay = 30s", "dpd_delay = 30s\n    aggressive = yes"),
  });
  assert.equal(find(aggressive, "SW-003").status, "warning");
});

test("SW-004 warns on PSK authentication", () => {
  const report = analyze({ content: sw("weak-algorithms.conf") });
  const f = find(report, "SW-004");
  assert.equal(f.status, "warning");
  assert.equal(f.evidence.length, 2);
});

test("SW-005 warns on an inline secret and never prints it", () => {
  const report = analyze({ content: sw("secrets-inline.conf"), filename: "secrets-inline.conf" });
  const f = find(report, "SW-005");
  assert.equal(f.status, "warning");
  assert.match(f.evidence[0].text, /secret = \[REDACTED\]/);
  const json = JSON.stringify(report);
  const text = formatTextReport(report);
  assert.equal(json.includes(SECRET), false);
  assert.equal(text.includes(SECRET), false);
});

test("SW-005 checks file permissions when metadata is supplied", () => {
  const content = sw("good.conf") + "\nsecrets {\n  psk-one {\n    id = 192.0.2.10\n    secret = \"" + SECRET + "\"\n  }\n}\n";
  const loose = analyze({ content, filename: "s.conf", fileMode: 0o644 });
  assert.equal(find(loose, "SW-005").status, "warning");
  assert.ok(find(loose, "SW-005").evidence.some((e) => /File mode 644/.test(e.text)));
  const tight = analyze({ content, filename: "s.conf", fileMode: 0o600 });
  assert.equal(find(tight, "SW-005").status, "warning");
});

test("SW-006 is inconclusive on duplicate keys and unresolved inheritance", () => {
  const dup = analyze({ content: sw("duplicate-key.conf") });
  assert.equal(find(dup, "SW-006").status, "inconclusive");
  assert.equal(dup.analysisStatus, "inconclusive");
  assert.ok(dup.parserDiagnostics.some((d) => d.code === "DUPLICATE_KEY"));

  const inh = analyze({ content: sw("inheritance.conf") });
  assert.equal(find(inh, "SW-006").status, "inconclusive");
  assert.ok(inh.parserDiagnostics.some((d) => d.code === "INHERITANCE_UNRESOLVED"));
});

test("SW-007 marks unknown settings and include directives as unsupported", () => {
  const report = analyze({ content: sw("includes.conf") });
  const f = find(report, "SW-007");
  assert.equal(f.status, "unsupported");
  assert.equal(f.evidence.length, 2);
  assert.ok(report.parserDiagnostics.some((d) => d.code === "INCLUDE_NOT_RESOLVED"));
  assert.equal(report.findings.filter((x) => x.status === "fail").length, 0);
});

test("malformed input fails closed with an error status", () => {
  const quote = analyze({ content: sw("unterminated.conf") });
  assert.equal(quote.analysisStatus, "error");
  assert.ok(quote.parserDiagnostics.some((d) => d.code === "UNTERMINATED_QUOTE"));

  const brace = analyze({ content: "connections {\n  a {\n    version = 2\n" });
  assert.equal(brace.analysisStatus, "error");
  assert.ok(brace.parserDiagnostics.some((d) => d.code === "UNCLOSED_BLOCK"));

  const stray = analyze({ content: "connections {\n}\n}\n" });
  assert.equal(stray.analysisStatus, "error");
  assert.equal(parseStrongSwan("just words here").status, "error");
});

test("empty, oversized and non-UTF8 inputs are rejected", () => {
  assert.equal(parseStrongSwan("").status, "error");
  assert.equal(parseStrongSwan("connections {\n# " + "\uFFFD" + "\n}\n").diagnostics[0].code, "ENCODING_INVALID");
  assert.equal(parseStrongSwan("connections {\n" + "#".repeat(70 * 1024) + "\n}\n").diagnostics[0].code, "TOO_LARGE");
});

test("default referential limits strongSwan rules to SW rules plus enabled PQC rule", () => {
  const report = analyze({ content: sw("good.conf") }, { referential: "default" });
  assert.ok(report.findings.every((f) => f.ruleId.startsWith("SW-") || f.ruleId === "PQ-002"));
  assert.equal(report.findings.length, 8);
  const noPqc = analyze({ content: sw("good.conf") }, { referential: "default", pqc: false });
  assert.ok(noPqc.findings.every((f) => f.ruleId.startsWith("SW-")));
  assert.equal(noPqc.findings.length, 7);
});

test("comments, CRLF and quoted values with spaces parse cleanly", () => {
  const content = "\uFEFFconnections { # top\r\n  c { # conn\r\n    version = 2\r\n    proposals = aes256gcm16-prfsha384-ecp384\r\n    remote {\r\n      auth = pubkey\r\n      id = \"C=CH, O=Example, CN=peer\"\r\n    }\r\n  }\r\n}\r\n";
  const m = parseStrongSwan(content);
  assert.equal(m.status, "ok");
  assert.equal(m.connections.length, 1);
  assert.equal(m.connections[0].remote[0].auth[0], "pubkey");
});

test("CLI JSON output matches the engine for a swanctl file", () => {
  const dir = mkdtempSync(join(tmpdir(), "vpnscan-sw-"));
  try {
    const file = join(dir, "swanctl.conf");
    copyFileSync(join(SWS, "secrets-inline.conf"), file);
    chmodSync(file, 0o600);
    const res = spawnSync(process.execPath, [join(ROOT, "src", "cli.js"), file, "--format", "json"], { encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
    const cliReport = JSON.parse(res.stdout);
    const expected = analyze({
      content: readFileSync(file, "utf8"),
      filename: file,
      fileMode: 0o600,
    });
    assert.deepEqual(cliReport, expected);
    assert.equal(res.stdout.includes(SECRET), false);
    assert.equal(find(cliReport, "SW-005").status, "warning");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("text report for strongSwan is deterministic and lists the limitation", () => {
  const content = sw("weak-algorithms.conf");
  const a = formatTextReport(analyze({ content }));
  const b = formatTextReport(analyze({ content }));
  assert.equal(a, b);
  assert.match(a, /strongSwan/);
  assert.match(a, /not a security or compliance guarantee/i);
  assert.equal(a.includes(SECRET), false);
});
