import test from "node:test";
import assert from "node:assert/strict";
import { parseWireGuard } from "../src/core/parser-wireguard.js";
import { analyze } from "../src/core/engine.js";
import { fixture, assertNoSecrets, PRIVATE_KEY } from "./helpers.js";

test("parses a valid WireGuard configuration", () => {
  const m = parseWireGuard(fixture("good.conf"));
  assert.equal(m.status, "ok");
  assert.equal(m.interface.present, true);
  assert.deepEqual(m.interface.privateKey, { present: true, valid: true });
  assert.deepEqual(m.interface.dns, { present: true, count: 1 });
  assert.equal(m.peers.length, 1);
  assert.equal(m.peers[0].presharedKey.present, true);
  assert.equal(m.peers[0].allowedIPs.fullTunnel, true);
});

test("CRLF line endings and a BOM give the same normalized model", () => {
  const lf = parseWireGuard(fixture("good.conf"));
  const crlf = parseWireGuard("\uFEFF" + fixture("good.conf").replace(/\n/g, "\r\n"));
  assert.equal(crlf.status, "ok");
  assert.deepEqual({ ...crlf, lineCount: lf.lineCount }, lf);
});

test("fails closed on duplicate security-relevant directives", () => {
  const m = parseWireGuard(fixture("duplicate-directive.conf"));
  assert.equal(m.status, "inconclusive");
  const d = m.diagnostics.find((x) => x.code === "DUPLICATE_DIRECTIVE");
  assert.ok(d);
  assert.equal(d.status, "inconclusive");
  assert.match(d.message, /PrivateKey/);
});

test("reports malformed lines, unknown directives and unknown sections", () => {
  const m = parseWireGuard(fixture("malformed.conf"));
  assert.equal(m.status, "inconclusive");
  const codes = m.diagnostics.map((d) => d.code);
  assert.ok(codes.includes("MALFORMED_LINE"));
  assert.ok(codes.includes("UNKNOWN_KEY"));
  assert.ok(codes.includes("UNKNOWN_SECTION"));
  assert.equal(m.unsupported.length, 1);
  assert.equal(m.unsupported[0].key, "MysterySetting");
});

test("an unknown section is not evaluated as [Interface] or [Peer]", () => {
  const m = parseWireGuard("[Vendor]\nPrivateKey = " + PRIVATE_KEY + "\n");
  assert.equal(m.status, "inconclusive");
  assert.equal(m.interface.present, false);
  assert.equal(m.peers.length, 0);
});

test("an invalid key format is detected without keeping the value", () => {
  const m = parseWireGuard("[Interface]\nPrivateKey = not-a-valid-key\n");
  assert.equal(m.interface.privateKey.valid, false);
  assert.ok(m.diagnostics.some((d) => d.code === "INVALID_KEY"));
  assert.ok(!JSON.stringify(m).includes("not-a-valid-key"));
});

test("rejects empty, invalid-encoding, oversized and too-long inputs", () => {
  assert.equal(parseWireGuard("").status, "error");
  assert.equal(parseWireGuard("[Interface]\nPrivateKey = x\n# \uFFFD\n").diagnostics[0].code, "ENCODING_INVALID");
  const big = "[Interface]\n" + "#".repeat(70 * 1024);
  assert.equal(parseWireGuard(big).diagnostics[0].code, "TOO_LARGE");
  const many = "[Interface]\n" + "Address = 10.0.0.1/32\n".repeat(2100);
  assert.equal(parseWireGuard(many).diagnostics[0].code, "TOO_MANY_LINES");
});

test("input without any section header is an error", () => {
  const m = parseWireGuard("PrivateKey = " + PRIVATE_KEY + "\n");
  assert.equal(m.status, "error");
  assert.ok(m.diagnostics.some((d) => d.code === "DIRECTIVE_OUTSIDE_SECTION"));
});

test("a directive before a section is not silently accepted", () => {
  const m = parseWireGuard("PrivateKey = " + PRIVATE_KEY + "\n[Interface]\nAddress = 10.0.0.1/32\n");
  assert.equal(m.status, "inconclusive");
  assert.equal(m.interface.privateKey.present, false);
});

test("no secret value appears in the model or the report", () => {
  const content = fixture("good.conf");
  const modelJson = JSON.stringify(parseWireGuard(content));
  const reportJson = JSON.stringify(analyze({ content, filename: "good.conf" }));
  assertNoSecrets(assert, modelJson);
  assertNoSecrets(assert, reportJson);
});

test("hook directives are recorded but never executed", () => {
  const content = "[Interface]\nPrivateKey = " + PRIVATE_KEY + "\nPostUp = rm -rf /\n";
  const report = analyze({ content });
  assert.equal(report.meta.hooksPresent, true);
  assert.match(report.meta.hooksNotExecuted, /not executed/);
});
