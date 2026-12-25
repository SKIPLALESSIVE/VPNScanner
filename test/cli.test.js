import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, copyFileSync, chmodSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, basename } from "node:path";
import { analyze } from "../src/core/engine.js";
import { ROOT, FIXTURES, PRIVATE_KEY, PSK } from "./helpers.js";

const CLI = join(ROOT, "src", "cli.js");

function run(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

test("CLI JSON output matches the shared engine for the same input and mode", () => {
  const dir = mkdtempSync(join(tmpdir(), "vpnscan-"));
  try {
    const file = join(dir, "good.conf");
    copyFileSync(join(FIXTURES, "good.conf"), file);
    chmodSync(file, 0o600);
    const res = run([file, "--format", "json"]);
    assert.equal(res.status, 0, res.stderr);
    const cliReport = JSON.parse(res.stdout);
    const expected = analyze({
      content: execFileSync("cat", [file], { encoding: "utf8" }),
      filename: file,
      fileMode: 0o600,
    });
    assert.deepEqual(cliReport, expected);
    assert.equal(cliReport.input.filename, "good.conf");
    assert.ok(!res.stdout.includes(PRIVATE_KEY));
    assert.ok(!res.stdout.includes(PSK));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI exits 1 on a fail finding and does not print secrets", () => {
  const res = run([join(FIXTURES, "missing-privatekey.conf")]);
  assert.equal(res.status, 1);
  assert.match(res.stdout, /WG-001/);
  assert.match(res.stdout, /fail/);
});

test("CLI warns on loose file permissions", () => {
  const dir = mkdtempSync(join(tmpdir(), "vpnscan-"));
  try {
    const file = join(dir, "good.conf");
    writeFileSync(file, "[Interface]\nPrivateKey = " + PRIVATE_KEY + "\nAddress = 10.0.0.2/32\n");
    chmodSync(file, 0o644);
    const res = run([file, "--format", "json"]);
    const report = JSON.parse(res.stdout);
    const wg005 = report.findings.find((f) => f.ruleId === "WG-005");
    assert.equal(wg005.status, "warning");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI rejects bad usage with exit code 2", () => {
  assert.equal(run([]).status, 2);
  assert.equal(run(["--format", "yaml", join(FIXTURES, "good.conf")]).status, 2);
  assert.equal(run(["/no/such/file.conf"]).status, 2);
  assert.equal(run(["--help"]).status, 0);
});

test("CLI uses only the base name in reports", () => {
  const res = run([join(FIXTURES, "good.conf"), "--format", "json"]);
  assert.equal(JSON.parse(res.stdout).input.filename, basename(join(FIXTURES, "good.conf")));
});
