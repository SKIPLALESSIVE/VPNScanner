import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, copyFileSync, chmodSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, basename } from "node:path";
import { analyze } from "../src/core/engine.js";
import { ROOT, FIXTURES, PRIVATE_KEY, PSK, PUBLIC_KEY } from "./helpers.js";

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

test("CLI lists referentials and templates", () => {
  const referentials = run(["--list-referentials"]);
  assert.equal(referentials.status, 0);
  assert.match(referentials.stdout, /Source: embedded/);
  assert.match(referentials.stdout, /default \(2026\.12\.5\)/);
  for (const id of ["anssi", "nist", "bsi", "cnsa2"]) {
    assert.match(referentials.stdout, new RegExp(`^${id} `, "m"));
  }
  assert.match(referentials.stdout, /PQC option/);
  assert.match(referentials.stdout, /DR option/);
  const templates = run(["--list-templates"]);
  assert.equal(templates.status, 0);
  assert.match(templates.stdout, /wireguard-client/);
  assert.match(templates.stdout, /strongswan-site-to-site/);
});

test("CLI selects a referential and PQC/DR options", () => {
  const sw = join(ROOT, "fixtures", "strongswan", "cnsa2-aligned.conf");
  const res = run([sw, "--referential", "cnsa2", "--format", "json"]);
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);
  assert.equal(report.profile.id, "cnsa2");
  assert.deepEqual(report.options, { pqc: true, dr: false });
  assert.equal(report.findings.find((f) => f.ruleId === "CNSA-001").status, "pass");

  const alias = run([sw, "--profile", "anssi", "--no-pqc", "--dr", "--format", "json"]);
  const aliasReport = JSON.parse(alias.stdout);
  assert.equal(aliasReport.profile.id, "anssi");
  assert.deepEqual(aliasReport.options, { pqc: false, dr: true });
  assert.ok(!aliasReport.findings.some((f) => f.ruleId.startsWith("PQ-")));
  assert.ok(aliasReport.findings.some((f) => f.ruleId === "ANSSI-001"));
  assert.ok(aliasReport.findings.some((f) => f.ruleId === "DR-002"));
});

test("CLI --generate prints a template and supports JSON", () => {
  const res = run(["--generate", "strongswan-site-to-site", "--referential", "cnsa2", "--format", "json"]);
  assert.equal(res.status, 0, res.stderr);
  const data = JSON.parse(res.stdout);
  assert.equal(data.template, "strongswan-site-to-site");
  assert.equal(data.referential, "cnsa2");
  assert.deepEqual(data.options, { pqc: true, dr: false });
  assert.match(data.content, /mlkem1024/);
  assert.match(data.content, /<REPLACE_WITH_/);
  assert.equal(run(["--generate", "wireguard-client", "--referential", "cnsa2"]).status, 2);
  const noPqc = run(["--generate", "strongswan-site-to-site", "--referential", "anssi", "--no-pqc", "--dr"]);
  assert.equal(noPqc.status, 0, noPqc.stderr);
  assert.equal(/mlkem/.test(noPqc.stdout), false);
  assert.match(noPqc.stdout, /DR \(Diffusion Restreinte\)/);
});

test("CLI --reorder prints canonical config and leaves the input unchanged", () => {
  const dir = mkdtempSync(join(tmpdir(), "vpnscan-"));
  try {
    const file = join(dir, "messy.conf");
    const messy = `[Peer]\nPublicKey = ${PUBLIC_KEY}\nAllowedIPs = 0.0.0.0/0\n\n[Interface]\nPrivateKey = ${PRIVATE_KEY}\nAddress = 10.0.0.2/32\n`;
    writeFileSync(file, messy);
    chmodSync(file, 0o600);
    const res = run([file, "--reorder"]);
    assert.equal(res.status, 0, res.stderr);
    assert.ok(res.stdout.indexOf("[Interface]") < res.stdout.indexOf("[Peer]"));
    assert.equal(res.stdout.includes(PRIVATE_KEY), true);
    assert.equal(readFileSync(file, "utf8"), messy);
    assert.equal(run([join(FIXTURES, "duplicate-directive.conf"), "--reorder"]).status, 1);
    assert.equal(run([file, "--reorder", "--format", "json"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
