import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  validateReferentialUrl, validateReferentialManifest, fetchReferentialManifest,
  embeddedManifestPayload, buildRegistry, analyze, generateConfig,
  REFERENTIALS, SCANNER_VERSION, RULE_SET,
} from "../src/core/index.js";
import { ROOT, FIXTURES } from "./helpers.js";

const CLI = join(ROOT, "src", "cli.js");
const GOOD = readFileSync(join(FIXTURES, "good.conf"), "utf8");

function remoteManifest() {
  const payload = embeddedManifestPayload();
  payload.referentials = payload.referentials.filter((r) => r.id !== "default");
  const anssi = payload.referentials.find((r) => r.id === "anssi");
  anssi.title = "ANSSI updated from remote manifest";
  anssi.version = "2026.12.99";
  payload.referentials.push({
    id: "lab",
    short: "LAB",
    label: "Lab referential",
    description: "Remote-only test referential.",
    version: "1.0.0",
    publisher: "Test lab",
    title: "Lab referential",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: ["WG-001", "SW-001"],
    sources: [{ title: "Example source", url: "https://example.invalid/spec" }],
  });
  return payload;
}

async function withServer(handler, fn) {
  const server = createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function runCli(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      env: { ...process.env, ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("referential URLs require https except on loopback", () => {
  assert.equal(validateReferentialUrl("https://example.test/referentials.json").ok, true);
  assert.equal(validateReferentialUrl("http://127.0.0.1:8080/r.json").ok, true);
  assert.equal(validateReferentialUrl("http://localhost:8080/r.json").ok, true);
  assert.equal(validateReferentialUrl("http://example.test/r.json").ok, false);
  assert.equal(validateReferentialUrl("file:///etc/passwd").ok, false);
  assert.equal(validateReferentialUrl("javascript:alert(1)").ok, false);
  assert.equal(validateReferentialUrl("https://user:pass@example.test/r.json").ok, false);
});

test("manifest validation is strict about schema, ids, rules and source URLs", () => {
  const base = remoteManifest();
  assert.equal(validateReferentialManifest(base).ok, true);

  const badSchema = structuredClone(base);
  badSchema.schemaVersion = 2;
  assert.equal(validateReferentialManifest(badSchema).ok, false);

  const defaultId = structuredClone(base);
  defaultId.referentials.push({ ...structuredClone(base.referentials[0]), id: "default" });
  assert.equal(validateReferentialManifest(defaultId).ok, false);

  const unknownRule = structuredClone(base);
  unknownRule.referentials[0].rules = ["WG-001", "EVAL-999"];
  assert.equal(validateReferentialManifest(unknownRule).ok, false);

  const badSource = structuredClone(base);
  badSource.referentials[0].sources = [{ title: "Bad", url: "http://example.test/x" }];
  assert.equal(validateReferentialManifest(badSource).ok, false);

  const duplicate = structuredClone(base);
  duplicate.referentials.push(structuredClone(duplicate.referentials[0]));
  assert.equal(validateReferentialManifest(duplicate).ok, false);

  const emptyRules = structuredClone(base);
  emptyRules.referentials[0].rules = [];
  assert.equal(validateReferentialManifest(emptyRules).ok, false);

  const badDate = structuredClone(base);
  badDate.referentials[0].retrieved = "2026-13-40";
  assert.equal(validateReferentialManifest(badDate).ok, false);
});

test("fetchReferentialManifest returns validated entries and reports failures", async () => {
  const manifest = remoteManifest();
  await withServer((req, res) => {
    if (req.url === "/manifest.json") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(manifest));
    } else if (req.url === "/bad.json") {
      res.writeHead(200, { "Content-Type": "application/json" }).end("{not json");
    } else if (req.url === "/error") {
      res.writeHead(500).end("no");
    } else if (req.url === "/huge") {
      res.writeHead(200).end(JSON.stringify({ ...manifest, padding: "x".repeat(300 * 1024) }));
    } else if (req.url === "/slow") {
      setTimeout(() => res.writeHead(200).end(JSON.stringify(manifest)), 150);
    } else if (req.url === "/redir") {
      res.writeHead(302, { Location: "/manifest.json" }).end();
    }
  }, async (base) => {
    const ok = await fetchReferentialManifest(`${base}/manifest.json`);
    assert.equal(ok.ok, true);
    assert.equal(ok.referentials.lab.id, "lab");
    assert.equal(ok.referentials.anssi.title, "ANSSI updated from remote manifest");

    const bad = await fetchReferentialManifest(`${base}/bad.json`);
    assert.equal(bad.ok, false);
    assert.match(bad.error, /JSON/);

    const err = await fetchReferentialManifest(`${base}/error`);
    assert.equal(err.ok, false);
    assert.match(err.error, /HTTP 500/);

    const huge = await fetchReferentialManifest(`${base}/huge`);
    assert.equal(huge.ok, false);
    assert.match(huge.error, /too large/i);

    const slow = await fetchReferentialManifest(`${base}/slow`, { timeoutMs: 30 });
    assert.equal(slow.ok, false);
    assert.match(slow.error, /timed out/);

    const redirect = await fetchReferentialManifest(`${base}/redir`);
    assert.equal(redirect.ok, true);
    assert.equal(redirect.referentials.lab.id, "lab");

    const blocked = await fetchReferentialManifest("http://example.test/manifest.json");
    assert.equal(blocked.ok, false);
  });
});

test("analyze uses a validated remote registry and records the referential source", () => {
  const { referentials } = validateReferentialManifest(remoteManifest());
  const registry = buildRegistry(referentials);
  const report = analyze({ content: GOOD, filename: "good.conf" }, {
    referential: "lab",
    pqc: false,
    referentials: registry,
    referentialSource: { type: "remote", url: "https://example.test/r.json" },
  });
  assert.equal(report.profile.id, "lab");
  assert.deepEqual(report.profile.source, { type: "remote", url: "https://example.test/r.json" });
  assert.deepEqual(report.findings.map((f) => f.ruleId), ["WG-001"]);

  const anssi = analyze({ content: GOOD }, {
    referential: "anssi",
    referentials: registry,
    referentialSource: { type: "remote", url: "https://example.test/r.json" },
  });
  assert.equal(anssi.profile.version, "2026.12.99");
  assert.ok(anssi.findings.some((f) => f.ruleId === "WG-001"));

  const embedded = analyze({ content: GOOD }, { referential: "default" });
  assert.deepEqual(embedded.profile.source, { type: "embedded", url: null });
});

test("a tampered registry entry is ignored and falls back to the embedded default", () => {
  const tampered = {
    bad: {
      id: "bad", short: "X", label: "Bad", version: "1", publisher: "x", title: "x",
      published: "2026-12-25", retrieved: "2026-12-25", rules: ["EVIL-001"],
    },
  };
  const report = analyze({ content: GOOD }, { referential: "bad", referentials: tampered });
  assert.equal(report.profile.id, "default");
  assert.equal(report.profile.fallbackToDefault, true);
  assert.ok(!report.findings.some((f) => f.ruleId === "EVIL-001"));
});

test("generator accepts remote referentials that declare compatible rules", () => {
  const { referentials } = validateReferentialManifest(remoteManifest());
  const wg = generateConfig("wireguard-client", {
    referential: "lab", referentials, referentialSource: { type: "remote", url: "https://example.test/r.json" },
  });
  assert.equal(wg.ok, true);
  assert.equal(wg.referentialSource.type, "remote");
  assert.match(wg.content, /Referential: lab/);

  const sw = generateConfig("strongswan-site-to-site", {
    referential: "anssi", referentials, referentialSource: { type: "remote", url: "https://example.test/r.json" },
  });
  assert.equal(sw.ok, true);
  assert.match(sw.content, /ANSSI updated from remote manifest/);
});

test("CLI fetches remote referentials, falls back with a warning, and honors --offline", async () => {
  const manifest = remoteManifest();
  await withServer((req, res) => {
    if (req.url === "/manifest.json") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(manifest));
    } else {
      res.writeHead(404).end("no");
    }
  }, async (base) => {
    const url = `${base}/manifest.json`;
    const list = await runCli(["--list-referentials", "--referentials-url", url]);
    assert.equal(list.status, 0, list.stderr);
    assert.match(list.stdout, /Source: remote/);
    assert.match(list.stdout, /^lab \(1\.0\.0\)/m);
    assert.equal(list.stderr, "");

    const scan = await runCli([join(FIXTURES, "good.conf"), "--referential", "lab", "--no-pqc", "--format", "json", "--referentials-url", url]);
    assert.equal(scan.status, 0, scan.stderr);
    const report = JSON.parse(scan.stdout);
    assert.equal(report.profile.id, "lab");
    assert.equal(report.profile.source.type, "remote");
    assert.deepEqual(report.findings.map((f) => f.ruleId), ["WG-001"]);

    const envScan = await runCli([join(FIXTURES, "good.conf"), "--referential", "lab", "--format", "json"], {
      VPNSCAN_REFERENTIALS_URL: url,
    });
    assert.equal(JSON.parse(envScan.stdout).profile.source.type, "remote");

    const offline = await runCli(["--list-referentials", "--offline"], { VPNSCAN_REFERENTIALS_URL: url });
    assert.equal(offline.status, 0);
    assert.match(offline.stdout, /Source: embedded/);
    assert.doesNotMatch(offline.stdout, /^lab /m);

    const failed = await runCli([join(FIXTURES, "good.conf"), "--referential", "lab", "--format", "json", "--referentials-url", `${base}/missing.json`]);
    assert.equal(failed.status, 0, failed.stderr);
    assert.match(failed.stderr, /Warning: remote referentials were not used/);
    const fallback = JSON.parse(failed.stdout);
    assert.equal(fallback.profile.id, "default");
    assert.equal(fallback.profile.source.type, "embedded");
  });
});

test("server /api/referentials serves the remote manifest or an embedded fallback", async () => {
  const manifest = remoteManifest();
  await withServer((req, res) => {
    if (req.url === "/manifest.json") {
      res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(manifest));
    } else {
      res.writeHead(500).end("no");
    }
  }, async (base) => {
    const probe = createServer();
    await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
    const port = probe.address().port;
    await new Promise((resolve) => probe.close(resolve));
    const child = spawn(process.execPath, [join(ROOT, "server.js")], {
      env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", REFERENTIALS_URL: `${base}/manifest.json` },
    });
    try {
      let data = null;
      for (let i = 0; i < 40; i++) {
        try {
          const res = await fetch(`http://127.0.0.1:${port}/api/referentials`);
          if (res.ok) { data = await res.json(); break; }
        } catch {
          // Server is not ready yet.
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.ok(data, "server did not answer /api/referentials");
      assert.equal(data.source.type, "remote");
      assert.equal(data.warning, null);
      assert.ok(data.referentials.some((r) => r.id === "lab"));
      assert.ok(data.referentials.some((r) => r.id === "default"));
      const anssi = data.referentials.find((r) => r.id === "anssi");
      assert.equal(anssi.version, "2026.12.99");
    } finally {
      child.kill();
    }
  });
});

test("embedded payload is internally valid and versioned", () => {
  const payload = embeddedManifestPayload();
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.ruleSet.version, RULE_SET.version);
  assert.equal(payload.referentials.some((r) => r.id === "default"), true);
  assert.equal(validateReferentialManifest(payload, { allowDefault: true }).ok, true);
  assert.ok(SCANNER_VERSION.startsWith("0.5."));
  assert.equal(REFERENTIALS.cnsa2.rules.includes("FG-001"), false);
});
