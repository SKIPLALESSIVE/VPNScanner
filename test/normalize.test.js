import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { analyze, reorderConfig } from "../src/core/index.js";
import { ROOT, fixture, PRIVATE_KEY, PUBLIC_KEY, PSK } from "./helpers.js";

const SWS = join(ROOT, "fixtures", "strongswan");
const sw = (name) => readFileSync(join(SWS, name), "utf8");
const SECRET = "SYNTHETIC-PLACEHOLDER-SECRET-0001";

const MESSY_WG = `# file header comment
[Peer]
# peer endpoint comment
Endpoint = vpn.example.invalid:51820
AllowedIPs = 0.0.0.0/0
PresharedKey = ${PSK}
PublicKey = ${PUBLIC_KEY}

[Interface]
ListenPort = 51820
# key comment
PrivateKey = ${PRIVATE_KEY}
DNS = 10.0.0.1
Address = 10.0.0.2/32
`;

test("WireGuard reorder puts [Interface] first and directives in canonical order", () => {
  const res = reorderConfig(MESSY_WG);
  assert.equal(res.ok, true);
  assert.equal(res.status, "reordered");
  assert.equal(res.format, "wireguard");
  assert.ok(res.movementCount > 0);
  const text = res.content;
  assert.ok(text.indexOf("[Interface]") < text.indexOf("[Peer]"));
  const iface = text.slice(text.indexOf("[Interface]"), text.indexOf("[Peer]"));
  assert.ok(iface.indexOf("PrivateKey") < iface.indexOf("Address"));
  assert.ok(iface.indexOf("Address") < iface.indexOf("ListenPort"));
  assert.ok(iface.indexOf("ListenPort") < iface.indexOf("DNS"));
  const peer = text.slice(text.indexOf("[Peer]"));
  assert.ok(peer.indexOf("PublicKey") < peer.indexOf("PresharedKey"));
  assert.ok(peer.indexOf("PresharedKey") < peer.indexOf("AllowedIPs"));
  assert.ok(peer.indexOf("AllowedIPs") < peer.indexOf("Endpoint"));
  // Comments stay attached to the directive that follows them.
  assert.match(text, /# key comment\nPrivateKey =/);
  assert.match(text, /# peer endpoint comment\nEndpoint =/);
  assert.match(text, /# file header comment/);
  // Values are preserved byte for byte.
  assert.ok(text.includes(`PrivateKey = ${PRIVATE_KEY}`));
  assert.ok(text.includes(`PresharedKey = ${PSK}`));
  // Idempotent.
  const again = reorderConfig(res.content);
  assert.equal(again.status, "unchanged");
  assert.equal(again.content, res.content);
});

test("WireGuard reorder keeps analysis results unchanged", () => {
  const before = analyze({ content: MESSY_WG });
  const after = analyze({ content: reorderConfig(MESSY_WG).content });
  const statuses = (r) => r.findings.map((f) => `${f.ruleId}:${f.status}`);
  assert.deepEqual(statuses(after), statuses(before));
});

test("WireGuard reorder refuses duplicate, malformed or unsupported input", () => {
  const dup = reorderConfig(fixture("duplicate-directive.conf"));
  assert.equal(dup.ok, false);
  assert.equal(dup.status, "inconclusive");
  assert.equal(dup.content, null);
  assert.ok(dup.diagnostics.some((d) => d.code === "DUPLICATE_DIRECTIVE"));

  const malformed = reorderConfig(fixture("malformed.conf"));
  assert.equal(malformed.ok, false);
  assert.equal(malformed.content, null);

  const unsupported = reorderConfig("random notes\n");
  assert.equal(unsupported.ok, false);
  assert.equal(unsupported.status, "unsupported");
  assert.equal(unsupported.content, null);

  const empty = reorderConfig("");
  assert.equal(empty.status, "error");
});

test("strongSwan reorder orders top-level sections, entries and blocks", () => {
  const messy = `secrets {
  psk-one {
    secret = "${SECRET}"
    id = 192.0.2.10
  }
}
pools {
  clients {
    dns = 192.0.2.53
    addrs = 10.99.0.0/24
  }
}
connections {
  site-to-site {
    local {
      id = gateway.example.invalid
      auth = pubkey
    }
    children {
      lan {
        esp_proposals = aes256gcm16-ecp384
        remote_ts = 10.30.0.0/16
        local_ts = 10.20.0.0/16
      }
    }
    proposals = aes256gcm16-prfsha384-ecp384
    version = 2
    remote {
      id = branch.example.invalid
      auth = pubkey
    }
  }
}
`;
  const res = reorderConfig(messy);
  assert.equal(res.ok, true);
  assert.equal(res.status, "reordered");
  const text = res.content;
  assert.ok(text.indexOf("connections {") < text.indexOf("secrets {"));
  assert.ok(text.indexOf("secrets {") < text.indexOf("pools {"));
  const conn = text.slice(text.indexOf("connections {"), text.indexOf("secrets {"));
  assert.ok(conn.indexOf("version = 2") < conn.indexOf("proposals ="));
  assert.ok(conn.indexOf("proposals =") < conn.indexOf("local {"));
  assert.ok(conn.indexOf("local {") < conn.indexOf("remote {"));
  assert.ok(conn.indexOf("remote {") < conn.indexOf("children {"));
  assert.ok(conn.indexOf("auth = pubkey") < conn.indexOf("id = gateway"));
  assert.ok(conn.indexOf("local_ts =") < conn.indexOf("remote_ts ="));
  assert.ok(conn.indexOf("remote_ts =") < conn.indexOf("esp_proposals ="));
  assert.ok(text.includes(`secret = "${SECRET}"`));
  assert.equal(reorderConfig(res.content).status, "unchanged");
  assert.equal(res.diagnostics.length, 0);
  assert.equal(JSON.stringify(res.diagnostics).includes(SECRET), false);

  const before = analyze({ content: messy });
  const after = analyze({ content: res.content });
  const statuses = (r) => r.findings.map((f) => `${f.ruleId}:${f.status}`);
  assert.deepEqual(statuses(after), statuses(before));
});

test("strongSwan reorder refuses includes, inheritance and malformed input", () => {
  for (const name of ["includes.conf", "inheritance.conf", "duplicate-key.conf"]) {
    const res = reorderConfig(sw(name));
    assert.equal(res.ok, false, `${name} must be refused`);
    assert.equal(res.status, "inconclusive");
    assert.equal(res.content, null);
  }
  const broken = reorderConfig(sw("unterminated.conf"));
  assert.equal(broken.ok, false);
  assert.equal(broken.status, "error");
  assert.equal(broken.content, null);
});

test("reorder of a file with an inline secret keeps the secret out of diagnostics", () => {
  const res = reorderConfig(sw("secrets-inline.conf"));
  assert.equal(res.ok, true);
  assert.equal(JSON.stringify(res.diagnostics).includes(SECRET), false);
  assert.ok(res.content.includes(SECRET) || res.content.includes("secret"));
  const after = analyze({ content: res.content });
  assert.equal(after.findings.find((f) => f.ruleId === "SW-005").status, "warning");
});
