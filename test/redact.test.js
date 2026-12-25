import test from "node:test";
import assert from "node:assert/strict";
import { redactDirectiveLine, redactFreeText } from "../src/core/redact.js";
import { PRIVATE_KEY, PSK } from "./helpers.js";

test("secret directives are redacted, other directives are kept", () => {
  const priv = redactDirectiveLine(`PrivateKey = ${PRIVATE_KEY}`);
  assert.equal(priv, "PrivateKey = [REDACTED]");
  const psk = redactDirectiveLine(`  PresharedKey=${PSK}`);
  assert.equal(psk, "  PresharedKey=[REDACTED]");
  assert.equal(redactDirectiveLine("AllowedIPs = 10.0.0.0/24"), "AllowedIPs = 10.0.0.0/24");
});

test("free text redaction removes WireGuard keys and PEM blocks", () => {
  assert.ok(!redactFreeText(`key ${PRIVATE_KEY} end`).includes(PRIVATE_KEY));
  const pem = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
  assert.equal(redactFreeText(pem), "[REDACTED PEM BLOCK]");
});
