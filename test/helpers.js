import { readFileSync, chmodSync, copyFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
export const ROOT = join(here, "..");
export const FIXTURES = join(ROOT, "fixtures", "wireguard");

export function fixture(name) {
  return readFileSync(join(FIXTURES, name), "utf8");
}

// Placeholder keys that must never appear in a report or a diagnostic.
export const SECRETS = [
  "c3ludGhldGljLXByaXZhdGUta2V5LWZpeHR1cmUtMDE=",
  "c3ludGhldGljLXByaXZhdGUta2V5LWZpeHR1cmUtMDI=",
  "c3ludGhldGljLXByZXNoYXJlZC1rZXktZml4dHVyZQA=",
];

export const PUBLIC_KEY = "c3ludGhldGljLXB1YmxpYy1rZXktZml4dHVyZS0wMDE=";
export const PRIVATE_KEY = "c3ludGhldGljLXByaXZhdGUta2V5LWZpeHR1cmUtMDE=";
export const PSK = "c3ludGhldGljLXByZXNoYXJlZC1rZXktZml4dHVyZQA=";

export function assertNoSecrets(t, text) {
  for (const s of SECRETS) {
    if (text.includes(s)) {
      t.fail(`Report leaked a secret value`);
    }
  }
}

export { chmodSync, copyFileSync, join };
