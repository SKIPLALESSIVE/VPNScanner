const SENSITIVE_KEY = /^(PrivateKey|PresharedKey|Password|Passphrase|SecretKey|Secret|Token|Pin|Private_Key)$/i;

// Redacts the value part of a "Key = Value" directive line.
// Returns only text that is safe to show in evidence.
export function redactDirectiveLine(line) {
  const m = /^(\s*)([A-Za-z0-9_-]+)(\s*=\s*)(.*)$/.exec(line);
  if (!m) return line.replace(/\s+$/, "");
  const [, indent, key, sep, value] = m;
  if (!SENSITIVE_KEY.test(key)) return `${indent}${key}${sep}${value}`.replace(/\s+$/, "");
  const hasValue = value.trim().length > 0;
  return `${indent}${key}${sep}${hasValue ? "[REDACTED]" : ""}`;
}

// Removes anything that looks like a WireGuard key or a PEM block from free text.
export function redactFreeText(text) {
  return String(text)
    .replace(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g, "[REDACTED PEM BLOCK]")
    .replace(/\b[A-Za-z0-9+/]{42,44}={0,2}\b/g, "[REDACTED KEY]");
}

export const __test = { SENSITIVE_KEY };
