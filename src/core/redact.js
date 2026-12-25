const SENSITIVE_KEY = /^(PrivateKey|PresharedKey|Password|Passphrase|SecretKey|Secret|Token|Pin|Private_Key|psksecret|pre-shared-key|pre_shared_key|passwd|private-key|privatekey|auth-password)$/i;

// Redacts the value part of a "Key = Value" directive line, a FortiGate
// "set <key> <value>" line or an XML secret element line.
// Returns only text that is safe to show in evidence.
export function redactDirectiveLine(line) {
  const text = String(line);
  const xmlSecret = /^(\s*<(pre-shared-key|psk|secret|password|private-key)>)([\s\S]*?)(<\/\2>\s*)$/i.exec(text);
  if (xmlSecret) {
    return `${xmlSecret[1]}[REDACTED]${xmlSecret[4]}`;
  }
  const setMatch = /^(\s*set\s+)([A-Za-z0-9_-]+)(\s+)(.*)$/i.exec(text);
  if (setMatch) {
    const [, indent, key, sep, value] = setMatch;
    if (!SENSITIVE_KEY.test(key)) return `${indent}${key}${sep}${value}`.replace(/\s+$/, "");
    return `${indent}${key}${sep}${value.trim().length > 0 ? "[REDACTED]" : ""}`;
  }
  const m = /^(\s*)([A-Za-z0-9_-]+)(\s*=\s*)(.*)$/.exec(text);
  if (!m) return text.replace(/\s+$/, "");
  const [, indent, key, sep, value] = m;
  if (!SENSITIVE_KEY.test(key)) return `${indent}${key}${sep}${value}`.replace(/\s+$/, "");
  const hasValue = value.trim().length > 0;
  return `${indent}${key}${sep}${hasValue ? "[REDACTED]" : ""}`;
}

// Removes anything that looks like a WireGuard key, a PEM block or an XML
// secret element from free text.
export function redactFreeText(text) {
  return String(text)
    .replace(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g, "[REDACTED PEM BLOCK]")
    .replace(/(<(?:pre-shared-key|psk|secret|password|private-key)>)([\s\S]*?)(<\/(?:pre-shared-key|psk|secret|password|private-key)>)/gi, "$1[REDACTED]$3")
    .replace(/\b[A-Za-z0-9+/]{42,44}={0,2}\b/g, "[REDACTED KEY]");
}

export const __test = { SENSITIVE_KEY };
