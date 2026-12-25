# Changelog

## Unreleased

- Added `examples/`: synthetic, commented example configurations for WireGuard
  and strongSwan (safe and risky demos) with an `examples/README.md` note.
  Examples are documentation, not test fixtures.
- `.dockerignore` now excludes `examples/` from the image build context.

## 0.2.0 — 2026-12-24

- Added strongSwan `swanctl.conf` parser (`parser-strongswan.js`): nested
  blocks, quoted values, comments, top-level `connections`, `secrets`, `pools`
  and `*-defaults` templates. Fail-closed on malformed input, duplicates,
  unresolved section inheritance and includes.
- Added rules SW-001 to SW-007 with stable IDs, limitations, remediation and
  sources (strongSwan documentation, RFC 8247).
- Redaction now also covers `Secret`, `Token`, `Pin` and keys with hyphens.
- Engine detects WireGuard or strongSwan from content and filters rules by
  format. Rule set renamed to `vpn-core` 2026.12.2.
- Added profiles `wireguard` and `strongswan`; `default` covers both formats.
- Added `Dockerfile.cli`, `Dockerfile.web` and `.dockerignore`.
- Added strongSwan fixtures and tests.

## 0.1.0 — 2026-12-24

Initial release of the shared analysis core, CLI and local web interface.

- WireGuard parser with fail-closed handling of duplicates, malformed lines,
  unknown sections/directives and size/line/peer limits.
- Normalized model that never stores private, preshared or public key values.
- Redaction of secret directive values and PEM/key-like text in evidence.
- Rules WG-001 to WG-007 with stable IDs, limitations, remediation, sources and
  synthetic fixtures. Rule set `vpn-core` 2026.12.1 (originally `wireguard-core`).
- Profile `default` with fallback recorded in the report.
- CLI `vpnscan` (text and JSON output) and browser interface that uses the same
  core module and runs only client-side.
- Report includes scanner, rule-set and profile versions, analysis status,
  skipped/unsupported/inconclusive checks and a limitation notice.
