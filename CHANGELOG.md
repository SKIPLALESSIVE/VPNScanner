# Changelog

## 0.5.1 — 2026-12-25

- Generator: added `fortigate-site-to-site` and `pfsense-site-to-site`
  templates (certificate authentication, IKEv2, explicit strong proposal,
  PFS, placeholders only, no PSK). Both work with the default referential and
  with `anssi`, `nist` and `bsi`; `cnsa2` still rejects them.
- Default referential: added the OPNsense IPsec documentation source and
  updated the title to mention pfSense/OPNsense.
- Tests and docs updated (96 tests).

## 0.5.0 — 2026-12-25

- Added FortiGate IPsec CLI parser (`parser-fortigate.js`) for `config vpn ipsec
  phase1-interface` / `phase2-interface` blocks, with fail-closed handling of
  duplicate keys, malformed lines and unclosed blocks, and rules FG-001
  (IKEv1), FG-002 (weak algorithm/DH group), FG-003 (PFS disabled), FG-004
  (inline PSK / loose file mode), FG-005 (ambiguous input), FG-006
  (unsupported setting). PSK values are never stored or printed.
- Added pfSense/OPNsense `config.xml` parser (`parser-pfsense.js`) with a
  minimal fail-closed XML tree parser (no DOCTYPE, no entity expansion), and
  rules PF-001 (weak algorithm/DH group), PF-002 (IKEv1 or auto), PF-003 (PFS
  disabled/missing), PF-004 (inline PSK / loose file mode), PF-005 (malformed
  or duplicate XML), PF-006 (unsupported element). `<pre-shared-key>` values
  are never stored or printed.
- Added remote referential manifests (`src/core/referentials.js`): strict
  schema/id/rule-id/date/https validation, GET only with no body, credentials
  or configuration content, timeout and size limits, loopback-only http for
  tests, embedded fallback without persisting anything, and `profile.source`
  in reports. New CLI flags `--referentials-url <url>` / `--offline` and env
  `VPNSCAN_REFERENTIALS_URL`; web server uses `REFERENTIALS_URL` and the
  same-origin `/api/referentials` endpoint (CSP unchanged: `connect-src
  'self'`).
- Web interface: referential sources are shown as chips in the detail panel;
  a new `Referentials & sources` button opens a dialog listing each
  referential, its metadata, official links and local docs links. The page
  refreshes the registry from `/api/referentials` at load time. UI now lists
  the new formats and displays the referential source in the report.
- Referentials `default`, `anssi`, `nist` and `bsi` now include the FortiGate
  and pfSense/OPNsense base rules (`cnsa2` remains strongSwan only). Rule set
  `vpn-core` 2026.12.5, scanner 0.5.0. Docs, examples link wording and
  `AGENTS.md` updated. Removed unused `classifyProposal` helper and fixed a
  phase2 PFS comparison bug found during review.
- Tests: added `test/vendors.test.js` and `test/referentials.test.js`
  (manifest validation, local HTTP fetch, failures, CLI flags, server API,
  redaction); 95 tests pass.

## 0.4.0 — 2026-12-25

- Referentials now name their source: `default` (project, default),
  `anssi`, `nist`, `bsi` and `cnsa2` (strongSwan only). Added observable
  alignment rules ANSSI-001, NIST-001 and BSI-001 with sources and limitations.
  Removed the old `wireguard`, `strongswan` and `pqc` profile names.
- Moved PQC and DR out of referentials into criteria options: PQC (`--pqc` /
  `--no-pqc`, default enabled) adds PQ-001/PQ-002 and controls the ML-KEM-1024
  requirement in CNSA-001; DR (`--dr` / `--no-dr`, default disabled, Diffusion
  Restreinte) adds DR-001 (WireGuard) and DR-002 (strongSwan). Report records
  `options`. Unknown referentials still fall back to `default`.
- CLI: `--referential` (aliases `--baseline`, `--profile`), `--pqc`,
  `--no-pqc`, `--dr`, `--no-dr`, `--list-referentials`. JSON reports include
  `options`; text reports show referential and options.
- Generator: accepts referential plus PQC/DR options; proposal keywords follow
  them (ML-KEM-768 hybrid by default, ML-KEM-1024 for `cnsa2`, none with
  `--no-pqc`).
- Web interface redesigned in a warm, Claude-like layout: sidebar, serif
  headings, referential cards with logos and source labels, detail panel,
  PQC and DR switches, generator context.
- Rule set `vpn-core` 2026.12.4, scanner 0.4.0. Added tests for referentials,
  alignment rules, DR/PQC options and generator combinations.

## 0.3.0 — 2026-12-25

- Baselines (referentials): added `--baseline <name>` (alias `--profile`),
  `--list-baselines`, baseline selector in the web interface, and
  `BASELINES` in the core. The default baseline is `default`. New baselines:
  `pqc` (post-quantum readiness) and `cnsa2` (observable CNSA 2.0 IPsec
  keywords, strongSwan only, project interpretation). A baseline with no rule
  for the detected format yields `unsupported`, not a pass.
- PQC rules: PQ-001 (WireGuard peer without PresharedKey), PQ-002 (strongSwan
  IKE proposals without ML-KEM keyword), CNSA-001 (observable CNSA 2.0 proposal
  alignment, `cnsa2` baseline). Text and web reports add a post-quantum
  readiness section. Rule set `vpn-core` 2026.12.3, scanner 0.3.0.
- Added fail-closed line-order normalizer (`src/core/normalize.js`,
  `reorderConfig`): reorders WireGuard sections/directives and strongSwan
  top-level sections, entries and blocks. It moves whole lines only, keeps
  comments and values unchanged, refuses ambiguous, malformed, include or
  inheritance input, and is idempotent. CLI: `--reorder` prints the result to
  stdout and never modifies the input file. The output contains original
  values and is never part of a report or diagnostic.
- Added secure configuration generator (`src/core/generator.js`,
  `generateConfig`) with templates `wireguard-client`,
  `wireguard-site-to-site` and `strongswan-site-to-site`. Templates contain
  `<...>` placeholders only, no key or secret is generated. The selected
  baseline controls the IKE proposal keywords (ML-KEM-768 by default,
  ML-KEM-1024 for `cnsa2`). CLI: `--generate <template>`,
  `--list-templates`; web interface adds a generator section.
- Added fixtures `fixtures/strongswan/pqc-hybrid.conf` and
  `fixtures/strongswan/cnsa2-aligned.conf`, and tests for baselines, PQC rules,
  normalizer, generator and new CLI options.
- Redesigned the web interface: new layout and styles, baseline card with
  shield logo and rule list, read-baseline panel, status summary, copy buttons.
  The web server serves `docs/` read-only at `/docs/`, and the web image now
  includes `docs/` for the baseline documentation links.
- Updated `AGENTS.md`, `README.md`, `docs/RULES.md`, `docs/BASELINES.md`.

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
