# AGENTS.md — VPN Configuration Scanner

## Project mission

Build a defensive, local-first tool that analyzes VPN configuration files, identifies insecure or risky settings, explains their impact, and proposes precise remediation. The product may expose a CLI and a web interface, but both must rely on the same versioned analysis engine and produce consistent findings.

The scanner provides technical evidence and configuration guidance. It must never claim that a configuration is “secure”, “unhackable”, or legally compliant. A successful scan only means that the implemented rules did not identify a known issue in the supplied inputs.

## Priorities

When making a trade-off, use this order:

1. Protect the user's configuration and secrets.
2. Avoid false assurance and destructive remediation.
3. Keep findings technically correct, reproducible, and explainable.
4. Preserve identical behavior between the CLI and web interface.
5. Improve coverage, performance, and user experience.

## Scope

Initially focus on static analysis of explicitly supported VPN formats. Add a VPN implementation only when its parser, semantic model, fixtures, and security rules can be maintained properly. Supported today: WireGuard/wg-quick, strongSwan `swanctl.conf`, Fortinet FortiGate IPsec CLI (`vpn ipsec phase1-interface` / `phase2-interface`), and pfSense/OPNsense `config.xml` (`<ipsec>`). OpenVPN, Stormshield, F5 and other vendors are likely future targets, but support must not be implied until implemented and tested.

The scanner may inspect:

- cryptographic algorithms, key sizes, protocol versions, and negotiation settings;
- authentication, certificate validation, identity matching, and trust configuration;
- routing, DNS, split tunneling, kill-switch, and traffic-leak risks;
- file permissions, secret references, logging, and dangerous operational defaults;
- contradictions, shadowed directives, missing dependencies, and unsupported options;
- deviations from a named, versioned security baseline;
- post-quantum readiness: presence of ML-KEM proposal keywords and observable
  CNSA 2.0 proposal keywords (project interpretation, not a compliance result).

Implemented supporting features:

- selectable, versioned referentials (`default`, `anssi`, `nist`, `bsi`,
  `cnsa2`) with an explicit default referential recorded in every report;
- independent criteria options: PQC (post-quantum readiness, default enabled)
  and DR (Diffusion Restreinte hardening, default disabled);
- a fail-closed line-order normalizer that only moves whole lines or blocks;
- a secure configuration template generator that emits placeholders only;
- optional remote referential manifests fetched over HTTPS at run time
  (metadata and rule identifiers only, strict validation, embedded fallback).

Do not add credential attacks, VPN bypasses, exploitation features, stealth mechanisms, or scanning of third-party infrastructure. Active network checks require a separate, explicit design and must be restricted to systems the user is authorized to test.

## Privacy and secret handling

Treat every submitted file as sensitive, even if it appears to contain only public configuration.

- Parse and analyze locally by default. In the browser, processing must remain client-side unless the user explicitly opts into a documented server-side feature.
- Never transmit configuration contents, private keys, pre-shared keys, passwords, certificates, usernames, internal addresses, hostnames, or derived fingerprints through telemetry, analytics, crash reports, logs, URLs, or error trackers.
- Never persist uploaded content by default. Temporary data must have a documented lifetime and deletion path.
- Do not print secret values. Redact them before formatting errors, findings, debug output, snapshots, or test failures.
- Never include real customer configurations or credentials in fixtures, examples, documentation, commits, issues, or CI artifacts.
- Prefer structural telemetry such as rule identifier, parser version, duration, and success/failure status. Telemetry must be opt-in when it could reveal usage patterns.
- Do not send sensitive input to an LLM or any third-party service.
- Browser builds must not load remote code that can access analyzed files. Pin dependencies and enforce an explicit Content Security Policy.

If a proposed feature weakens these guarantees, stop and document the threat, affected data, alternatives, and required user consent before implementation.

Feature-specific privacy rules:

- The normalizer (`reorderConfig`) works on source text in memory. Its output
  contains the original values, including secrets. Never place that output in a
  report, JSON report, log, diagnostic, telemetry, snapshot or error message.
  The CLI prints it only on explicit `--reorder` to stdout and never modifies
  the input file. Refusal diagnostics contain codes, line numbers and static
  messages only.
- The generator (`generateConfig`) emits `<...>` placeholders and comments only.
  It must never generate, embed or print real keys, preshared keys, passwords,
  certificate material or customer values. Key generation stays with the VPN
  tooling (`wg genkey`, PKI).
- Generated templates are explicitly incomplete until the user replaces the
  placeholders. Do not present a template as ready to use or as secure by
  itself.
- The web interface provides baseline selection, reordering and template
  generation   entirely client-side. The reordered text stays in the browser tab
  and is not uploaded, saved or sent anywhere.
- Remote referentials: the scanner may fetch one JSON manifest from an
  operator-configured URL (`--referentials-url`, `VPNSCAN_REFERENTIALS_URL`,
  or `REFERENTIALS_URL` for the web server). The request is a GET with
  `Accept: application/json`, no body, no credentials, no cookies and no
  analyzed configuration content. The manifest contains metadata and known
  rule identifiers only; it can never contain code, expressions or data. Do
  not persist the manifest on disk or in browser storage. Do not send the
  manifest URL to third parties, analytics or logs. The browser talks only to
  the same-origin `/api/referentials` endpoint; it never fetches a remote URL
  directly.

## Architecture rules

- Keep parsing, normalization, rule evaluation, and report generation separate.
- Use one shared analysis core for all interfaces. UI code must not reimplement security decisions.
- Convert each supported format into a typed normalized model while preserving source locations and enough raw context to explain a finding.
- Parsers must fail closed on ambiguous, truncated, malformed, duplicated, or unsupported security-relevant directives. Return `inconclusive` instead of silently assuming a safe value.
- Do not execute configuration files, shell fragments, hooks, plugins, included scripts, or user-controlled commands.
- Resolve includes only when explicitly enabled and confined to an approved root. Prevent path traversal, symlink escape, recursive inclusion, and unbounded expansion.
- Apply strict limits to file size, nesting, recursion, decompression, token count, and analysis time.
- Keep detection rules data-driven where practical, but do not use an unrestricted expression language or dynamic code loading.
- Every finding must have a stable identifier and every report must record the scanner version, rule-set version, selected baseline, and analysis status.
- Referentials live in one registry (`REFERENTIALS` in `src/core/version.js`)
  with an explicit default (`default`). Every referential records version,
  publisher, title, publication date, retrieval date, rule set and base rule
  list. Unknown names fall back to the default and record the fallback. A
  referential with no rule for the detected format yields `unsupported`, not a
  pass (for example `cnsa2` on a WireGuard file, even with options enabled).
- Remote referential manifests (`src/core/referentials.js`) use
  `schemaVersion: 1`, a `ruleSet` block and a bounded `referentials` array.
  Every entry must have a valid id (matching `[a-z0-9][a-z0-9-]{0,31}`), bounded
  strings, valid ISO dates, a non-empty list of rule IDs that already exist in
  `src/core/rules.js`, and optional https-only source links. The built-in
  `default` id cannot be replaced remotely. Remote entries overlay the
  embedded registry; `default` always stays embedded. URI schemes other than
  `https` are rejected (loopback `http` is accepted only for local tests and
  development), credentials in URLs are rejected, redirects are re-checked,
  and fetches have a timeout (default 3 s) and size limit (default 256 KiB).
  Any failure or validation error falls back to the embedded registry and is
  reported as a visible warning; the report records the referential source
  (`embedded` or remote URL). The CLI must support `--offline` to disable
  remote fetching.
- PQC and DR are criteria options, not referentials. They are recorded in
  `report.options` and add `PQ-001`/`PQ-002` (PQC) and `DR-001`/`DR-002` (DR)
  to the active rule set. The PQC option also controls whether `CNSA-001`
  requires `mlkem1024`. Keep referential metadata separate from option state.
- Referentials must name their actual source (ANSSI, NIST, BSI, NSA CNSA 2.0
  or project) and must state that each alignment rule is a project
  interpretation of observable keywords, not a qualification, classification
  or compliance result. DR means Diffusion Restreinte (French classification
  level); DR rules are project hardening interpretations, not a classification
  decision.
- The normalizer must only move whole lines or blocks. It must preserve values,
  comments and formatting as far as possible, be idempotent, and refuse input
  that the parser reports as malformed, duplicated, ambiguous, inherited or
  including files. It must never edit the input file in place.
- The generator must build templates from the same baseline registry
  (proposal keywords depend on the selected baseline) and reject unknown
  templates, unknown baselines and baselines that do not apply to a template.
  Template compatibility is derived from the referential's base rules for the
  template format (for example a referential without `WG-001` cannot generate
  a WireGuard template). Templates exist for WireGuard, strongSwan, FortiGate
  and pfSense/OPNsense; all work with `default`, and FortiGate/pfSense
  templates also work with `anssi`, `nist` and `bsi`. FortiGate and
  pfSense/OPNsense templates must not emit a post-quantum keyword; they state
  that limitation in a comment.
- Do not implement custom cryptographic primitives or key generation in the
  scanner.

## Findings model

Each rule must define:

- a stable ID, title, severity, and affected VPN implementation;
- the exact condition being checked and its limitations;
- evidence with file and line references, always redacted;
- a concise impact statement tied to a realistic failure mode;
- remediation that preserves valid deployments where possible;
- authoritative references and the date/version on which the rule is based;
- positive, negative, malformed, boundary, and regression fixtures.

Use the statuses `pass`, `fail`, `warning`, `not_applicable`, `unsupported`, and `inconclusive`. Absence of a `fail` is not automatically a `pass`. Severity must reflect technical impact and exposure, not marketing urgency.

Current rule groups: WireGuard (`WG-001` to `WG-007`), strongSwan (`SW-001`
to `SW-007`), FortiGate IPsec (`FG-001` to `FG-005` security findings plus
`FG-006` unsupported-setting reporting), pfSense/OPNsense IPsec (`PF-001` to
`PF-005` security findings plus `PF-006` unsupported-element reporting),
post-quantum readiness (`PQ-001` for WireGuard preshared key, `PQ-002` for
strongSwan ML-KEM proposal keyword; added by the PQC option), referential
alignment (`ANSSI-001`, `NIST-001`, `BSI-001`, `CNSA-001`; strongSwan only)
and restricted-diffusion hardening (`DR-001` WireGuard, `DR-002` strongSwan;
added by the DR option). PQC, alignment and DR rules check observable keywords
only and currently apply to WireGuard/strongSwan only: they must state what
was not verified (version, crypto backend, certificate/signature algorithms,
external post-quantum mechanisms, negotiated key exchange, key custody,
runtime state). For FortiGate, only `vpn ipsec phase1/phase2` edit blocks are
inspected and the PSK value is never stored. For pfSense/OPNsense, only the
`<ipsec>` phase1/phase2 tree is inspected; XML is parsed with a minimal
well-formed parser that rejects DOCTYPE/ENTITY declarations and never expands
entities, and the `<pre-shared-key>` value is never stored.

Autofixes are opt-in. Show a diff before applying one, preserve comments and formatting where possible, create a backup, and never modify private keys or credentials. If a safe mechanical fix cannot be guaranteed, provide guidance only.

## Baselines and compliance profiles

Security and regulatory profiles must be versioned and traceable to primary sources. Record the publisher, document title, revision, publication date, applicable product versions, and retrieval date.

Implemented referentials: `default` (project), `anssi`, `nist`, `bsi`
(observable IPsec/WireGuard alignment rules, project interpretations) and
`cnsa2` (observable CNSA 2.0 IPsec keywords for strongSwan only). Criteria
options: PQC and DR. None of these is a qualification, certification or
compliance result; the reports must say so. Referential metadata records the
publisher, document titles, revision dates and retrieval dates of the source
material in `docs/BASELINES.md`.

Differentiate clearly between:

- a direct technical requirement;
- an implementation recommendation;
- a project interpretation;
- a compensating control;
- a check that cannot be established from static configuration alone.

Never convert a broad regulatory principle into a definitive compliance result. Reports may say that observable settings are aligned or not aligned with a selected profile; they must state what was not inspected, such as runtime state, endpoint security, key custody, network topology, identity governance, and operational procedures.

## Development workflow

Before changing code, inspect the repository structure, existing conventions, supported formats, and tests. Make the smallest coherent change and avoid unrelated refactors.

For every functional change:

1. Define the expected behavior and threat or failure case.
2. Add or update sanitized fixtures.
3. Implement the parser, rule, baseline, normalizer or generator change in the shared core.
4. Add unit and regression tests, including malformed and adversarial inputs.
5. Verify CLI and web results remain equivalent when both exist.
6. Update rule documentation, baseline documentation and version metadata.
7. Run formatting, linting, tests, dependency checks, and a release build.

Do not weaken a security check merely to make a test pass. If expected behavior changes, explain why in the test and changelog.

## Testing requirements

- Prefer small synthetic configurations containing obvious placeholder secrets.
- Test duplicate and conflicting directives, unusual whitespace, comments, encodings, line endings, very large values, recursive includes, invalid paths, and unknown options.
- Add golden report tests only after redaction; normalize timestamps and nondeterministic fields.
- Fuzz parsers and normalization boundaries. A malformed file must produce a controlled result, never a crash or secret-bearing error.
- Test that logs, reports, analytics payloads, and exceptions do not contain fixture secrets.
- Test rule behavior against every supported product/version combination claimed in documentation.
- A new rule is incomplete without at least one true-positive and one true-negative fixture.
- Test every referential and option combination: default selection, rule
  filtering per format, unsupported format/referential combinations (with and
  without options), unknown-name fallback, PQC/CNSA/ANSSI/NIST/BSI/DR fixtures,
  and the `--pqc`/`--no-pqc` and `--dr`/`--no-dr` flags.
- Test the normalizer for canonical order, comment and value preservation,
  idempotence, analysis parity before/after, and refusal of malformed,
  duplicated, include and inheritance input. Diagnostics must never contain
  fixture secrets, even when the normalized content does.
- Test the generator for placeholder-only output, baseline-dependent proposal
  keywords, template/baseline validation, and scanning the template after
  placeholders are replaced with fixture values.
- Test vendor parsers (FortiGate, pfSense/OPNsense) with positive, negative,
  malformed, duplicate, unsupported-setting, oversized and secret-redaction
  cases. Never leak fixture PSKs or keys in reports, text output or
  diagnostics.
- Test remote referentials with a local HTTP fixture server: strict manifest
  validation (schema, ids, unknown rules, non-https sources, duplicates,
  default-id rejection), valid fetch, HTTP/JSON/timeout/size failures, redirect
  handling, embedded fallback without persisting anything, CLI
  `--referentials-url`/env/`--offline`, report source metadata, generator
  compatibility, and the same-origin server endpoint `/api/referentials`.

## Dependencies and supply chain

- Minimize dependencies, pin them with the ecosystem lockfile, and review packages that process untrusted input or handle cryptography.
- Do not introduce abandoned packages, install scripts with unnecessary privileges, opaque binaries, or runtime downloads without explicit justification.
- Verify licenses and provenance. Enable automated vulnerability and secret scanning in CI.
- Do not implement custom cryptographic primitives. Use maintained libraries only when cryptographic processing is genuinely required.
- Release artifacts should be reproducible where feasible, checksummed, and signed.

## Documentation and communication

Use precise language. Distinguish an observed configuration fact from an inferred risk. State uncertainty and unsupported cases directly.

Every user-facing report must include:

- what inputs and VPN implementation were recognized;
- what profile, rule-set version and referential source (embedded or remote)
  were applied;
- findings with redacted evidence and actionable remediation;
- skipped, unsupported, and inconclusive checks;
- a limitation notice explaining that static analysis is not a security or compliance guarantee.

Never use fear-based wording, inflate severity, or hide limitations behind a global score. If a score is introduced, it must remain secondary to the findings and its calculation must be public and deterministic.

## Definition of done

A change is complete only when it preserves privacy, handles invalid input safely, has adequate tests, produces deterministic and redacted output, documents limitations, and passes the project's quality gates. If any of these cannot be verified, report the gap rather than presenting the work as complete.
