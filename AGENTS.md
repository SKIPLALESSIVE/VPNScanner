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

Initially focus on static analysis of explicitly supported VPN formats. Add a VPN implementation only when its parser, semantic model, fixtures, and security rules can be maintained properly. Likely targets include WireGuard, OpenVPN, strongSwan/IPsec, and common vendor exports, but support must not be implied until implemented and tested.

The scanner may inspect:

- cryptographic algorithms, key sizes, protocol versions, and negotiation settings;
- authentication, certificate validation, identity matching, and trust configuration;
- routing, DNS, split tunneling, kill-switch, and traffic-leak risks;
- file permissions, secret references, logging, and dangerous operational defaults;
- contradictions, shadowed directives, missing dependencies, and unsupported options;
- deviations from a named, versioned security baseline.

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

## Architecture rules

- Keep parsing, normalization, rule evaluation, and report generation separate.
- Use one shared analysis core for all interfaces. UI code must not reimplement security decisions.
- Convert each supported format into a typed normalized model while preserving source locations and enough raw context to explain a finding.
- Parsers must fail closed on ambiguous, truncated, malformed, duplicated, or unsupported security-relevant directives. Return `inconclusive` instead of silently assuming a safe value.
- Do not execute configuration files, shell fragments, hooks, plugins, included scripts, or user-controlled commands.
- Resolve includes only when explicitly enabled and confined to an approved root. Prevent path traversal, symlink escape, recursive inclusion, and unbounded expansion.
- Apply strict limits to file size, nesting, recursion, decompression, token count, and analysis time.
- Keep detection rules data-driven where practical, but do not use an unrestricted expression language or dynamic code loading.
- Every finding must have a stable identifier and every report must record the scanner version, rule-set version, selected profile, and analysis status.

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

Autofixes are opt-in. Show a diff before applying one, preserve comments and formatting where possible, create a backup, and never modify private keys or credentials. If a safe mechanical fix cannot be guaranteed, provide guidance only.

## Baselines and compliance profiles

Security and regulatory profiles must be versioned and traceable to primary sources. Record the publisher, document title, revision, publication date, applicable product versions, and retrieval date.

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
3. Implement the parser or rule change in the shared core.
4. Add unit and regression tests, including malformed and adversarial inputs.
5. Verify CLI and web results remain equivalent when both exist.
6. Update rule documentation and version metadata.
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
- what profile and rule-set version were applied;
- findings with redacted evidence and actionable remediation;
- skipped, unsupported, and inconclusive checks;
- a limitation notice explaining that static analysis is not a security or compliance guarantee.

Never use fear-based wording, inflate severity, or hide limitations behind a global score. If a score is introduced, it must remain secondary to the findings and its calculation must be public and deterministic.

## Definition of done

A change is complete only when it preserves privacy, handles invalid input safely, has adequate tests, produces deterministic and redacted output, documents limitations, and passes the project's quality gates. If any of these cannot be verified, report the gap rather than presenting the work as complete.
