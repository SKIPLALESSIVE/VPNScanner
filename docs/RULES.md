# Rules — `vpn-core` 2026.12.5

Statuses: `pass`, `fail`, `warning`, `not_applicable`, `unsupported`, `inconclusive`.
Absence of `fail` is not a `pass`. An ambiguous or malformed security-relevant
input yields `inconclusive`, not a guessed value. Rules are filtered by the
detected format.

All evidence is redacted: secret directive values (`PrivateKey`, `PresharedKey`,
`secret`, passwords, tokens, PINs, FortiGate `set psksecret`, XML
`<pre-shared-key>`) are replaced by `[REDACTED]` before leaving the parser.

## WireGuard (`appliesTo: wireguard`)

| ID | Severity | Status on match | Check |
|----|----------|-----------------|-------|
| WG-001 | high | fail | `[Interface]` has no `PrivateKey`, or the value is not a valid 32-byte base64 key. |
| WG-002 | medium | warning | A `[Peer]` has no `PresharedKey`. |
| WG-003 | medium | warning | A peer routes `0.0.0.0/0` or `::/0` and `[Interface]` has no `DNS`. |
| WG-004 | high | inconclusive | Duplicate singleton directive, invalid value, malformed line, missing or duplicated `[Interface]`. |
| WG-005 | medium | warning | File mode allows group or other access (`mode & 0o077`). Only when file metadata is supplied (CLI). |
| WG-006 | low | unsupported | A directive is not in the supported set for its section. Not evaluated. |
| WG-007 | high | fail | A `[Peer]` has no valid `PublicKey` or no valid `AllowedIPs`. |

Parser diagnostics: `EMPTY_INPUT`, `TOO_LARGE`, `TOO_MANY_LINES`,
`ENCODING_INVALID`, `TOO_MANY_PEERS`, `TOO_MANY_DIRECTIVES`,
`MISSING_SECTION_HEADER`, `UNKNOWN_SECTION`, `MISSING_INTERFACE`,
`DIRECTIVE_OUTSIDE_SECTION`, `MALFORMED_LINE`, `EMPTY_VALUE`, `INVALID_KEY`,
`INVALID_VALUE`, `DUPLICATE_DIRECTIVE`, `DUPLICATE_SECTION`, `UNKNOWN_KEY`.

Limits: 64 KiB, 2000 lines, 64 peers, 32 `AllowedIPs` lines per peer. Hooks
(`PreUp`, `PostUp`, `PreDown`, `PostDown`) are recorded but never executed or
evaluated.

## strongSwan `swanctl.conf` (`appliesTo: strongswan`)

| ID | Severity | Status on match | Check |
|----|----------|-----------------|-------|
| SW-001 | high | fail | Explicit `proposals`, `esp_proposals` or `ah_proposals` contains a weak keyword: `null`, `des`, `3des`, `blowfish*`, `cast128`, `md5`, `md5_128`, `sha1`, `sha1_160`, `rc4`, `modp768`, `modp1024`, `modp1024s160`, `modp1536`, `modp2048s224`, `ecp192`. |
| SW-002 | medium | warning | Explicit `esp_proposals` contains a proposal with no DH group, `none`, or `default` (default includes `none` since strongSwan 6.0.2). Absent `esp_proposals` gives `not_applicable`. |
| SW-003 | medium | warning | A connection sets `version = 1`, `version = 0` or `aggressive = yes`. |
| SW-004 | medium | warning | A `local` or `remote` block sets `auth = psk` (or a `psk-*` variant). |
| SW-005 | medium | warning | A `secrets` block has an inline `secret` value, or secrets exist and the file mode allows group or other access (CLI file input only). |
| SW-006 | high | inconclusive | Duplicate singleton key or duplicate name, invalid value, malformed/unclosed line, or unresolved section inheritance (`name : refs {`). |
| SW-007 | low | unsupported | Unknown setting, unknown block/section, unknown template content, or an `include` directive (not resolved). |

Parser diagnostics: `EMPTY_INPUT`, `TOO_LARGE`, `TOO_MANY_LINES`,
`ENCODING_INVALID`, `TOO_MANY_CONNECTIONS`, `TOO_MANY_CHILDREN`,
`TOO_MANY_SECRETS`, `TOO_MANY_POOLS`, `TOO_DEEP`, `MALFORMED_LINE`,
`MALFORMED_HEADER`, `UNTERMINATED_QUOTE`, `UNCLOSED_BLOCK`, `STRAY_BRACE`,
`EMPTY_VALUE`, `INVALID_VALUE`, `DUPLICATE_KEY`, `DUPLICATE_SECTION`,
`DUPLICATE_NAME`, `UNKNOWN_KEY`, `UNKNOWN_BLOCK`, `UNKNOWN_SECTION`,
`INCLUDE_NOT_RESOLVED`, `INHERITANCE_UNRESOLVED`, `NO_SUPPORTED_SECTION`.

Limits: 64 KiB, 2000 lines, nesting depth 8, 64 connections, 64 children per
connection, 64 secrets, 64 pools. Top-level `*-defaults` templates are recorded
but not evaluated. Includes and section references are never resolved.

`default` proposal keyword is not flagged by SW-001. It is flagged by SW-002
because strongSwan default ESP proposals include `none` (PFS optional). When
`esp_proposals` is absent, strongSwan default proposals apply and SW-002 is
`not_applicable`.

## FortiGate IPsec CLI (`appliesTo: fortigate`)

Recognized input: FortiGate configuration text with a `config vpn ipsec
phase1-interface` (or `phase1`) or `config vpn ipsec phase2-interface` (or
`phase2`) block. `edit`/`next` and `set`/`unset` are parsed; other config
blocks are skipped. The PSK value is never stored.

| ID | Severity | Status on match | Check |
|----|----------|-----------------|-------|
| FG-001 | high | fail | A phase1 entry sets `ike-version 1`. |
| FG-002 | high | fail | A phase1/phase2 `proposal` contains `des`, `3des`, `md5`, `sha1`, `null`, `blowfish*`, `cast128` or `rc4`, or `dhgrp` is 1, 2 or 5. |
| FG-003 | medium | warning | A phase2 entry sets `pfs disable`. |
| FG-004 | medium | warning | A phase1 entry sets `psksecret`; file mode metadata (CLI only) is also reported when it allows group or other access. |
| FG-005 | high | inconclusive | Duplicate singleton key, invalid `ike-version`, malformed line, unclosed edit/config block or stray `next`/`end`. |
| FG-006 | low | unsupported | A `set` key inside a phase1/phase2 entry is not in the supported set. Not evaluated. |

Parser diagnostics: `EMPTY_INPUT`, `TOO_LARGE`, `TOO_MANY_LINES`,
`ENCODING_INVALID`, `TOO_DEEP`, `TOO_MANY_ENTRIES`, `UNCLOSED_EDIT`,
`UNCLOSED_CONFIG`, `STRAY_NEXT`, `STRAY_END`, `STATEMENT_OUTSIDE_EDIT`,
`MALFORMED_LINE`, `EMPTY_VALUE`, `INVALID_VALUE`, `DUPLICATE_KEY`,
`NO_IPSEC_SECTION`.

Limits: 64 KiB, 2000 lines, nesting depth 8, 64 phase1 entries, 64 phase2
entries. No PQC or DR rule is defined for this format in this version.

## pfSense / OPNsense `config.xml` (`appliesTo: pfsense`)

Recognized input: XML with root `<pfsense>` or `<opnsense>` and an `<ipsec>`
section. Only `<phase1>` and `<phase2>` entries are evaluated. XML is parsed
with a minimal well-formed parser: DOCTYPE/ENTITY declarations are rejected,
entities are never expanded, and malformed or unclosed tags fail closed. The
`<pre-shared-key>` value is never stored.

| ID | Severity | Status on match | Check |
|----|----------|-----------------|-------|
| PF-001 | high | fail | Phase1/phase2 uses `des`, `3des`, `blowfish`, `cast128`, `null` or `rc4` encryption, `md5`/`sha1`/`hmac_md5`/`hmac_sha1` integrity, or DH/PFS group 1, 2 or 5. |
| PF-002 | medium | warning | A phase1 entry sets `iketype` to `ikev1` or `auto`. |
| PF-003 | medium | warning | A phase2 entry sets `pfsgroup` to `0` or has no `pfsgroup` element. |
| PF-004 | medium | warning | A phase1 entry uses pre-shared key authentication or has a `<pre-shared-key>` element; file mode metadata (CLI only) is also reported when it allows group or other access. |
| PF-005 | high | inconclusive | Malformed XML, DOCTYPE/ENTITY, duplicate section/ikeid/singleton element, or unknown/missing IPsec section. |
| PF-006 | low | unsupported | An element inside `<ipsec>` phase1/phase2 is not in the supported set. Not evaluated. |

Parser diagnostics: `EMPTY_INPUT`, `TOO_LARGE`, `TOO_MANY_LINES`,
`ENCODING_INVALID`, `TOO_DEEP`, `TOO_MANY_NODES`, `MALFORMED_XML`,
`UNSUPPORTED_XML_DECLARATION`, `UNSUPPORTED_ROOT`, `NO_IPSEC_SECTION`,
`TOO_MANY_ENTRIES`, `DUPLICATE_SECTION`, `DUPLICATE_KEY`, `DUPLICATE_NAME`,
`UNKNOWN_KEY`.

Limits: 64 KiB, 2000 lines, XML depth 32, 10000 nodes, 64 phase1 entries, 64
phase2 entries. No PQC or DR rule is defined for this format in this version.

## Post-quantum and CNSA 2.0 (`PQ-*`, `CNSA-*`)

| ID | Severity | Applies to | Status on match | Check |
|----|----------|------------|-----------------|-------|
| PQ-001 | medium | wireguard | warning | A `[Peer]` has no `PresharedKey`. WireGuard has no hybrid post-quantum key exchange; `PresharedKey` is its only static symmetric mitigation. |
| PQ-002 | medium | strongswan | warning | No connection has an explicit IKE `proposals` value with an ML-KEM keyword (`mlkem512`, `mlkem768`, `mlkem1024`, optionally with a `keX_` prefix). Missing `proposals` or `default` also match. |
| CNSA-001 | high | strongswan | fail | A connection has no explicit IKE `proposals`, a child has no explicit `esp_proposals`, or a proposal uses `default`/`none`, a disallowed keyword, or does not combine AES-256 (`aes256gcm16` or `aes256`), SHA-384/SHA-512 (plus `prfsha384`/`prfsha512` for IKE), `ecp384`/`modp3072`/`modp4096`, and (IKE only) `mlkem1024`. |

PQ-001 and PQ-002 are added by the **PQC option** (default enabled) to every
referential. CNSA-001 is part of the `cnsa2` referential only. All three are
observable-keyword checks. They do not verify the strongSwan version, the
crypto backend or plugin set, certificate/signature algorithms (ML-DSA-87),
external post-quantum mechanisms such as Rosenpass, or the negotiated key
exchange. `cnsa2` is a project interpretation, not a compliance determination.

## Referential alignment and DR hardening (`ANSSI-*`, `NIST-*`, `BSI-*`, `DR-*`)

| ID | Severity | Applies to | Status on match | Check |
|----|----------|------------|-----------------|-------|
| ANSSI-001 | high | strongswan | fail | Explicit IKE and ESP proposals must combine AES-256 (`aes256gcm16` or `aes256`), SHA-256/SHA-384/SHA-512 (plus PRF for IKE), and a DH group `ecp256`, `ecp384`, `ecp521`, `modp3072`, `modp4096`, `modp6144` or `modp8192`. |
| NIST-001 | high | strongswan | fail | Explicit IKE and ESP proposals must combine AES-128/192/256 (GCM or CBC), SHA-256/SHA-384/SHA-512 (plus PRF for IKE), and a DH group `modp2048`, `modp2048s256`, `modp3072`, `modp4096`, `modp6144`, `modp8192`, `ecp256`, `ecp384`, `ecp521`, `curve25519`, `curve448`, `x25519` or `x448`. |
| BSI-001 | high | strongswan | fail | Explicit IKE and ESP proposals must combine AES-128-GCM or AES-256-GCM only (`aes128gcm16` or `aes256gcm16`), SHA-256/SHA-384/SHA-512 PRF for IKE, and a DH group `ecp256`, `ecp384`, `ecp521`, `modp3072` or `modp4096`. |
| DR-001 | high | wireguard | fail | With the DR option enabled: a peer has no `PresharedKey`, a full-tunnel peer has no `DNS` on `[Interface]`, or file mode metadata allows group or other access. |
| DR-002 | high | strongswan | fail | With the DR option enabled: a connection lacks `version = 2`, sets `aggressive = yes` or `auth = psk`, or explicit IKE/ESP proposals do not combine AES-256, SHA-384/SHA-512 (plus PRF for IKE) and DH group `ecp384`, `ecp521`, `modp3072` or `modp4096`. |

ANSSI-001, NIST-001 and BSI-001 are part of the matching referential. DR-001
and DR-002 are added by the DR option (default disabled). Missing explicit
proposals, `default` and `none` are reported as not aligned. BSI-001 does not
map Brainpool curves yet. CNSA-001 requires `mlkem1024` only when the PQC
option is enabled. All these rules are project interpretations of observable
keywords. They do not check certificate/signature algorithms, plugin
availability, runtime negotiation, key custody or operational procedures, and
they are not compliance results.

## Fixtures

WireGuard (`fixtures/wireguard/`):

| File | Purpose |
|------|---------|
| `good.conf` | True negative for WG-001..004, 006, 007. |
| `split-tunnel-no-psk.conf` | WG-002 true positive; WG-003 negative. |
| `full-tunnel-no-dns.conf` | WG-003 true positive. |
| `missing-privatekey.conf` | WG-001 true positive. |
| `duplicate-directive.conf` | WG-004 true positive. |
| `malformed.conf` | WG-004 and WG-006 true positives. |
| `peer-missing-allowedips.conf` | WG-007 true positive. |
| `truncated.conf` | Interface-only input; peer rules `not_applicable`. |

For PQ-001, `good.conf` is the true negative (pass) and
`split-tunnel-no-psk.conf` is the true positive (warning).

strongSwan (`fixtures/strongswan/`):

| File | Purpose |
|------|---------|
| `good.conf` | True negative for SW-001..004, 006, 007. |
| `weak-algorithms.conf` | SW-001, SW-003, SW-004 true positives. |
| `esp-no-pfs.conf` | SW-002 true positive. |
| `secrets-inline.conf` | SW-005 true positive; redaction check. |
| `duplicate-key.conf` | SW-006 true positive. |
| `inheritance.conf` | SW-006 true positive (unresolved inheritance). |
| `includes.conf` | SW-007 true positive (unknown setting, include). |
| `unterminated.conf` | Parser error, fail closed. |
| `pqc-hybrid.conf` | PQ-002 true negative (hybrid `ke1_mlkem768`); CNSA-001 true positive under `cnsa2` (needs `mlkem1024`). |
| `cnsa2-aligned.conf` | True negative for CNSA-001 and PQ-002 under `cnsa2`. |

FortiGate (`fixtures/fortigate/`):

| File | Purpose |
|------|---------|
| `good.conf` | True negative for FG-001..003, 005, 006; FG-004 not applicable. |
| `risky.conf` | True positive for FG-001..004 (IKEv1, weak proposal/DH, PFS disabled, inline PSK); redaction check. |
| `malformed.conf` | FG-005 true positive (duplicate key, unclosed edit/config). |

pfSense/OPNsense (`fixtures/pfsense/`):

| File | Purpose |
|------|---------|
| `good.xml` | True negative for PF-001..003, 005, 006; PF-004 not applicable. |
| `risky.xml` | True positive for PF-001..004 (weak algorithms, IKEv1, PFS disabled, inline PSK); redaction check. |
| `malformed.xml` | PF-005 true positive (unclosed XML). |

All fixtures use synthetic placeholder keys and secrets. Never add real keys,
secrets or customer configurations.
