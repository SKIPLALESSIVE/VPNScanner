# Referentials (baselines) and criteria options

A referential is a named source of requirements (ANSSI, NIST, BSI, NSA
CNSA 2.0) or the project default. Each referential is versioned and recorded
in every report together with the scanner version and rule-set version. The
default referential is `default`. Select another one with `--referential`
(CLI), the referential cards (web interface) or the `referential` option of
`analyze()` (`baseline` and `profile` are kept as aliases).

Criteria options are separate from the referential:

- **PQC** (`--pqc` / `--no-pqc`, default **enabled**): adds `PQ-001`
  (WireGuard peer without `PresharedKey`) and `PQ-002` (strongSwan IKE
  proposals without an ML-KEM keyword). For `cnsa2`, the PQC option also
  controls whether `CNSA-001` requires `mlkem1024`.
- **DR** (`--dr` / `--no-dr`, default **disabled**): adds restricted-diffusion
  (Diffusion Restreinte) hardening rules `DR-001` (WireGuard) and `DR-002`
  (strongSwan).

An unknown referential name falls back to `default` and the report records
`profile.requested` and `profile.fallbackToDefault`. If the selected
referential has no rule for the detected format, the analysis status is
`unsupported` and no rule is evaluated. This applies, for example, to `cnsa2`
with a WireGuard, FortiGate or pfSense/OPNsense file, even if the PQC or DR
option is enabled.

## Remote referentials

By default the scanner uses the embedded registry. It can also fetch a JSON
manifest from an operator-configured URL so that referential metadata and
rule lists stay up to date without rebuilding the scanner:

- CLI: `--referentials-url https://example.test/referentials.json` or
  `VPNSCAN_REFERENTIALS_URL`. `--offline` disables all remote fetching.
- Web server: `REFERENTIALS_URL`. The browser calls only the same-origin
  endpoint `/api/referentials`; it never fetches a remote URL directly.

Privacy and supply-chain rules: the request is a GET with
`Accept: application/json`, no body, no credentials, no cookies and no user
configuration. The manifest contains metadata and known rule identifiers only,
never code or expressions. Nothing is persisted to disk or browser storage. A
manifest can overlay or add entries except `default`, which always stays
embedded. URLs must use `https` (loopback `http` is accepted only for local
tests), must not contain credentials, and redirects are re-checked. Fetches
use a timeout (default 3 s) and a size limit (default 256 KiB). On any failure
(network, HTTP, JSON, schema, unknown rule id, size, timeout) the embedded
registry is used and a visible warning is shown. Every report records
`profile.source` (`embedded` or remote URL).

Manifest schema version 1 (example for one entry):

```json
{
  "schemaVersion": 1,
  "generated": "2026-12-25",
  "ruleSet": { "id": "vpn-core", "version": "2026.12.5", "published": "2026-12-25" },
  "referentials": [
    {
      "id": "anssi",
      "short": "ANSSI",
      "label": "ANSSI",
      "description": "ANSSI IPsec guidance, project interpretation.",
      "version": "2026.12.5",
      "publisher": "ANSSI guides (project interpretation)",
      "title": "ANSSI-aligned IPsec and WireGuard baseline (project interpretation)",
      "published": "2026-12-25",
      "retrieved": "2026-12-25",
      "ruleSet": "vpn-core",
      "rules": ["WG-001", "SW-001", "ANSSI-001"],
      "sources": [{ "title": "ANSSI IPsec guide", "url": "https://messervices.cyber.gouv.fr/documents-guides/NT_IPsec.pdf" }]
    }
  ]
}
```

A server can also serve its current registry at `/api/referentials` for
inspection. Remote entries must use rule IDs that already exist in this
scanner version; adding a new rule still requires a code change, fixtures and
tests. The manifest cannot carry executable logic.

All referentials below are project interpretations of public guidance. None
is a qualification, certification or regulatory compliance result.

## `default` — Project baseline (WireGuard + strongSwan + FortiGate + pfSense/OPNsense, project profile)

- Referential version: `2026.12.5`, published `2026-12-25`, retrieved `2026-12-25`.
- Publisher: VPN Configuration Scanner project.
- Rule set: `vpn-core` `2026.12.5`.
- Base rules: WG-001 to WG-007, SW-001 to SW-007, FG-001 to FG-006, PF-001 to PF-006.
- Type: **project interpretation** of WireGuard and strongSwan documentation,
  RFC 8247 and NIST FIPS 203. It is not tied to one regulator.

## `anssi` — ANSSI-aligned baseline (project interpretation)

- Referential version: `2026.12.5`.
- Base rules: WG-001 to WG-007, SW-001 to SW-007, FG-001 to FG-006, PF-001 to PF-006, ANSSI-001.
- ANSSI-001 checks observable proposal keywords: explicit IKE and ESP
  proposals combining AES-256 (`aes256gcm16` or `aes256`), SHA-256/SHA-384/
  SHA-512 (plus PRF for IKE), and DH groups `ecp256`, `ecp384`, `ecp521`,
  `modp3072`, `modp4096`, `modp6144` or `modp8192`.
- Sources: ANSSI *Recommandations de sécurité relatives à IPsec pour la
  protection des flux réseau* (2015) and its guide page on MesServicesCyber.
- Limitations: the ANSSI guide covers many controls that are not visible in a
  `swanctl.conf` file (certificates, topology, administration, logging). This
  is not an ANSSI qualification.

## `nist` — NIST-aligned baseline (project interpretation)

- Referential version: `2026.12.5`.
- Base rules: WG-001 to WG-007, SW-001 to SW-007, FG-001 to FG-006, PF-001 to PF-006, NIST-001.
- NIST-001 checks observable proposal keywords: explicit IKE and ESP proposals
  combining AES-128/192/256 (GCM or CBC), SHA-256/SHA-384/SHA-512 (plus PRF
  for IKE), and DH groups `ecp256`, `ecp384`, `ecp521`, `curve25519`,
  `curve448`, `x25519`, `x448`, `modp2048`, `modp2048s256`, `modp3072`,
  `modp4096`, `modp6144` or `modp8192`.
- Sources: NIST SP 800-77 Revision 1 *Guide to IPsec VPNs* (June 2020) and
  RFC 8247.
- Limitations: only proposal keywords are checked. PQC is controlled by the
  PQC option (`PQ-002` accepts ML-KEM-512/768/1024; FIPS 203 recommends
  ML-KEM-768 as default). This is not a NIST validation or compliance result.

## `bsi` — BSI-aligned baseline (project interpretation)

- Referential version: `2026.12.5`.
- Base rules: WG-001 to WG-007, SW-001 to SW-007, FG-001 to FG-006, PF-001 to PF-006, BSI-001.
- BSI-001 checks observable proposal keywords: explicit IKE and ESP proposals
  combining AES-128-GCM or AES-256-GCM only (`aes128gcm16`, `aes256gcm16`),
  SHA-256/SHA-384/SHA-512 PRF for IKE, and DH groups `ecp256`, `ecp384`,
  `ecp521`, `modp3072` or `modp4096`.
- Sources: BSI TR-02102-3 *Use of IPsec and IKEv2*, version 2026-01
  (27.01.2026).
- Limitations: BSI TR-02102-3 also recommends Brainpool curves and hybrid key
  agreement from 2032. Those keywords are not mapped in this version, so a
  Brainpool-only proposal is reported as not aligned. This is not a BSI
  certification.

## `cnsa2` — CNSA 2.0 observable IPsec baseline (project interpretation, strongSwan only)

- Referential version: `2026.12.5`.
- Base rules: SW-001 to SW-007, CNSA-001.
- Scope: strongSwan `swanctl.conf` only. WireGuard, FortiGate and pfSense/OPNsense input returns `unsupported`.
- CNSA-001 checks observable proposal keywords: AES-256 (`aes256gcm16` or
  `aes256`), SHA-384/SHA-512 (plus `prfsha384`/`prfsha512` for IKE), DH group
  `ecp384`, `modp3072` or `modp4096`, and, when the PQC option is enabled,
  `mlkem1024` for IKE.
- Sources: NSA CNSA 2.0 FAQ v2.2 (October 2026),
  `draft-guthrie-cnsa2-ipsec-profile-05`, strongSwan algorithm proposals
  documentation (CNSA 2.0 section).
- Limitations: not a compliance determination. Does not cover NSS acquisition
  rules, ML-DSA-87 certificate/signature algorithms, firmware signing, key
  custody or operational procedures.

## Criteria options

### PQC — post-quantum readiness (default enabled)

- `PQ-001` (WireGuard): every peer should have `PresharedKey`. WireGuard has
  no hybrid post-quantum key exchange; `PresharedKey` is its only static
  symmetric mitigation. External mechanisms such as Rosenpass are not
  inspected.
- `PQ-002` (strongSwan): every connection should have an explicit IKE
  proposal with an ML-KEM keyword (`mlkem512`, `mlkem768`, `mlkem1024`,
  optionally with a `keX_` prefix). Keyword presence only; strongSwan version,
  crypto plugin/backend availability, ML-DSA/SLH-DSA authentication and the
  negotiated key exchange are not verified.
- Sources: WireGuard protocol, strongSwan 6.0 release notes, strongSwan
  algorithm proposals documentation, NIST FIPS 203.

### DR — Diffusion Restreinte hardening (default disabled)

- `DR-001` (WireGuard): every peer has `PresharedKey`, full-tunnel routing
  has `DNS`, and file mode metadata (if supplied) does not allow group or
  other access.
- `DR-002` (strongSwan): connections set `version = 2`, do not use
  `aggressive = yes` or `auth = psk`, and explicit IKE/ESP proposals match
  AES-256 (`aes256gcm16` or `aes256`), SHA-384/SHA-512 (plus PRF for IKE) and
  DH group `ecp384`, `ecp521`, `modp3072` or `modp4096`.
- Sources: ANSSI *Corpus documentaire IPsec DR à destination des industriels –
  Version 1.0* (2023-03-02), ANSSI IPsec recommendations (2015), strongSwan
  `swanctl.conf`, WireGuard protocol.
- Limitations: there is no published ANSSI DR profile for WireGuard and no
  published strongSwan `swanctl.conf` profile in the ANSSI DR corpus checked.
  DR-001 and DR-002 are project interpretations of restricted-diffusion
  hardening, not a classification decision. Runtime state, key custody,
  certificate/signature algorithms and file ownership are not inspected.

## Primary sources

| Source | URL | Retrieved |
|--------|-----|-----------|
| `wg(8)` manual | https://git.zx2c4.com/wireguard-tools/about/doc/man/wg.8 | 2026-12-24 |
| `wg-quick(8)` manual | https://git.zx2c4.com/wireguard-tools/about/doc/man/wg-quick.8 | 2026-12-24 |
| WireGuard Quickstart | https://www.wireguard.com/quickstart/ | 2026-12-24 |
| WireGuard Protocol | https://www.wireguard.com/protocol/ | 2026-12-25 |
| strongSwan swanctl.conf | https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html | 2026-12-24 |
| strongSwan Algorithm Proposals | https://docs.strongswan.org/docs/latest/config/proposals.html | 2026-12-25 |
| strongSwan Algorithm Proposals (CNSA 2.0) | https://docs.strongswan.org/docs/latest/config/IKEv2CipherSuites.html | 2026-12-25 |
| strongSwan 6.0.0 release (ML-KEM) | https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html | 2026-12-25 |
| RFC 8247 (IKEv2 algorithms) | https://datatracker.ietf.org/doc/html/rfc8247 | 2026-12-25 |
| FIPS 203 (ML-KEM) | https://csrc.nist.gov/pubs/fips/203/final | 2026-12-25 |
| ANSSI IPsec recommendations (2015) | https://messervices.cyber.gouv.fr/documents-guides/NT_IPsec.pdf | 2026-12-25 |
| ANSSI IPsec guide page | https://messervices.cyber.gouv.fr/guides/recommandations-de-securite-relatives-ipsec | 2026-12-25 |
| ANSSI IPsec DR corpus (2023) | https://cyber.gouv.fr/nous-connaitre/publications/publications-scientifiques/corpus-documentaire-ipsec-dr-a-destination-des-industriels | 2026-12-25 |
| BSI TR-02102-3 (2026-01) | https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-3.html | 2026-12-25 |
| NIST SP 800-77r1 (2020) | https://csrc.nist.gov/pubs/sp/800/77/r1/final | 2026-12-25 |
| NSA CNSA 2.0 FAQ v2.2 (October 2026) | https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDFA_2.0_FAQ_.PDF | 2026-12-25 |
| CNSA 2.0 IPsec profile draft | https://datatracker.ietf.org/doc/draft-guthrie-cnsa2-ipsec-profile | 2026-12-25 |
| Fortinet FortiOS CLI Reference (vpn ipsec phase1-interface / phase2-interface) | https://docs.fortinet.com/document/fortigate/7.6.0/cli-reference | 2026-12-25 |
| pfSense IPsec documentation | https://docs.netgate.com/pfsense/en/latest/vpn/ipsec/index.html | 2026-12-25 |
| OPNsense Virtual Private Networks (IPsec) | https://docs.opnsense.org/manual/vpnet.html | 2026-12-25 |
| pfSense Backup and Restore (config.xml) | https://docs.netgate.com/pfsense/en/latest/backup/index.html | 2026-12-25 |
| OPNsense Configuration | https://docs.opnsense.org/manual/config.html | 2026-12-25 |

Classification of checks:

- Direct technical requirements: key syntax (WG-001, WG-007), algorithm
  requirements from RFC 8247 (SW-001), directive ambiguity (WG-004, SW-006).
- Implementation recommendations: preshared key and PQ mitigation (WG-002,
  PQ-001), DNS with full tunnel (WG-003), PFS (SW-002), IKEv2 over IKEv1
  (SW-003), pubkey over PSK (SW-004), file permissions and inline secrets
  (WG-005, SW-005), ML-KEM keyword presence (PQ-002), referential alignment
  (ANSSI-001, NIST-001, BSI-001, CNSA-001), DR hardening (DR-001, DR-002),
  FortiGate IKEv2/algorithm/PFS/PSK checks (FG-001 to FG-004) and
  pfSense/OPNsense IKEv2/algorithm/PFS/PSK checks (PF-001 to PF-004).
- Unsupported coverage reporting: FG-006 and PF-006 list settings or elements
  that were not evaluated.
- Project interpretations: ANSSI-001, NIST-001, BSI-001, CNSA-001, DR-001,
  DR-002. They check observable keywords only.
- Not established from static configuration: runtime state, endpoint security,
  key custody, network topology, identity governance, operational procedures,
  included files, inherited sections, strongSwan version and crypto backend
  availability, certificate/signature algorithms, and actually negotiated
  algorithms.

A passing scan means only that the selected referential's rules and enabled
options found no issue in the supplied file. It is not a security or
compliance guarantee.
