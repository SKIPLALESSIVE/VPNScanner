# Baselines and referentials

A baseline (referential) is versioned and recorded in every report together
with the scanner version and rule-set version. The default baseline is
`default`. Select another baseline with `--baseline <name>` (CLI), the
baseline selector (web interface) or the `baseline` option of `analyze()`
(the option `profile` is kept as an alias). An unknown name falls back to
`default` and the report records `profile.requested` and
`profile.fallbackToDefault`. Rules are filtered by the selected baseline and
by the detected format. If the selected baseline has no rule for the detected
format, the analysis status is `unsupported` and no rule is evaluated.

All baselines below are project interpretations of public guidance. None is a
regulatory compliance certification, and `cnsa2` does not certify CNSA 2.0
compliance.

## `default` — VPN static baseline (WireGuard + strongSwan, project profile)

- Baseline version: `2026.12.3`, published `2026-12-25`, retrieved `2026-12-25`.
- Publisher: VPN Configuration Scanner project.
- Rule set: `vpn-core` `2026.12.3`.
- Rules: WG-001 to WG-007, SW-001 to SW-007, PQ-001, PQ-002.
- Type: **project interpretation** of WireGuard and strongSwan documentation,
  RFC 8247 and NIST FIPS 203. It is not a regulatory compliance profile.

## `wireguard` — WireGuard static baseline (project profile)

- Baseline version: `2026.12.3`.
- Rules: WG-001 to WG-007, PQ-001.
- Sources: WireGuard quickstart, `wg(8)` and `wg-quick(8)` manuals.

## `strongswan` — strongSwan swanctl static baseline (project profile)

- Baseline version: `2026.12.3`.
- Rules: SW-001 to SW-007, PQ-002.
- Sources: strongSwan `swanctl.conf` manual, strongSwan algorithm proposals
  documentation, RFC 8247, strongSwan 6.0 release notes (ML-KEM).

## `pqc` — Post-quantum readiness baseline (project profile)

- Baseline version: `2026.12.3`.
- Rules: WG-001, WG-002, WG-003, WG-004, WG-007, SW-001, SW-002, SW-003,
  SW-004, PQ-001, PQ-002.
- Focus: cryptographic strength and post-quantum readiness. File-permission and
  unsupported-setting hygiene rules are not part of this baseline.
- Sources: WireGuard protocol, strongSwan 6.0 release notes, strongSwan
  algorithm proposals documentation, NIST FIPS 203.
- For WireGuard, the only static post-quantum mitigation is `PresharedKey`
  (symmetric). WireGuard has no hybrid post-quantum key exchange. External
  mechanisms (for example Rosenpass) are not inspected.
- For strongSwan, PQ-002 checks keyword presence only (`mlkem512`,
  `mlkem768`, `mlkem1024`, optionally with a `keX_` prefix). It does not verify
  the strongSwan version, the ML-KEM backend, or the negotiated key exchange.

## `cnsa2` — CNSA 2.0 observable IPsec baseline (project interpretation, strongSwan only)

- Baseline version: `2026.12.3`.
- Rules: SW-001, SW-002, SW-003, SW-004, PQ-002, CNSA-001.
- Scope: strongSwan `swanctl.conf` only. WireGuard input returns `unsupported`.
- Type: **project interpretation** of the algorithms named by NSA CNSA 2.0 for
  IPsec (AES-256, SHA-384/SHA-512, ML-KEM-1024, ECP-384) expressed as observable
  proposal keywords. It is not a compliance determination and does not cover
  NSS acquisition rules, ML-DSA-87 certificate/signature algorithms, firmware
  signing, key custody or operational procedures.
- Sources: NSA CNSA 2.0 FAQ v2.2 (October 2026),
  `draft-guthrie-cnsa2-ipsec-profile-05`,
  strongSwan algorithm proposals documentation (CNSA 2.0 section).

## Primary sources

| Source | URL | Retrieved |
|--------|-----|-----------|
| `wg(8)` manual | https://git.zx2c4.com/wireguard-tools/about/doc/man/wg.8 | 2026-12-24 |
| `wg-quick(8)` manual | https://git.zx2c4.com/wireguard-tools/about/doc/man/wg-quick.8 | 2026-12-24 |
| WireGuard Quickstart | https://www.wireguard.com/quickstart/ | 2026-12-24 |
| WireGuard Protocol | https://www.wireguard.com/protocol/ | 2026-12-24 |
| strongSwan swanctl.conf | https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html | 2026-12-24 |
| strongSwan Algorithm Proposals | https://docs.strongswan.org/docs/latest/config/proposals.html | 2026-12-25 |
| strongSwan Algorithm Proposals (CNSA 2.0) | https://docs.strongswan.org/docs/latest/config/IKEv2CipherSuites.html | 2026-12-25 |
| strongSwan 6.0.0 release (ML-KEM) | https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html | 2026-12-25 |
| RFC 8247 (IKEv2 algorithms) | https://datatracker.ietf.org/doc/html/rfc8247 | 2026-12-24 |
| FIPS 203 (ML-KEM) | https://csrc.nist.gov/pubs/fips/203/final | 2026-12-25 |
| NSA CNSA 2.0 FAQ v2.2 (October 2026) | https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDFA_2.0_FAQ_.PDF | 2026-12-25 |
| CNSA 2.0 IPsec profile draft | https://datatracker.ietf.org/doc/draft-guthrie-cnsa2-ipsec-profile | 2026-12-25 |

Classification of checks:

- Direct technical requirements: key syntax (WG-001, WG-007), algorithm
  requirements from RFC 8247 (SW-001), directive ambiguity (WG-004, SW-006),
  ML-KEM keyword presence (PQ-002 is an implementation recommendation).
- Implementation recommendations: preshared key and PQ mitigation (WG-002,
  PQ-001), DNS with full tunnel (WG-003), PFS (SW-002), IKEv2 over IKEv1
  (SW-003), pubkey over PSK (SW-004), file permissions and inline secrets
  (WG-005, SW-005), CNSA 2.0 keyword alignment (CNSA-001, project interpretation).
- Not established from static configuration: runtime state, endpoint security,
  key custody, network topology, identity governance, operational procedures,
  included files, inherited sections, strongSwan version and crypto backend
  availability, certificate/signature algorithms, and actually negotiated
  algorithms.

A passing scan means only that the selected baseline's listed rules found no
issue in the supplied file. It is not a security or compliance guarantee.
