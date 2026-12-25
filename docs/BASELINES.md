# Baselines and profiles

A profile is versioned and recorded in every report together with the scanner
version and rule-set version. An unknown profile name falls back to `default`
and the report records `profile.requested` and `profile.fallbackToDefault`.
Rules are filtered by the detected format.

## `default` — VPN static baseline (WireGuard + strongSwan, project profile)

- Profile version: `2026.12.2`, published `2026-12-24`, retrieved `2026-12-24`.
- Publisher: VPN Configuration Scanner project.
- Rule set: `vpn-core` `2026.12.2`.
- Rules: WG-001 to WG-007, SW-001 to SW-007.
- Type: **project interpretation** of WireGuard and strongSwan documentation
  and RFC 8247. It is not a regulatory compliance profile.

## `wireguard` — WireGuard static baseline (project profile)

- Profile version: `2026.12.2`.
- Rules: WG-001 to WG-007.
- Sources: WireGuard quickstart, `wg(8)` and `wg-quick(8)` manuals.

## `strongswan` — strongSwan swanctl static baseline (project profile)

- Profile version: `2026.12.2`.
- Rules: SW-001 to SW-007.
- Sources: strongSwan `swanctl.conf` manual, strongSwan algorithm proposals
  documentation, RFC 8247.

Primary sources (all retrieved 2026-12-24):

| Source | URL |
|--------|-----|
| `wg(8)` manual | https://git.zx2c4.com/wireguard-tools/about/doc/man/wg.8 |
| `wg-quick(8)` manual | https://git.zx2c4.com/wireguard-tools/about/doc/man/wg-quick.8 |
| WireGuard Quickstart | https://www.wireguard.com/quickstart/ |
| WireGuard Protocol | https://www.wireguard.com/protocol/ |
| strongSwan swanctl.conf | https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html |
| strongSwan Algorithm Proposals | https://docs.strongswan.org/docs/latest/config/proposals.html |
| RFC 8247 (IKEv2 algorithms) | https://datatracker.ietf.org/doc/html/rfc8247 |

Classification of checks:

- Direct technical requirements: key syntax (WG-001, WG-007), algorithm
  requirements from RFC 8247 (SW-001), directive ambiguity (WG-004, SW-006).
- Implementation recommendations: preshared key (WG-002), DNS with full tunnel
  (WG-003), PFS (SW-002), IKEv2 over IKEv1 (SW-003), pubkey over PSK (SW-004),
  file permissions and inline secrets (WG-005, SW-005).
- Not established from static configuration: runtime state, endpoint security,
  key custody, network topology, identity governance, operational procedures,
  included files, inherited sections and actually negotiated algorithms.

A passing scan means only that the listed rules found no issue in the supplied
file. It is not a security or compliance guarantee.
