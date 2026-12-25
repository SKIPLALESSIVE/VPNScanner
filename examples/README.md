# Example configurations

Synthetic example configurations to try the scanner by hand. All keys, secrets,
identities and addresses are placeholders. Never put real keys or customer
configurations in this directory.

| File | Format | Purpose |
|------|--------|---------|
| `wireguard-client-safe.conf` | WireGuard | Full-tunnel remote-access client with DNS and preshared key. |
| `wireguard-site-to-site.conf` | WireGuard | Gateway with two peers and split routes. |
| `wireguard-risky.conf` | WireGuard | Risky demo: no preshared key, full tunnel without DNS, duplicate directive, unknown directive, no file-mode restriction. |
| `strongswan-site-to-site.conf` | strongSwan `swanctl.conf` | IKEv2 site-to-site with certificates, explicit DH group and a pool. |
| `strongswan-legacy-risky.conf` | strongSwan `swanctl.conf` | Risky demo: IKEv1, weak algorithms, PSK authentication, inline secret. |
| `fortigate-legacy-risky.conf` | FortiGate IPsec CLI | Risky demo: IKEv1, weak proposal/DH group, PFS disabled, inline PSK placeholder. |
| `pfsense-legacy-risky.xml` | pfSense/OPNsense `config.xml` | Risky demo: IKEv1, weak algorithms, PFS disabled, inline PSK placeholder. |

Scan an example:

```sh
node src/cli.js examples/wireguard-risky.conf
node src/cli.js examples/strongswan-legacy-risky.conf --referential default --format json
node src/cli.js examples/fortigate-legacy-risky.conf --referential anssi
node src/cli.js examples/pfsense-legacy-risky.xml --referential nist --format json
```

A WireGuard file that contains a `PrivateKey` gets a WG-005 warning when its
file mode allows group or other access. A git checkout usually creates files
with mode 644. Copy the file and run `chmod 600` on the copy to get no WG-005
warning.

These examples are documentation, not test fixtures. Regression fixtures live
in `fixtures/` and are described in `docs/RULES.md`. A clean scan is not a
security or compliance guarantee.
