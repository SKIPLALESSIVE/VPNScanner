# VPN Configuration Scanner

Defensive, local-first static analysis for VPN configuration files. It finds
risky settings, explains their impact and gives precise remediation. Files are
processed locally: the CLI reads a local file and the web interface analyzes in
the browser. Nothing is uploaded or persisted.

Supported formats (v0.5.1):

- WireGuard / wg-quick (`[Interface]`, `[Peer]`)
- strongSwan `swanctl.conf` (`connections`, `secrets`, `pools`)
- Fortinet FortiGate IPsec CLI (`config vpn ipsec phase1-interface` / `phase2-interface`)
- pfSense / OPNsense `config.xml` (`<ipsec>` phase1/phase2)

Other formats (OpenVPN, Stormshield, F5, etc.) are reported as unsupported.
Includes and section inheritance are not resolved; they are reported as
unsupported or inconclusive.

The scanner also provides:

- selectable referentials: `default` (project), `anssi`, `nist`, `bsi` and
  `cnsa2` (NSA CNSA 2.0, strongSwan only);
- criteria options: PQC (post-quantum readiness, enabled by default) and DR
  (Diffusion Restreinte hardening, disabled by default);
- a fail-closed line-order normalizer (`--reorder`);
- an optional remote referential manifest fetched over HTTPS, with strict
  schema validation and embedded fallback;
- a secure configuration template generator (`--generate`).

A scan is not a security or compliance guarantee. See the limitation notice in
every report and `AGENTS.md` for the project rules.

## Usage

Requirements: Node.js 20 or later. No runtime dependencies.

### CLI

```sh
node src/cli.js path/to/wg0.conf
node src/cli.js path/to/swanctl.conf --format json
node src/cli.js path/to/swanctl.conf --referential anssi
node src/cli.js path/to/swanctl.conf --referential cnsa2
node src/cli.js path/to/wg0.conf --no-pqc
node src/cli.js path/to/swanctl.conf --referential bsi --dr
node src/cli.js --list-referentials
node src/cli.js --list-templates
node src/cli.js --generate wireguard-client --referential nist --dr
node src/cli.js path/to/wg0.conf --reorder > /tmp/wg0.ordered.conf
node src/cli.js path/to/fw.conf --referential anssi
node src/cli.js path/to/config.xml --referential nist
node src/cli.js --list-referentials --referentials-url https://example.test/referentials.json
VPNSCAN_REFERENTIALS_URL=https://example.test/referentials.json node src/cli.js path/to/wg0.conf
node src/cli.js --list-referentials --offline
node src/cli.js --help
```

Referentials: `default` (project), `anssi`, `nist`, `bsi` and `cnsa2` (NSA
CNSA 2.0, strongSwan only). `--baseline` and `--profile` are accepted as
aliases of `--referential`. An unknown referential falls back to `default` and
the report records the fallback. A referential with no rule for the detected
format yields `unsupported`, not a pass. See `docs/BASELINES.md`.

Separate options: `--pqc` / `--no-pqc` (default: enabled) adds post-quantum
readiness rules PQ-001 and PQ-002; `--dr` / `--no-dr` (default: disabled) adds
Diffusion Restreinte hardening rules DR-001 and DR-002. Option state is
recorded in the report.

`--reorder` prints the configuration with sections and directives in canonical
order and refuses ambiguous, malformed, include or inheritance input. It moves
whole lines only, keeps values and comments, and does not modify the input
file. The output contains your original values: redirect it to a file and set
mode `600`. Do not paste the output into reports or tickets.

`--generate <template>` prints a secure template with `<...>` placeholders only.
No key or secret is generated. Templates: `wireguard-client`,
`wireguard-site-to-site`, `strongswan-site-to-site`, `fortigate-site-to-site`
and `pfsense-site-to-site`. Templates use the default referential when
`--referential` is omitted; FortiGate and pfSense/OPNsense templates also work
with `anssi`, `nist` and `bsi`. The selected referential and PQC/DR options
control the strongSwan proposal keywords (hybrid ML-KEM-768 with PQC,
ML-KEM-1024 for `cnsa2` with PQC, no ML-KEM with `--no-pqc`). FortiGate and
pfSense/OPNsense templates emit no post-quantum keyword and say so in a
comment.

Remote referentials: `--referentials-url <url>` (or
`VPNSCAN_REFERENTIALS_URL`) fetches a JSON manifest of referential metadata and
known rule identifiers. The request is a GET with no body, no credentials and
no configuration content. Nothing is persisted. On any failure (network,
HTTP, JSON, schema, timeout, size) the embedded referentials are used and a
warning is printed to stderr. `--offline` disables all remote fetching. The
report records `profile.source` (`embedded` or remote URL). See
`docs/BASELINES.md` for the manifest schema.

Exit code `0`: no finding with status `fail`, or reorder/generate/list
succeeded. `1`: at least one `fail` finding, an analysis error, or `--reorder`
refused the input. `2`: usage or file read error.

### Web interface

```sh
npm run web
# open http://127.0.0.1:8787/
```

Choose or paste a configuration, select a referential (ANSSI, NIST, BSI, NSA
CNSA 2.0 or project default) and enable or disable the PQC and DR criteria.
The referential panel shows official source chips and a
`Referentials & sources` button that opens a dialog with every referential,
its metadata, official links and links to the local documentation. Analysis
uses the same core (`src/core/`) as the CLI. The page also offers
`Reorder lines` (canonical order, client-side) and a secure template generator.
Nothing is uploaded or persisted. The server serves static files and the
same-origin `/api/referentials` endpoint, and binds to `127.0.0.1` by default.
When `REFERENTIALS_URL` is set, `/api/referentials` fetches and validates the
remote manifest on each request (with embedded fallback). The browser never
calls a remote URL directly.

### Docker

Two images are provided. `.dockerignore` keeps fixtures, examples and tests out
of both images; the web image also includes `docs/` for the local documentation
links.

CLI image:

```sh
docker build -f Dockerfile.cli -t vpnscan-cli:local .
docker run --rm -v "$PWD/wg0.conf:/config/wg0.conf:ro" vpnscan-cli:local /config/wg0.conf
docker run --rm -v "$PWD/swanctl.conf:/config/swanctl.conf:ro" vpnscan-cli:local /config/swanctl.conf --format json
```

The CLI container runs as user `node` (uid 1000). The mounted file must be
readable by that user. Use `--user "$(id -u):$(id -g)"` if needed. The image
contains only `package.json` and `src/`.

Web image:

```sh
docker build -f Dockerfile.web -t vpnscan-web:local .
docker run --rm -p 127.0.0.1:8787:8787 vpnscan-web:local
# open http://127.0.0.1:8787/
```

The web container serves static files only, writes nothing, and runs as user
`node`. Publish the port on `127.0.0.1` unless you intend to expose it. The
image contains only `package.json`, `server.js`, `web/`, `src/core/` and `docs/`.
The docs are served read-only at `/docs/`, for example `/docs/BASELINES.md`,
so the baseline links in the web page work without any external request.

Server environment variables: `HOST` (default `127.0.0.1` in `server.js`,
`0.0.0.0` in the image), `PORT` (default `8787`) and optional
`REFERENTIALS_URL` (https manifest URL fetched on each `/api/referentials`
request, with embedded fallback; loopback http is accepted for local tests).

### Tests

```sh
npm test
npm run check
```

## Layout

- `src/core/` — shared analysis core: parsers, rules, engine, redaction,
  report. Browser-safe ESM with no Node.js imports.
- `src/core/parser-wireguard.js` — WireGuard parser.
- `src/core/parser-strongswan.js` — strongSwan `swanctl.conf` parser.
- `src/core/parser-fortigate.js` — FortiGate IPsec CLI parser.
- `src/core/parser-pfsense.js` — pfSense/OPNsense `config.xml` parser (minimal
  fail-closed XML tree parser).
- `src/core/referentials.js` — remote manifest validation, fetch and registry
  overlay.
- `src/core/normalize.js` — fail-closed line-order normalizer (`reorderConfig`).
- `src/core/generator.js` — secure configuration templates (`generateConfig`).
- `src/cli.js` — command-line interface.
- `web/` — browser interface (static files, strict CSP).
- `server.js` — local static file server for the web interface.
- `Dockerfile.cli`, `Dockerfile.web` — container images.
- `fixtures/wireguard/`, `fixtures/strongswan/`, `fixtures/fortigate/`,
  `fixtures/pfsense/` — synthetic configurations with placeholder keys and
  secrets, used by the tests.
- `examples/` — commented example configurations for manual use (safe and
  risky WireGuard and strongSwan samples). See `examples/README.md`.
- `test/` — unit, regression, redaction and CLI/engine parity tests.
- `docs/RULES.md` — rule list, fixtures and parser diagnostics.
- `docs/BASELINES.md` — profile sources and version metadata.

## Privacy

- Parsers never keep key or secret values. They record presence and validity
  only.
- Evidence lines are redacted before they enter a model, report or error.
- The web build loads only local files; no remote code. The only network call
  is the same-origin `/api/referentials` metadata endpoint (no configuration
  content is sent). A remote manifest can be configured server-side with
  `REFERENTIALS_URL`; it carries metadata and known rule IDs only.
- Do not add real keys, secrets or customer configurations to fixtures.

## Status

Implemented: WireGuard, strongSwan `swanctl.conf`, FortiGate IPsec CLI and
pfSense/OPNsense `config.xml` parsing, 34 rules (WG-001 to WG-007, SW-001 to
SW-007, FG-001 to FG-006, PF-001 to PF-006, PQ-001, PQ-002, CNSA-001,
ANSSI-001, NIST-001, BSI-001, DR-001, DR-002), referentials `default`, `anssi`,
`nist`, `bsi` and `cnsa2`, remote referential manifests with strict validation
and embedded fallback, options PQC and DR, line-order normalizer, secure
template generator, CLI and web interface using the same core, Docker images
for CLI and web. Not yet implemented: OpenVPN, Stormshield, F5 and other
vendor formats, include resolution, section inheritance resolution, PQC/DR
rules for FortiGate and pfSense/OPNsense, automatic file edits/autofixes, key
or secret generation, server-side analysis, additional referentials.
