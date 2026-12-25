export const SCANNER_VERSION = "0.4.0";
export const FORMATS = {
  wireguard: {
    id: "wireguard",
    parserVersion: "1.0.0",
    label: "WireGuard / wg-quick configuration",
  },
  strongswan: {
    id: "strongswan",
    parserVersion: "1.0.0",
    label: "strongSwan swanctl configuration",
  },
};

export const RULE_SET = {
  id: "vpn-core",
  version: "2026.12.4",
  published: "2026-12-25",
};

export const DEFAULT_REFERENTIAL = "default";
export const DEFAULT_OPTIONS = { pqc: true, dr: false };

const WG_RULES = ["WG-001", "WG-002", "WG-003", "WG-004", "WG-005", "WG-006", "WG-007"];
const SW_RULES = ["SW-001", "SW-002", "SW-003", "SW-004", "SW-005", "SW-006", "SW-007"];

// Referentials are named after their source or scope. Every entry is a
// versioned project interpretation, not a certification or compliance result.
// Optional criteria: PQC (PQ-001, PQ-002) and DR (DR-001, DR-002) are added
// by the `pqc` and `dr` scan options, not by the referential itself.
export const REFERENTIALS = {
  default: {
    id: "default",
    short: "Project",
    label: "Project default",
    version: "2026.12.4",
    publisher: "VPN Configuration Scanner project",
    title: "Project baseline (WireGuard + strongSwan)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES],
  },
  anssi: {
    id: "anssi",
    short: "ANSSI",
    label: "ANSSI",
    version: "2026.12.4",
    publisher: "ANSSI guides (project interpretation)",
    title: "ANSSI-aligned IPsec and WireGuard baseline (project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, "ANSSI-001"],
  },
  nist: {
    id: "nist",
    short: "NIST",
    label: "NIST",
    version: "2026.12.4",
    publisher: "NIST SP 800-77r1 and RFC 8247 (project interpretation)",
    title: "NIST-aligned IPsec and WireGuard baseline (project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, "NIST-001"],
  },
  bsi: {
    id: "bsi",
    short: "BSI",
    label: "BSI",
    version: "2026.12.4",
    publisher: "BSI TR-02102-3 (project interpretation)",
    title: "BSI-aligned IPsec and WireGuard baseline (project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, "BSI-001"],
  },
  cnsa2: {
    id: "cnsa2",
    short: "CNSA 2.0",
    label: "NSA CNSA 2.0",
    version: "2026.12.4",
    publisher: "NSA CNSA 2.0 FAQ (project interpretation)",
    title: "CNSA 2.0 observable IPsec baseline (strongSwan only, project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...SW_RULES, "CNSA-001"],
  },
};

// Backwards-compatible aliases: baseline and profile are the same concept.
export const BASELINES = REFERENTIALS;
export const PROFILES = REFERENTIALS;
export const DEFAULT_BASELINE = DEFAULT_REFERENTIAL;

export const LIMITATION_NOTICE =
  "Static analysis is not a security or compliance guarantee. A scan only " +
  "reports whether the implemented rules found a known issue in the supplied " +
  "input. Runtime state, endpoint security, key custody, network topology, " +
  "identity governance and operational procedures were not inspected.";
