export const SCANNER_VERSION = "0.3.0";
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
  version: "2026.12.3",
  published: "2026-12-25",
};

export const DEFAULT_BASELINE = "default";

const WG_RULES = ["WG-001", "WG-002", "WG-003", "WG-004", "WG-005", "WG-006", "WG-007"];
const SW_RULES = ["SW-001", "SW-002", "SW-003", "SW-004", "SW-005", "SW-006", "SW-007"];
const PQC_WG_RULES = ["PQ-001"];
const PQC_SW_RULES = ["PQ-002"];
const CNSA_RULES = ["CNSA-001"];

export const BASELINES = {
  default: {
    id: "default",
    version: "2026.12.3",
    publisher: "VPN Configuration Scanner project",
    title: "VPN static baseline (WireGuard + strongSwan, project profile)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, ...PQC_WG_RULES, ...PQC_SW_RULES],
  },
  wireguard: {
    id: "wireguard",
    version: "2026.12.3",
    publisher: "VPN Configuration Scanner project",
    title: "WireGuard static baseline (project profile)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...PQC_WG_RULES],
  },
  strongswan: {
    id: "strongswan",
    version: "2026.12.3",
    publisher: "VPN Configuration Scanner project",
    title: "strongSwan swanctl static baseline (project profile)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...SW_RULES, ...PQC_SW_RULES],
  },
  pqc: {
    id: "pqc",
    version: "2026.12.3",
    publisher: "VPN Configuration Scanner project",
    title: "Post-quantum readiness baseline (project profile)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [
      "WG-001", "WG-002", "WG-003", "WG-004", "WG-007",
      "SW-001", "SW-002", "SW-003", "SW-004",
      ...PQC_WG_RULES, ...PQC_SW_RULES,
    ],
  },
  cnsa2: {
    id: "cnsa2",
    version: "2026.12.3",
    publisher: "VPN Configuration Scanner project (interpretation of NSA CNSA 2.0)",
    title: "CNSA 2.0 observable IPsec baseline (project interpretation, strongSwan only)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: ["SW-001", "SW-002", "SW-003", "SW-004", ...PQC_SW_RULES, ...CNSA_RULES],
  },
};

// Backwards-compatible alias: a profile is a versioned baseline.
export const PROFILES = BASELINES;

export const LIMITATION_NOTICE =
  "Static analysis is not a security or compliance guarantee. A scan only " +
  "reports whether the implemented rules found a known issue in the supplied " +
  "input. Runtime state, endpoint security, key custody, network topology, " +
  "identity governance and operational procedures were not inspected.";
