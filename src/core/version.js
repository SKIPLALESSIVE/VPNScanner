export const SCANNER_VERSION = "0.2.0";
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
  version: "2026.12.2",
  published: "2026-12-24",
};

const WG_RULES = ["WG-001", "WG-002", "WG-003", "WG-004", "WG-005", "WG-006", "WG-007"];
const SW_RULES = ["SW-001", "SW-002", "SW-003", "SW-004", "SW-005", "SW-006", "SW-007"];

export const PROFILES = {
  default: {
    id: "default",
    version: "2026.12.2",
    publisher: "VPN Configuration Scanner project",
    title: "VPN static baseline (WireGuard + strongSwan, project profile)",
    published: "2026-12-24",
    retrieved: "2026-12-24",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES],
  },
  wireguard: {
    id: "wireguard",
    version: "2026.12.2",
    publisher: "VPN Configuration Scanner project",
    title: "WireGuard static baseline (project profile)",
    published: "2026-12-24",
    retrieved: "2026-12-24",
    ruleSet: RULE_SET.id,
    rules: WG_RULES,
  },
  strongswan: {
    id: "strongswan",
    version: "2026.12.2",
    publisher: "VPN Configuration Scanner project",
    title: "strongSwan swanctl static baseline (project profile)",
    published: "2026-12-24",
    retrieved: "2026-12-24",
    ruleSet: RULE_SET.id,
    rules: SW_RULES,
  },
};

export const LIMITATION_NOTICE =
  "Static analysis is not a security or compliance guarantee. A scan only " +
  "reports whether the implemented rules found a known issue in the supplied " +
  "input. Runtime state, endpoint security, key custody, network topology, " +
  "identity governance and operational procedures were not inspected.";
