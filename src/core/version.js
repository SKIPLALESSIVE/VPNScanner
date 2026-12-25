export const SCANNER_VERSION = "0.5.1";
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
  fortigate: {
    id: "fortigate",
    parserVersion: "1.0.0",
    label: "Fortinet FortiGate IPsec configuration (CLI)",
  },
  pfsense: {
    id: "pfsense",
    parserVersion: "1.0.0",
    label: "pfSense / OPNsense config.xml (IPsec)",
  },
};

export const RULE_SET = {
  id: "vpn-core",
  version: "2026.12.5",
  published: "2026-12-25",
};

export const DEFAULT_REFERENTIAL = "default";
export const DEFAULT_OPTIONS = { pqc: true, dr: false };

const WG_RULES = ["WG-001", "WG-002", "WG-003", "WG-004", "WG-005", "WG-006", "WG-007"];
const SW_RULES = ["SW-001", "SW-002", "SW-003", "SW-004", "SW-005", "SW-006", "SW-007"];
const FG_RULES = ["FG-001", "FG-002", "FG-003", "FG-004", "FG-005", "FG-006"];
const PF_RULES = ["PF-001", "PF-002", "PF-003", "PF-004", "PF-005", "PF-006"];
const VENDOR_RULES = [...FG_RULES, ...PF_RULES];

// Referentials are named after their source or scope. Every entry is a
// versioned project interpretation, not a certification or compliance result.
// Optional criteria: PQC (PQ-001, PQ-002) and DR (DR-001, DR-002) are added
// by the `pqc` and `dr` scan options, not by the referential itself.
export const REFERENTIALS = {
  default: {
    id: "default",
    short: "Project",
    label: "Project default",
    description: "Generic hardening baseline for WireGuard, strongSwan, FortiGate and pfSense/OPNsense.",
    version: "2026.12.5",
    publisher: "VPN Configuration Scanner project",
    title: "Project baseline (WireGuard + strongSwan + FortiGate + pfSense/OPNsense)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, ...VENDOR_RULES],
    sources: [
      { title: "WireGuard - Protocol & Cryptography", url: "https://www.wireguard.com/protocol/" },
      { title: "strongSwan - Algorithm Proposals", url: "https://docs.strongswan.org/docs/latest/config/proposals.html" },
      { title: "Fortinet - FortiOS CLI Reference", url: "https://docs.fortinet.com/document/fortigate/7.6.0/cli-reference" },
      { title: "pfSense - IPsec documentation", url: "https://docs.netgate.com/pfsense/en/latest/vpn/ipsec/index.html" },
      { title: "OPNsense - Virtual Private Networks (IPsec)", url: "https://docs.opnsense.org/manual/vpnet.html" },
    ],
  },
  anssi: {
    id: "anssi",
    short: "ANSSI",
    label: "ANSSI",
    description: "ANSSI IPsec guidance, with ANSSI-001 alignment and optional DR hardening.",
    version: "2026.12.5",
    publisher: "ANSSI guides (project interpretation)",
    title: "ANSSI-aligned IPsec and WireGuard baseline (project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, ...VENDOR_RULES, "ANSSI-001"],
    sources: [
      { title: "ANSSI - Recommandations de sécurité relatives à IPsec (2015)", url: "https://messervices.cyber.gouv.fr/documents-guides/NT_IPsec.pdf" },
      { title: "ANSSI - Recommandations de sécurité relatives à IPsec (guide page)", url: "https://messervices.cyber.gouv.fr/guides/recommandations-de-securite-relatives-ipsec" },
      { title: "ANSSI - Corpus documentaire IPsec DR (2023)", url: "https://cyber.gouv.fr/nous-connaitre/publications/publications-scientifiques/corpus-documentaire-ipsec-dr-a-destination-des-industriels" },
    ],
  },
  nist: {
    id: "nist",
    short: "NIST",
    label: "NIST",
    description: "NIST SP 800-77r1 and RFC 8247 aligned proposal profile.",
    version: "2026.12.5",
    publisher: "NIST SP 800-77r1 and RFC 8247 (project interpretation)",
    title: "NIST-aligned IPsec and WireGuard baseline (project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, ...VENDOR_RULES, "NIST-001"],
    sources: [
      { title: "NIST SP 800-77r1 - Guide to IPsec VPNs (2020)", url: "https://csrc.nist.gov/pubs/sp/800/77/r1/final" },
      { title: "RFC 8247 - IKEv2 Algorithm Requirements", url: "https://datatracker.ietf.org/doc/html/rfc8247" },
    ],
  },
  bsi: {
    id: "bsi",
    short: "BSI",
    label: "BSI",
    description: "BSI TR-02102-3 aligned AEAD proposal profile.",
    version: "2026.12.5",
    publisher: "BSI TR-02102-3 (project interpretation)",
    title: "BSI-aligned IPsec and WireGuard baseline (project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...WG_RULES, ...SW_RULES, ...VENDOR_RULES, "BSI-001"],
    sources: [
      { title: "BSI TR-02102-3 - Use of IPsec and IKEv2, version 2026-01", url: "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-3.html" },
    ],
  },
  cnsa2: {
    id: "cnsa2",
    short: "CNSA 2.0",
    label: "NSA CNSA 2.0",
    description: "CNSA 2.0 observable IPsec keywords (strongSwan only).",
    version: "2026.12.5",
    publisher: "NSA CNSA 2.0 FAQ (project interpretation)",
    title: "CNSA 2.0 observable IPsec baseline (strongSwan only, project interpretation)",
    published: "2026-12-25",
    retrieved: "2026-12-25",
    ruleSet: RULE_SET.id,
    rules: [...SW_RULES, "CNSA-001"],
    sources: [
      { title: "NSA - CNSA 2.0 and Quantum Computing FAQ v2.2 (October 2026)", url: "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDFA_2.0_FAQ_.PDF" },
      { title: "strongSwan - Algorithm Proposals (CNSA 2.0)", url: "https://docs.strongswan.org/docs/latest/config/IKEv2CipherSuites.html" },
      { title: "draft-guthrie-cnsa2-ipsec-profile-05", url: "https://datatracker.ietf.org/doc/draft-guthrie-cnsa2-ipsec-profile" },
    ],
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
