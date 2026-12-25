import { BASELINES, DEFAULT_BASELINE } from "./version.js";

// Secure configuration templates. Templates contain only explicit placeholders
// and comments. No real key, secret or customer value is generated or embedded.
// Key generation stays with the VPN tooling (wg genkey, wg genpsk, PKI).

export const TEMPLATES = [
  {
    id: "wireguard-client",
    format: "wireguard",
    label: "WireGuard remote-access client (full tunnel, DNS, preshared key)",
  },
  {
    id: "wireguard-site-to-site",
    format: "wireguard",
    label: "WireGuard site-to-site gateway (two peers, split routes, preshared keys)",
  },
  {
    id: "strongswan-site-to-site",
    format: "strongswan",
    label: "strongSwan IKEv2 site-to-site (certificates, explicit proposals, PFS)",
  },
];

const ALLOWED_BASELINES = {
  "wireguard-client": ["default", "wireguard", "pqc"],
  "wireguard-site-to-site": ["default", "wireguard", "pqc"],
  "strongswan-site-to-site": ["default", "strongswan", "pqc", "cnsa2"],
};

function wireguardHeader(title, baseline) {
  return [
    `# Generated secure template - ${title}.`,
    "# Baseline: " + baseline.id + " (" + baseline.title + ").",
    "# Every <...> placeholder must be replaced before use. This file contains no keys.",
    "# Generate keys locally with `wg genkey`, `wg pubkey` and `wg genpsk`.",
    "# Store the final file with mode 600 (chmod 600 <file>).",
    "# Post-quantum note: WireGuard has no hybrid post-quantum key exchange.",
    "# PresharedKey is the only static symmetric mitigation against recorded traffic.",
    "# Re-scan the edited file with vpnscan or the web interface.",
  ].join("\n");
}

function wireguardClient(baseline) {
  return `${wireguardHeader("WireGuard remote-access client (full tunnel)", baseline)}

[Interface]
PrivateKey = <REPLACE_WITH_WG_PRIVATE_KEY>
Address = 10.0.0.2/32
DNS = 10.0.0.1
ListenPort = 51820

[Peer]
PublicKey = <REPLACE_WITH_PEER_PUBLIC_KEY>
PresharedKey = <REPLACE_WITH_WG_PRESHARED_KEY>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.invalid:51820
PersistentKeepalive = 25
`;
}

function wireguardSiteToSite(baseline) {
  return `${wireguardHeader("WireGuard site-to-site gateway (two peers)", baseline)}

[Interface]
PrivateKey = <REPLACE_WITH_WG_PRIVATE_KEY>
Address = 10.0.0.1/24
DNS = 10.0.0.53
ListenPort = 51820

[Peer]
PublicKey = <REPLACE_WITH_BRANCH1_PUBLIC_KEY>
PresharedKey = <REPLACE_WITH_BRANCH1_PRESHARED_KEY>
AllowedIPs = 10.30.0.0/16
Endpoint = branch1.example.invalid:51820
PersistentKeepalive = 25

[Peer]
PublicKey = <REPLACE_WITH_BRANCH2_PUBLIC_KEY>
PresharedKey = <REPLACE_WITH_BRANCH2_PRESHARED_KEY>
AllowedIPs = 10.40.0.0/16
Endpoint = branch2.example.invalid:51820
PersistentKeepalive = 25
`;
}

function strongSwanSiteToSite(baseline) {
  const ikeProposal = baseline.id === "cnsa2"
    ? "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024"
    : "aes256gcm16-prfsha384-ecp384-ke1_mlkem768";
  const pqcLine = baseline.id === "cnsa2"
    ? "# IKE proposal: AES-256-GCM, SHA-384 PRF, ECP-384 and ML-KEM-1024 (CNSA 2.0 keywords)."
    : "# IKE proposal: AES-256-GCM, SHA-384 PRF, ECP-384 and hybrid ML-KEM-768.";
  return `# Generated secure template - strongSwan IKEv2 site-to-site (certificates).
# Baseline: ${baseline.id} (${baseline.title}).
# All identities, addresses and file names are placeholders. Replace them.
# This file contains no secret. Use public-key authentication and certificate files.
# ${pqcLine}
# ML-KEM requires strongSwan 6.0 or later with an ML-KEM capable backend.
# Store the final file with mode 600. Re-scan the edited file before use.

connections {
  site-to-site {
    version = 2
    local_addrs = 192.0.2.10
    remote_addrs = 198.51.100.20
    proposals = ${ikeProposal}
    dpd_delay = 30s

    local {
      auth = pubkey
      certs = <REPLACE_WITH_LOCAL_CERT_FILE>
      id = <REPLACE_WITH_LOCAL_ID>
    }

    remote {
      auth = pubkey
      id = <REPLACE_WITH_REMOTE_ID>
    }

    children {
      lan {
        local_ts = 10.20.0.0/16
        remote_ts = 10.30.0.0/16
        esp_proposals = aes256gcm16-ecp384
        start_action = trap
      }
    }
  }
}
`;
}

function renderTemplate(id, baseline) {
  switch (id) {
    case "wireguard-client": return wireguardClient(baseline);
    case "wireguard-site-to-site": return wireguardSiteToSite(baseline);
    case "strongswan-site-to-site": return strongSwanSiteToSite(baseline);
    default: return null;
  }
}

export function generateConfig(templateId, options = {}) {
  const template = TEMPLATES.find((t) => t.id === templateId);
  if (!template) {
    return {
      ok: false,
      error: `Unknown template: ${templateId}. Use --list-templates to see available templates.`,
    };
  }
  const baselineId = options.baseline ?? options.profile ?? DEFAULT_BASELINE;
  if (!Object.prototype.hasOwnProperty.call(BASELINES, baselineId)) {
    return { ok: false, error: `Unknown baseline: ${baselineId}. Use --list-baselines to see available baselines.` };
  }
  const baseline = BASELINES[baselineId];
  if (!ALLOWED_BASELINES[template.id].includes(baselineId)) {
    return {
      ok: false,
      error: `The baseline "${baselineId}" does not apply to template "${template.id}". Allowed baselines: ${ALLOWED_BASELINES[template.id].join(", ")}.`,
    };
  }
  const content = renderTemplate(template.id, baseline);
  if (!content) return { ok: false, error: `Template "${templateId}" has no renderer.` };
  return {
    ok: true,
    template: template.id,
    label: template.label,
    format: template.format,
    baseline: baseline.id,
    content,
  };
}
