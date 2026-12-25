import { REFERENTIALS, DEFAULT_REFERENTIAL, DEFAULT_OPTIONS } from "./version.js";
import { buildRegistry } from "./referentials.js";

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

// A template is compatible with a referential when the referential carries at
// least one base rule for the template format. This also applies to remote
// referentials that reuse known rule identifiers.
const TEMPLATE_BASE_RULE = {
  "wireguard-client": "WG-001",
  "wireguard-site-to-site": "WG-001",
  "strongswan-site-to-site": "SW-001",
};

function optionsLabel(options) {
  return `PQC ${options.pqc ? "enabled" : "disabled"}, DR ${options.dr ? "enabled" : "disabled"}`;
}

function wireguardHeader(title, referential, options) {
  const lines = [
    `# Generated secure template - ${title}.`,
    `# Referential: ${referential.id} (${referential.title}).`,
    `# Options: ${optionsLabel(options)}.`,
    "# Every <...> placeholder must be replaced before use. This file contains no keys.",
    "# Generate keys locally with `wg genkey`, `wg pubkey` and `wg genpsk`.",
    "# Store the final file with mode 600 (chmod 600 <file>).",
  ];
  if (options.pqc && options.dr) {
    lines.push("# PQC: PresharedKey is the only static symmetric mitigation; WireGuard has no hybrid PQ key exchange.");
    lines.push("# DR (Diffusion Restreinte): PresharedKey on every peer, DNS on full tunnel, mode 600.");
  } else if (options.pqc) {
    lines.push("# PQC: PresharedKey is the only static symmetric mitigation; WireGuard has no hybrid PQ key exchange.");
  } else if (options.dr) {
    lines.push("# DR (Diffusion Restreinte): PresharedKey on every peer, DNS on full tunnel, mode 600.");
  } else {
    lines.push("# PQC option disabled: no post-quantum readiness rule is applied.");
  }
  lines.push("# Re-scan the edited file with vpnscan or the web interface.");
  return lines.join("\n");
}

function wireguardClient(referential, options) {
  return `${wireguardHeader("WireGuard remote-access client (full tunnel)", referential, options)}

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

function wireguardSiteToSite(referential, options) {
  return `${wireguardHeader("WireGuard site-to-site gateway (two peers)", referential, options)}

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

function strongSwanSiteToSite(referential, options) {
  let ikeProposal = "aes256gcm16-prfsha384-ecp384";
  if (options.pqc) {
    ikeProposal += referential.id === "cnsa2" ? "-ke1_mlkem1024" : "-ke1_mlkem768";
  }
  const lines = [
    "# Generated secure template - strongSwan IKEv2 site-to-site (certificates).",
    `# Referential: ${referential.id} (${referential.title}).`,
    `# Options: ${optionsLabel(options)}.`,
    "# All identities, addresses and file names are placeholders. Replace them.",
    "# This file contains no secret. Use public-key authentication and certificate files.",
  ];
  if (options.pqc) {
    lines.push(referential.id === "cnsa2"
      ? "# IKE proposal: AES-256-GCM, SHA-384 PRF, ECP-384 and ML-KEM-1024 (CNSA 2.0 keywords)."
      : "# IKE proposal: AES-256-GCM, SHA-384 PRF, ECP-384 and hybrid ML-KEM-768.");
    lines.push("# ML-KEM requires strongSwan 6.0 or later with an ML-KEM capable backend.");
  } else {
    lines.push("# IKE proposal: AES-256-GCM, SHA-384 PRF and ECP-384. PQC option disabled.");
  }
  if (options.dr) {
    lines.push("# DR (Diffusion Restreinte): IKEv2, public-key authentication, explicit strong proposals, mode 600.");
  }
  lines.push("# Store the final file with mode 600. Re-scan the edited file before use.");
  return `${lines.join("\n")}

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

function renderTemplate(id, referential, options) {
  switch (id) {
    case "wireguard-client": return wireguardClient(referential, options);
    case "wireguard-site-to-site": return wireguardSiteToSite(referential, options);
    case "strongswan-site-to-site": return strongSwanSiteToSite(referential, options);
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
  const referentialId = options.referential ?? options.baseline ?? options.profile ?? DEFAULT_REFERENTIAL;
  const registry = buildRegistry(options.referentials);
  if (!Object.prototype.hasOwnProperty.call(registry, referentialId)) {
    return { ok: false, error: `Unknown referential: ${referentialId}. Use --list-referentials to see available referentials.` };
  }
  const referential = registry[referentialId];
  const baseRule = TEMPLATE_BASE_RULE[template.id];
  if (!referential.rules.includes(baseRule)) {
    return {
      ok: false,
      error: `The referential "${referentialId}" does not apply to template "${template.id}" (it has no ${template.format} base rule).`,
    };
  }
  const resolvedOptions = {
    pqc: options.pqc === undefined ? DEFAULT_OPTIONS.pqc : Boolean(options.pqc),
    dr: options.dr === undefined ? DEFAULT_OPTIONS.dr : Boolean(options.dr),
  };
  const content = renderTemplate(template.id, referential, resolvedOptions);
  if (!content) return { ok: false, error: `Template "${templateId}" has no renderer.` };
  return {
    ok: true,
    template: template.id,
    label: template.label,
    format: template.format,
    referential: referential.id,
    baseline: referential.id,
    referentialSource: {
      type: options.referentialSource?.type === "remote" ? "remote" : "embedded",
      url: options.referentialSource?.type === "remote" && typeof options.referentialSource?.url === "string"
        ? options.referentialSource.url.slice(0, 500) : null,
    },
    options: resolvedOptions,
    content,
  };
}
