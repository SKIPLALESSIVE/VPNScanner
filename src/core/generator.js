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
  {
    id: "fortigate-site-to-site",
    format: "fortigate",
    label: "FortiGate IPsec site-to-site (IKEv2, certificate authentication, PFS)",
  },
  {
    id: "pfsense-site-to-site",
    format: "pfsense",
    label: "pfSense/OPNsense config.xml IPsec site-to-site (IKEv2, certificate authentication, PFS)",
  },
];

// A template is compatible with a referential when the referential carries at
// least one base rule for the template format. This also applies to remote
// referentials that reuse known rule identifiers.
const TEMPLATE_BASE_RULE = {
  "wireguard-client": "WG-001",
  "wireguard-site-to-site": "WG-001",
  "strongswan-site-to-site": "SW-001",
  "fortigate-site-to-site": "FG-001",
  "pfsense-site-to-site": "PF-001",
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

function fortigateSiteToSite(referential, options) {
  const lines = [
    "# Generated secure template - FortiGate IPsec site-to-site (IKEv2, certificate authentication).",
    `# Referential: ${referential.id} (${referential.title}).`,
    `# Options: ${optionsLabel(options)}.`,
    "# Every <REPLACE_WITH_...> placeholder must be replaced before use. This file contains no secret.",
    "# psksecret is not generated: prefer certificate authentication (authmethod signature).",
    "# Store the final file with mode 600. Re-scan the edited file before use.",
  ];
  if (options.pqc) {
    lines.push("# PQC: no post-quantum proposal keyword is emitted for FortiGate in this version. Verify FortiOS support before adding one.");
  } else {
    lines.push("# PQC option disabled: no post-quantum readiness rule is applied.");
  }
  if (options.dr) {
    lines.push("# DR (Diffusion Restreinte): IKEv2, certificate authentication, explicit strong proposal, PFS enabled, mode 600.");
  }
  return `${lines.join("\n")}

config vpn ipsec phase1-interface
    edit "<REPLACE_WITH_TUNNEL_NAME>"
        set interface "<REPLACE_WITH_WAN_INTERFACE>"
        set ike-version 2
        set authmethod signature
        set certificate "<REPLACE_WITH_LOCAL_CERTIFICATE_NAME>"
        set proposal aes256gcm
        set dhgrp 21
        set peertype any
        set remote-gw <REPLACE_WITH_REMOTE_IPV4>
    next
end

config vpn ipsec phase2-interface
    edit "<REPLACE_WITH_PHASE2_NAME>"
        set phase1name "<REPLACE_WITH_TUNNEL_NAME>"
        set proposal aes256gcm
        set pfs enable
        set dhgrp 21
        set src-subnet <REPLACE_WITH_LOCAL_SUBNET_IPV4> <REPLACE_WITH_LOCAL_NETMASK>
        set dst-subnet <REPLACE_WITH_REMOTE_SUBNET_IPV4> <REPLACE_WITH_REMOTE_NETMASK>
    next
end
`;
}

function xmlComment(text) {
  return String(text).replace(/-{2,}/g, "-");
}

function pfSenseSiteToSite(referential, options) {
  const header = [
    `Generated secure template - pfSense/OPNsense config.xml IPsec site-to-site (IKEv2, certificate authentication, PFS).`,
    `Referential: ${referential.id} (${referential.title}).`,
    `Options: ${optionsLabel(options)}.`,
    "Every <REPLACE_WITH_...> placeholder must be replaced before use. This file contains no secret.",
    "For OPNsense, change the root element to <opnsense> when your version expects it.",
    "pre-shared-key is not generated: prefer certificate authentication (authentication_method cert).",
    "Store the final file with mode 600. Re-scan the edited file before use.",
  ];
  if (options.pqc) {
    header.push("PQC: no post-quantum field is emitted for pfSense/OPNsense in this version. Verify firewall support before adding one.");
  } else {
    header.push("PQC option disabled: no post-quantum readiness rule is applied.");
  }
  if (options.dr) {
    header.push("DR (Diffusion Restreinte): IKEv2, certificate authentication, explicit strong algorithms, PFS enabled, mode 600.");
  }
  const comments = header.map((line) => `<!-- ${xmlComment(line)} -->`).join("\n");
  return `<?xml version="1.0"?>
${comments}
<pfsense>
  <ipsec>
    <phase1>
      <ikeid>1</ikeid>
      <iketype>ikev2</iketype>
      <interface>&lt;REPLACE_WITH_WAN_INTERFACE&gt;</interface>
      <authentication_method>cert</authentication_method>
      <certref>&lt;REPLACE_WITH_LOCAL_CERTIFICATE_REF&gt;</certref>
      <encryption-algorithm>
        <name>aes</name>
        <keylen>256</keylen>
      </encryption-algorithm>
      <hash-algorithm>sha256</hash-algorithm>
      <dhgroup>14</dhgroup>
    </phase1>
    <phase2>
      <ikeid>1</ikeid>
      <pfsgroup>14</pfsgroup>
      <encryption-algorithm-option>
        <name>aes</name>
        <keylen>256</keylen>
      </encryption-algorithm-option>
      <hash-algorithm-option>hmac_sha256</hash-algorithm-option>
      <networks>
        <local>
          <address>&lt;REPLACE_WITH_LOCAL_SUBNET_IPV4&gt;</address>
          <netbits>&lt;REPLACE_WITH_LOCAL_PREFIX_LENGTH&gt;</netbits>
        </local>
        <remote>
          <address>&lt;REPLACE_WITH_REMOTE_SUBNET_IPV4&gt;</address>
          <netbits>&lt;REPLACE_WITH_REMOTE_PREFIX_LENGTH&gt;</netbits>
        </remote>
      </networks>
    </phase2>
  </ipsec>
</pfsense>
`;
}

function renderTemplate(id, referential, options) {
  switch (id) {
    case "wireguard-client": return wireguardClient(referential, options);
    case "wireguard-site-to-site": return wireguardSiteToSite(referential, options);
    case "strongswan-site-to-site": return strongSwanSiteToSite(referential, options);
    case "fortigate-site-to-site": return fortigateSiteToSite(referential, options);
    case "pfsense-site-to-site": return pfSenseSiteToSite(referential, options);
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
