//! The peer request: everything the hub admin needs to let the peer into the network
//! (setup key, groups, policies, hub-side tasks). No secrets in it, it can be mailed.

use serde::{Deserialize, Serialize};

use crate::config::{ClientMode, PeerConfig};
use crate::profile::{Profile, Rule};

pub const KIND: &str = "netbirdbuddy/peer-request";
pub const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRequest {
    pub kind: String,
    pub version: u32,
    pub generated: String,
    pub tool: String,
    pub peer: PeerInfo,
    pub profile: Profile,
    /// the setup key the admin creates and sends back (`netbirdbuddy setup-key <key>`)
    pub setup_key: SetupKeyRequest,
    /// NetBird policies towards this peer
    pub access: Vec<Rule>,
    /// connections from this peer to others (covered by the groups in setup_key)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<EgressInfo>,
    pub certificate: CertificateInfo,
    /// other things the hub side has to do
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hub_tasks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// what the hub creates for the peer and sends back in the handover file
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<CredentialsRequest>,
    /// model server: the models the hub's AI gateway offers from it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<crate::config::Backend>,
    /// profile backup: peers that may store backups here, by name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRequest {
    #[serde(default)]
    pub clients: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsRequest {
    /// an API key of the hub's AI gateway
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ai_gateway: bool,
    /// an OIDC client in the hub's identity provider
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// full URLs, all below https://<fqdn>/
    pub redirect_uris: Vec<String>,
}

pub fn credentials_request(cfg: &PeerConfig) -> Option<CredentialsRequest> {
    let c = &cfg.credentials;
    let ai_gateway = c.ai_gateway || cfg.profile == Profile::AiFrontend;
    let oidc = c.oidc.as_ref().map(|o| OidcRequest {
        name: o.name.clone(),
        redirect_uris: o
            .redirect_paths
            .iter()
            .map(|p| format!("https://{}{p}", cfg.fqdn()))
            .collect(),
    });
    (ai_gateway || oidc.is_some()).then_some(CredentialsRequest { ai_gateway, oidc })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub name: String,
    pub hostname: String,
    pub fqdn: String,
    pub management_url: String,
    pub dns_domain: String,
    pub mode: ClientMode,
    pub group: String,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupKeyRequest {
    pub auto_groups: Vec<String>,
    /// one registration (the peer keeps its identity in the volume afterwards)
    pub usage_limit: u32,
    pub expires_in_hours: u32,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressInfo {
    pub fqdn: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub method: String,
    pub provider: String,
    /// public DNS records the hub admin has to create: none, or the CNAME of a delegated
    /// challenge (the name itself resolves only inside NetBird)
    pub public_records: Vec<String>,
    /// CNAME target of _acme-challenge.<fqdn>, where the TXT record is written
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate: Option<String>,
}

/// the CNAME the hub admin sets for a delegated challenge
pub fn delegate_record(cfg: &PeerConfig) -> Option<String> {
    cfg.acme.delegate.as_ref().map(|d| {
        format!(
            "_acme-challenge.{}. 300 IN CNAME {}.",
            cfg.fqdn(),
            d.trim_end_matches('.')
        )
    })
}

pub fn build(cfg: &PeerConfig) -> PeerRequest {
    let group = cfg.group();
    PeerRequest {
        kind: KIND.into(),
        version: VERSION,
        generated: crate::fsutil::now_rfc3339(),
        tool: format!("netbirdbuddy {}", env!("CARGO_PKG_VERSION")),
        peer: PeerInfo {
            name: cfg.name.clone(),
            hostname: cfg.hostname.clone(),
            fqdn: cfg.fqdn(),
            management_url: cfg.hub.management_url.clone(),
            dns_domain: cfg.hub.dns_domain.clone(),
            mode: cfg.client_mode(),
            group: group.clone(),
            ports: vec![443],
        },
        profile: cfg.profile,
        setup_key: SetupKeyRequest {
            auto_groups: cfg.profile.peer_groups(&group),
            usage_limit: 1,
            expires_in_hours: 24,
            ephemeral: false,
        },
        access: cfg.profile.access(&group),
        egress: cfg
            .egress
            .iter()
            .map(|e| EgressInfo {
                fqdn: e.fqdn.clone(),
                port: e.port,
                group: e.group.clone(),
            })
            .collect(),
        certificate: CertificateInfo {
            method: "dns-01".into(),
            provider: cfg.acme.provider.clone(),
            public_records: delegate_record(cfg).into_iter().collect(),
            delegate: cfg.acme.delegate.clone(),
        },
        hub_tasks: {
            let mut t = cfg.profile.hub_tasks(&cfg.fqdn(), &cfg.hub.dns_domain);
            if cfg.backend.is_some() {
                // the hub enters the models into its gateway itself (backend:)
                t.retain(|x| !x.contains("a moderator adds a provider"));
            }
            if let Some(r) = delegate_record(cfg) {
                t.push(format!(
                    "DNS: in the public zone of {} create once: {r}  (the peer's DNS provider writes the \
                     TXT record at the target; check: netbirdbuddy dns check)",
                    cfg.hub.dns_domain
                ));
            }
            t
        },
        contact: cfg.contact.clone(),
        credentials: credentials_request(cfg),
        backend: cfg.backend.clone(),
        backup: (cfg.profile == Profile::Backup).then(|| BackupRequest {
            clients: cfg.backup_clients.clone(),
        }),
    }
}

pub fn render(cfg: &PeerConfig) -> anyhow::Result<String> {
    let req = build(cfg);
    Ok(format!(
        "# NetBird peer request for {} – send this file to the admin of the hub.\n\
         # It contains no secrets. The admin creates the groups, policies, a setup key and the\n\
         # credentials asked for below, and sends back the handover file <name>.json.\n\
         # Hub admin: ./deploy <hub> peer <this file>    Peer: netbirdbuddy import <name>.json\n{}",
        req.peer.fqdn,
        serde_yaml::to_string(&req)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;
    use crate::profile::{Source, AGENTGATEWAY_CLIENT_GROUP};

    #[test]
    fn delegated_challenge() {
        let mut c = crate::config::tests::sample();
        c.acme.delegate = Some("wiki.acme.other.net".into());
        let r = build(&c);
        assert_eq!(
            r.certificate.public_records,
            vec!["_acme-challenge.wiki.nb.example.org. 300 IN CNAME wiki.acme.other.net."]
        );
        assert!(r
            .hub_tasks
            .iter()
            .any(|t| t.contains("CNAME wiki.acme.other.net.")));
        assert!(render(&c)
            .unwrap()
            .contains("delegate: wiki.acme.other.net"));
    }

    #[test]
    fn web_request() {
        let r = build(&sample());
        assert_eq!(r.kind, KIND);
        assert_eq!(r.peer.fqdn, "wiki.nb.example.org");
        assert_eq!(r.setup_key.auto_groups, vec!["svc-wiki"]);
        assert_eq!(r.access[0].sources, vec![Source::HubUsers]);
        let text = render(&sample()).unwrap();
        let back: PeerRequest =
            serde_yaml::from_str(text.split_once('\n').map(|x| x.1).unwrap_or(&text)).unwrap();
        assert_eq!(back.peer, r.peer);
    }

    #[test]
    fn frontend_request() {
        let mut c = sample();
        c.profile = Profile::AiFrontend;
        let r = build(&c);
        assert!(r
            .setup_key
            .auto_groups
            .contains(&AGENTGATEWAY_CLIENT_GROUP.to_string()));
        // the key comes from the hub now: asked for in the request, no hand work
        assert!(r.credentials.as_ref().unwrap().ai_gateway);
        assert!(!r.hub_tasks.iter().any(|t| t.contains("API key")));
        c.credentials.oidc = Some(crate::config::OidcClient {
            name: Some("Open WebUI".into()),
            redirect_paths: vec!["/oauth/oidc/callback".into()],
        });
        let r = build(&c);
        assert_eq!(
            r.credentials.unwrap().oidc.unwrap().redirect_uris,
            vec!["https://wiki.nb.example.org/oauth/oidc/callback"]
        );
        // a model server with backend: no hand work for moderators
        let mut b = sample();
        b.profile = Profile::AiBackend;
        assert!(build(&b).hub_tasks.iter().any(|t| t.contains("moderator")));
        b.backend = Some(crate::config::Backend {
            kind: crate::config::BackendKind::Ollama,
            models: vec!["llama3.2:3b".into()],
        });
        let r = build(&b);
        assert!(!r.hub_tasks.iter().any(|t| t.contains("moderator")));
        assert!(render(&b).unwrap().contains("- llama3.2:3b"));
        assert_eq!(r.backend.unwrap().models, vec!["llama3.2:3b"]);
        // a web peer without credentials asks for nothing
        assert!(build(&sample()).credentials.is_none());
        assert!(!render(&sample()).unwrap().contains("credentials:"));
    }
}
