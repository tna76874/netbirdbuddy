//! The peer configuration of a project: `.netbirdbuddy/peer.yml`.
//!
//! Everything the tool generates (compose overlay, Traefik config, peer request) is
//! derived from this file, so `netbirdbuddy apply` can always regenerate it.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::profile::Profile;

pub const STATE_DIR: &str = ".netbirdbuddy";
pub const CONFIG_FILE: &str = "peer.yml";
pub const OVERLAY_FILE: &str = "compose.netbird.yml";
pub const SCHEMA_VERSION: u32 = 1;

pub const DEFAULT_NETBIRD_VERSION: &str = "0.84.0";
pub const DEFAULT_TRAEFIK_IMAGE: &str = "docker.io/library/traefik:v3.7.19";
pub const DEFAULT_SOCAT_IMAGE: &str = "docker.io/alpine/socat:1.8.0.3";
pub const DEFAULT_LEGO_IMAGE: &str = "docker.io/goacme/lego:v5.6.0";
/// owns the network namespace of NetBird, proxy and watch (never restarts, like a k8s pod)
pub const DEFAULT_PAUSE_IMAGE: &str = "registry.k8s.io/pause:3.10";
/// lego's state below the state dir: account, certificates/<fqdn>.crt|.key
pub const LEGO_DIR: &str = "lego";

/// How the NetBird client runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientMode {
    /// Userspace WireGuard (image `-rootless`): no capabilities, no /dev/net/tun. Only
    /// incoming connections (the peer is reached). Runs everywhere, also rootless.
    Netstack,
    /// Kernel WireGuard (NET_ADMIN, /dev/net/tun): needed when the project itself has
    /// to reach other peers (egress), e.g. an AI frontend calling the hub's AI gateway.
    Kernel,
}

/// A connection from this project to another peer (only with ClientMode::Kernel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Egress {
    /// Target name inside NetBird, e.g. ai.nb.example.org
    pub fqdn: String,
    /// Target port (443)
    #[serde(default = "default_https")]
    pub port: u16,
    /// Port inside the project network: the services call https://<fqdn>:<listen>
    pub listen: u16,
    /// NetBird peer group of the target (informational for the hub admin)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

fn default_https() -> u16 {
    443
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acme {
    /// Contact address for Let's Encrypt
    pub email: String,
    /// lego DNS provider, e.g. cloudflare, hetzner, or "manual" (TXT record by hand,
    /// for zones without API; the renewal then also needs a person)
    pub provider: String,
    /// Let's Encrypt staging CA (for tests: no rate limits, untrusted certificate)
    #[serde(default)]
    pub staging: bool,
    /// Resolvers for the propagation check
    #[serde(default = "default_resolvers")]
    pub resolvers: Vec<String>,
    /// CNAME delegation: _acme-challenge.<fqdn> is a CNAME to this name in another zone
    /// (e.g. one you control), and the provider writes the TXT record there. The hub admin
    /// creates the CNAME once (it is in the peer request). lego follows the CNAME.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate: Option<String>,
}

fn default_resolvers() -> Vec<String> {
    vec!["1.1.1.1:53".into(), "9.9.9.9:53".into()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Images {
    pub netbird_version: String,
    pub traefik: String,
    pub socat: String,
    #[serde(default = "default_lego")]
    pub lego: String,
    #[serde(default = "default_pause")]
    pub pause: String,
    #[serde(default = "default_pocket_id")]
    pub pocket_id: String,
    #[serde(default = "default_oauth2_proxy")]
    pub oauth2_proxy: String,
    #[serde(default = "default_crowdsec")]
    pub crowdsec: String,
    #[serde(default = "default_crowdsec_ui")]
    pub crowdsec_ui: String,
    /// version of the Traefik plugin (github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin)
    #[serde(default = "default_bouncer")]
    pub crowdsec_bouncer: String,
}

fn default_crowdsec() -> String {
    crate::crowdsec::DEFAULT_CROWDSEC_IMAGE.into()
}

fn default_crowdsec_ui() -> String {
    crate::crowdsec::DEFAULT_UI_IMAGE.into()
}

fn default_bouncer() -> String {
    crate::crowdsec::DEFAULT_BOUNCER_VERSION.into()
}

fn default_pocket_id() -> String {
    crate::gate::DEFAULT_POCKET_ID_IMAGE.into()
}

fn default_oauth2_proxy() -> String {
    crate::gate::DEFAULT_OAUTH2_PROXY_IMAGE.into()
}

fn default_lego() -> String {
    DEFAULT_LEGO_IMAGE.into()
}

fn default_pause() -> String {
    DEFAULT_PAUSE_IMAGE.into()
}

/// the watch service <name>-watch (src/assets/watch.sh): reconnects NetBird after an outage
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watch {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "d_interval")]
    pub interval_s: u32,
    /// no connection although the hub answers: reconnect after this long
    #[serde(default = "d_reconnect")]
    pub reconnect_after_s: u32,
    /// still none this long after the reconnect: restart the NetBird container
    #[serde(default = "d_restart")]
    pub restart_after_s: u32,
}

fn yes() -> bool {
    true
}
fn d_interval() -> u32 {
    10
}
fn d_reconnect() -> u32 {
    15
}
fn d_restart() -> u32 {
    90
}

impl Default for Watch {
    fn default() -> Self {
        Watch {
            enabled: true,
            interval_s: d_interval(),
            reconnect_after_s: d_reconnect(),
            restart_after_s: d_restart(),
        }
    }
}

impl Default for Images {
    fn default() -> Self {
        Images {
            netbird_version: DEFAULT_NETBIRD_VERSION.into(),
            traefik: DEFAULT_TRAEFIK_IMAGE.into(),
            socat: DEFAULT_SOCAT_IMAGE.into(),
            lego: DEFAULT_LEGO_IMAGE.into(),
            pause: DEFAULT_PAUSE_IMAGE.into(),
            pocket_id: default_pocket_id(),
            oauth2_proxy: default_oauth2_proxy(),
            crowdsec: default_crowdsec(),
            crowdsec_ui: default_crowdsec_ui(),
            crowdsec_bouncer: default_bouncer(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hub {
    /// NetBird management URL of the hub, e.g. https://netbird.example.org
    pub management_url: String,
    /// DNS domain of the NetBird network, e.g. nb.example.org
    pub dns_domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// compose service that serves the application
    pub service: String,
    /// its port inside the project network
    pub port: u16,
    /// http or https (self-signed upstream certificates are accepted)
    #[serde(default = "default_scheme")]
    pub scheme: String,
    /// networks the NetBird container joins to reach the service (empty = "default")
    #[serde(default)]
    pub networks: Vec<String>,
    /// keep the service's published ports (default: removed with `!reset`, the service
    /// is then only reachable through NetBird)
    #[serde(default)]
    pub keep_ports: bool,
}

fn default_scheme() -> String {
    "http".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConfig {
    pub schema: u32,
    /// short name: compose service names nb-<name>, <name>-proxy; NetBird group svc-<name>
    pub name: String,
    /// host name in NetBird: <hostname>.<dns_domain>
    pub hostname: String,
    pub hub: Hub,
    pub profile: Profile,
    pub mode: ClientMode,
    /// compose files of the project (relative to the project directory), in order
    pub compose_files: Vec<String>,
    pub target: Target,
    pub acme: Acme,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<Egress>,
    #[serde(default)]
    pub images: Images,
    /// who to ask (goes into the peer request)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// what the hub creates for this peer (API key of the AI gateway, OIDC client) and
    /// hands over in the handover file (`netbirdbuddy import`)
    #[serde(default, skip_serializing_if = "Credentials::is_empty")]
    pub credentials: Credentials,
    /// model server (profile ai-backend): the hub enters these models into its AI gateway
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<Backend>,
    /// middlewares and TLS settings of the peer's Traefik (`netbirdbuddy security`)
    #[serde(default)]
    pub security: crate::security::Security,
    /// reconnect after an outage of the hub (compose service <name>-watch)
    #[serde(default)]
    pub watch: Watch,
    /// login with a passkey in front of the service (Pocket ID + oauth2-proxy)
    #[serde(default)]
    pub gate: crate::gate::Gate,
    /// updates of the overlay's images (NetBird, Traefik, gate): `netbirdbuddy update`
    #[serde(default)]
    pub updates: crate::imgupdate::Updates,
    /// the request log (Traefik access log, devices.log) and its rotation
    #[serde(default)]
    pub logging: crate::crowdsec::Logging,
    /// CrowdSec: bans addresses that attack the service (needs the kernel client)
    #[serde(default)]
    pub crowdsec: crate::crowdsec::Crowdsec,
    /// profile backup: peer names that may store backups here (request backup.clients;
    /// every peer in backup-clients may anyway)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_clients: Vec<String>,
}

/// what an ai-backend peer serves; the hub's AI gateway offers each model by this name
/// at https://<fqdn>/v1 (no moderator work)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backend {
    pub kind: BackendKind,
    /// model names as the server knows them (= the "model" the clients send)
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendKind {
    /// Ollama (OpenAI-compatible API under /v1)
    Ollama,
    /// any OpenAI-compatible server (vLLM, llama.cpp server, LocalAI, ...)
    Openai,
}

pub const MAX_MODELS: usize = 50;

/// a model name the hub accepts (same rule as the hub's filter_plugins/peer_credentials.py)
pub fn valid_model(m: &str) -> bool {
    let mut c = m.chars();
    matches!(c.next(), Some(f) if f.is_ascii_alphanumeric())
        && m.len() <= 120
        && m.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/@+-".contains(c))
}

/// Credentials the hub creates for the peer. Asked for in the peer request, delivered in
/// the handover file, written by `netbirdbuddy import` to .netbirdbuddy/hub.env and to
/// the .env keys in `env`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    /// an API key of the hub's AI gateway (profile ai-frontend)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ai_gateway: bool,
    /// an OIDC client in the hub's identity provider (authentik)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcClient>,
    /// .env key per value (ai_gateway_api_key, oidc_issuer, oidc_discovery_url,
    /// oidc_client_id, oidc_client_secret)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl Credentials {
    pub fn is_empty(&self) -> bool {
        !self.ai_gateway && self.oidc.is_none() && self.env.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcClient {
    /// name of the application in the identity provider
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// callback paths below https://<fqdn>, e.g. /oauth/oidc/callback
    pub redirect_paths: Vec<String>,
}

/// the values of the handover file that `credentials.env` can name
pub const CREDENTIAL_VALUES: &[&str] = &[
    "ai_gateway_api_key",
    "oidc_issuer",
    "oidc_discovery_url",
    "oidc_client_id",
    "oidc_client_secret",
];

impl PeerConfig {
    pub fn fqdn(&self) -> String {
        format!("{}.{}", self.hostname, self.hub.dns_domain)
    }

    pub fn group(&self) -> String {
        format!("svc-{}", self.name)
    }

    pub fn nb_service(&self) -> String {
        format!("nb-{}", self.name)
    }

    pub fn proxy_service(&self) -> String {
        format!("{}-proxy", self.name)
    }

    /// the NetBird client that runs: kernel when the request log or CrowdSec is on. In netstack
    /// mode NetBird hands every connection to Traefik from 127.0.0.1: the log would not know
    /// the device, and a ban would hit everyone
    pub fn client_mode(&self) -> ClientMode {
        if self.crowdsec.enabled || self.logging.access {
            ClientMode::Kernel
        } else {
            self.mode
        }
    }

    pub fn ns_service(&self) -> String {
        format!("{}-ns", self.name)
    }

    pub fn watch_service(&self) -> String {
        format!("{}-watch", self.name)
    }

    pub fn egress_service(&self) -> String {
        format!("{}-egress", self.name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            bail!(
                "{}/{} has schema {}, this netbirdbuddy knows {}: run `netbirdbuddy self-update`",
                STATE_DIR,
                CONFIG_FILE,
                self.schema,
                SCHEMA_VERSION
            );
        }
        check_label("name", &self.name)?;
        check_label("hostname", &self.hostname)?;
        check_domain(&self.hub.dns_domain)?;
        if !self.hub.management_url.starts_with("https://") {
            bail!("hub.management_url must start with https://");
        }
        if self.target.port == 0 {
            bail!("target.port must not be 0");
        }
        if !matches!(self.target.scheme.as_str(), "http" | "https") {
            bail!("target.scheme must be http or https");
        }
        if !self.acme.email.contains('@') {
            bail!("acme.email is not an e-mail address");
        }
        check_label("acme.provider", &self.acme.provider)?;
        if let Some(d) = &self.acme.delegate {
            check_dns_name(d.trim_end_matches('.')).context("acme.delegate")?;
            if d.trim_end_matches('.')
                .eq_ignore_ascii_case(&format!("_acme-challenge.{}", self.fqdn()))
            {
                bail!(
                    "acme.delegate must be the CNAME target, not _acme-challenge.{} itself",
                    self.fqdn()
                );
            }
        }
        self.security.validate()?;
        self.gate.validate(self.profile)?;
        self.logging.validate()?;
        self.crowdsec.validate(&self.logging)?;
        if !self.backup_clients.is_empty() && self.profile != Profile::Backup {
            bail!("backup_clients: only for profile backup");
        }
        for c in &self.backup_clients {
            check_label("backup_clients", c)?;
            if c == &self.name {
                bail!("backup_clients: {c} is this peer itself");
            }
        }
        if self.watch.interval_s < 2 || self.watch.reconnect_after_s < self.watch.interval_s {
            bail!("watch: interval_s at least 2, reconnect_after_s at least interval_s");
        }
        if self.acme.resolvers.is_empty() {
            bail!("acme.resolvers is empty");
        }
        if !self.egress.is_empty() && self.client_mode() != ClientMode::Kernel {
            bail!("egress needs mode: kernel (netstack can only be reached, not reach out)");
        }
        for e in &self.egress {
            check_domain(&e.fqdn)?;
            if e.listen == 0 || e.port == 0 {
                bail!("egress {}: ports must not be 0", e.fqdn);
            }
        }
        if self.compose_files.is_empty() {
            bail!("compose_files is empty");
        }
        if self.credentials.ai_gateway && self.profile != Profile::AiFrontend {
            bail!("credentials.ai_gateway: only for profile ai-frontend");
        }
        if let Some(o) = &self.credentials.oidc {
            if self.profile == Profile::AiBackend {
                bail!(
                    "credentials.oidc: not for profile ai-backend (only the AI gateway reaches it)"
                );
            }
            if o.redirect_paths.is_empty() || o.redirect_paths.len() > 5 {
                bail!("credentials.oidc.redirect_paths: 1 to 5 paths");
            }
            for p in &o.redirect_paths {
                if !p.starts_with('/') || p.contains(char::is_whitespace) || p.contains("//") {
                    bail!("credentials.oidc.redirect_paths: {p:?} must be a path like /oauth/callback");
                }
            }
        }
        if let Some(b) = &self.backend {
            if self.profile != Profile::AiBackend {
                bail!("backend: only for profile ai-backend");
            }
            if b.models.is_empty() || b.models.len() > MAX_MODELS {
                bail!("backend.models: 1 to {MAX_MODELS} model names");
            }
            for (i, m) in b.models.iter().enumerate() {
                if !valid_model(m) {
                    bail!("backend.models: {m:?} is not a model name (letters, digits, ._:/@+-)");
                }
                if b.models[..i].contains(m) {
                    bail!("backend.models: {m:?} listed twice");
                }
            }
        }
        for (k, v) in &self.credentials.env {
            if !CREDENTIAL_VALUES.contains(&k.as_str()) {
                bail!(
                    "credentials.env: unknown value {k:?} (known: {})",
                    CREDENTIAL_VALUES.join(", ")
                );
            }
            if v.is_empty() || !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                bail!("credentials.env.{k}: {v:?} is not an .env key");
            }
        }
        Ok(())
    }
}

/// a DNS label as NetBird and compose accept it: a-z, 0-9, '-', not at the ends
pub fn check_label(what: &str, s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 63
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    if !ok {
        bail!(
            "{what} {s:?}: only a-z, 0-9 and '-' (not at the start or end), at most 63 characters"
        );
    }
    Ok(())
}

/// a DNS name that may contain underscores (_acme-challenge.…)
pub fn check_dns_name(s: &str) -> Result<()> {
    let ok = s.contains('.')
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    if !ok {
        bail!("{s:?} is not a DNS name");
    }
    Ok(())
}

pub fn check_domain(s: &str) -> Result<()> {
    if !s.contains('.') {
        bail!("{s:?} is not a domain name");
    }
    for part in s.split('.') {
        check_label("domain part", part).with_context(|| format!("domain {s:?}"))?;
    }
    Ok(())
}

pub fn state_dir(project: &Path) -> PathBuf {
    project.join(STATE_DIR)
}

pub fn config_path(project: &Path) -> PathBuf {
    state_dir(project).join(CONFIG_FILE)
}

pub fn load(project: &Path) -> Result<PeerConfig> {
    let p = config_path(project);
    let raw = fs::read_to_string(&p).with_context(|| {
        format!(
            "{} not found: run `netbirdbuddy init` in the project directory first",
            p.display()
        )
    })?;
    let cfg: PeerConfig =
        serde_yaml::from_str(&raw).with_context(|| format!("{} is not valid", p.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

pub fn save(project: &Path, cfg: &PeerConfig) -> Result<()> {
    cfg.validate()?;
    let dir = state_dir(project);
    fs::create_dir_all(&dir)?;
    let body = format!(
        "# netbirdbuddy peer configuration. Edit, then: netbirdbuddy apply\n{}",
        serde_yaml::to_string(cfg)?
    );
    crate::fsutil::write_atomic(&config_path(project), body.as_bytes(), None)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample() -> PeerConfig {
        PeerConfig {
            schema: SCHEMA_VERSION,
            name: "wiki".into(),
            hostname: "wiki".into(),
            hub: Hub {
                management_url: "https://netbird.example.org".into(),
                dns_domain: "nb.example.org".into(),
            },
            profile: Profile::Web,
            mode: ClientMode::Netstack,
            compose_files: vec!["compose.yaml".into()],
            target: Target {
                service: "app".into(),
                port: 8080,
                scheme: "http".into(),
                networks: vec![],
                keep_ports: false,
            },
            acme: Acme {
                email: "admin@example.org".into(),
                provider: "cloudflare".into(),
                staging: false,
                resolvers: default_resolvers(),
                delegate: None,
            },
            egress: vec![],
            images: Images::default(),
            contact: None,
            credentials: Credentials::default(),
            backend: None,
            security: Default::default(),
            watch: Watch::default(),
            gate: Default::default(),
            updates: Default::default(),
            logging: Default::default(),
            crowdsec: Default::default(),
            backup_clients: vec![],
        }
    }

    #[test]
    fn backend_checked() {
        let mut c = sample();
        c.backend = Some(Backend {
            kind: BackendKind::Ollama,
            models: vec!["llama3.2:3b".into()],
        });
        assert!(c.validate().is_err(), "backend on a web peer");
        c.profile = Profile::AiBackend;
        c.validate().unwrap();
        for bad in ["", "a b", "*", "-x", "llama3.2:3b"] {
            let mut d = c.clone();
            d.backend.as_mut().unwrap().models.push(bad.into());
            assert!(d.validate().is_err(), "{bad:?}");
        }
        let y = serde_yaml::to_string(&c).unwrap();
        assert!(y.contains("kind: ollama"), "{y}");
        assert!(!serde_yaml::to_string(&sample())
            .unwrap()
            .contains("backend"));
    }

    #[test]
    fn credentials_checked() {
        let mut c = sample();
        c.credentials.ai_gateway = true;
        assert!(c.validate().is_err(), "ai_gateway on a web peer");
        c.credentials.ai_gateway = false;
        c.credentials.oidc = Some(OidcClient {
            name: None,
            redirect_paths: vec!["/cb".into()],
        });
        c.validate().unwrap();
        c.credentials.oidc = Some(OidcClient {
            name: None,
            redirect_paths: vec!["https://evil.org/cb".into()],
        });
        assert!(c.validate().is_err());
        c.credentials.oidc = None;
        c.credentials.env.insert("nope".into(), "X".into());
        assert!(c.validate().is_err());
        c.credentials.env.clear();
        c.credentials
            .env
            .insert("oidc_client_id".into(), "bad key".into());
        assert!(c.validate().is_err());
        // empty credentials are not written to peer.yml
        assert!(!serde_yaml::to_string(&sample())
            .unwrap()
            .contains("credentials"));
    }

    #[test]
    fn delegate() {
        let mut c = sample();
        c.acme.delegate = Some("_acme-challenge.wiki.acme.other.net.".into());
        c.validate().unwrap();
        c.acme.delegate = Some("_acme-challenge.wiki.nb.example.org".into());
        assert!(c.validate().is_err());
        c.acme.delegate = Some("no dots".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn valid_sample() {
        sample().validate().unwrap();
        assert_eq!(sample().fqdn(), "wiki.nb.example.org");
    }

    #[test]
    fn rejects_bad_names() {
        let mut c = sample();
        c.hostname = "Wiki_1".into();
        assert!(c.validate().is_err());
        let mut c = sample();
        c.hub.dns_domain = "localhost".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn egress_needs_kernel() {
        let mut c = sample();
        c.egress.push(Egress {
            fqdn: "ai.nb.example.org".into(),
            port: 443,
            listen: 8443,
            group: None,
        });
        // the request log (default) runs the kernel client anyway
        c.validate().unwrap();
        c.logging.access = false;
        assert!(c.validate().is_err());
        c.mode = ClientMode::Kernel;
        c.validate().unwrap();
    }

    #[test]
    fn roundtrip() {
        let c = sample();
        let s = serde_yaml::to_string(&c).unwrap();
        let back: PeerConfig = serde_yaml::from_str(&s).unwrap();
        assert_eq!(c, back);
    }
}
