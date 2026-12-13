//! The hub's handover file (`./deploy <hub> peer <request>` writes
//! ~/.config/netbird-hub/peers/<hub>/<name>.json): the setup key, what the hub thinks the
//! peer is, and the credentials the peer asked for (API key of the AI gateway, OIDC
//! client). Checked against peer.yml before anything is taken, so a file for another peer
//! or hub cannot slip in.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

use crate::config::{PeerConfig, STATE_DIR};
use crate::envfile;

/// all credentials of the handover file, for the application to read (0600)
pub const HUB_ENV: &str = "hub.env";

#[derive(Debug, Deserialize)]
pub struct Handover {
    pub format: u32,
    #[serde(default)]
    pub hub: String,
    pub peer: String,
    pub management_url: String,
    pub dns_domain: String,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub access_groups: Vec<String>,
    pub setup_key: String,
    #[serde(default)]
    pub setup_key_expires: String,
    #[serde(default)]
    pub credentials: Option<HubCredentials>,
}

#[derive(Debug, Default, Deserialize)]
pub struct HubCredentials {
    #[serde(default)]
    pub generation: u32,
    #[serde(default)]
    pub ai_gateway: Option<AiGateway>,
    #[serde(default)]
    pub oidc: Option<Oidc>,
}

#[derive(Debug, Deserialize)]
pub struct AiGateway {
    #[serde(default)]
    pub fqdn: String,
    #[serde(default)]
    pub url: String,
    pub api_key: String,
}

#[derive(Debug, Deserialize)]
pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
}

impl HubCredentials {
    /// the values `credentials.env` of peer.yml can name (config::CREDENTIAL_VALUES)
    pub fn values(&self) -> Vec<(&'static str, String)> {
        let mut v = vec![];
        if let Some(g) = &self.ai_gateway {
            v.push(("ai_gateway_api_key", g.api_key.clone()));
        }
        if let Some(o) = &self.oidc {
            v.push(("oidc_issuer", o.issuer.clone()));
            v.push((
                "oidc_discovery_url",
                format!(
                    "{}/.well-known/openid-configuration",
                    o.issuer.trim_end_matches('/')
                ),
            ));
            v.push(("oidc_client_id", o.client_id.clone()));
            v.push(("oidc_client_secret", o.client_secret.clone()));
        }
        v
    }
}

pub fn parse(text: &str) -> Result<Handover> {
    let h: Handover = serde_json::from_str(text)
        .context("not a handover file of the hub (JSON with peer, setup_key, …)")?;
    if h.format != 1 {
        bail!(
            "handover format {} – this netbirdbuddy knows 1 (netbirdbuddy self-update)",
            h.format
        );
    }
    Ok(h)
}

/// problems of a handover file for this peer (empty = fits)
pub fn mismatches(h: &Handover, cfg: &PeerConfig) -> Vec<String> {
    let mut out = vec![];
    if h.peer != cfg.name {
        out.push(format!(
            "the file is for peer {:?}, this project is {:?}",
            h.peer, cfg.name
        ));
    }
    let norm = |u: &str| u.trim_end_matches('/').to_ascii_lowercase();
    if norm(&h.management_url) != norm(&cfg.hub.management_url) {
        out.push(format!(
            "hub {} in the file, {} in peer.yml",
            h.management_url, cfg.hub.management_url
        ));
    }
    if h.dns_domain.trim_end_matches('.') != cfg.hub.dns_domain.trim_end_matches('.') {
        out.push(format!(
            "NetBird domain {} in the file, {} in peer.yml",
            h.dns_domain, cfg.hub.dns_domain
        ));
    }
    if let Some(c) = &h.credentials {
        if let Some(o) = &c.oidc {
            let own = format!("https://{}/", cfg.fqdn());
            if let Some(u) = o.redirect_uris.iter().find(|u| !u.starts_with(&own)) {
                out.push(format!("OIDC redirect URI {u} is not below {own}"));
            }
        }
    }
    if !h.services.is_empty() && !h.services.contains(&cfg.hostname) {
        out.push(format!(
            "the hub registered the name(s) {}, this peer uses {}",
            h.services.join(", "),
            cfg.hostname
        ));
    }
    out
}

/// read, check and return the handover file
pub fn read(path: &Path, cfg: &PeerConfig) -> Result<Handover> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let h = parse(&text).with_context(|| path.display().to_string())?;
    let bad = mismatches(&h, cfg);
    if !bad.is_empty() {
        bail!(
            "{} does not fit this project:\n  {}\nAsk the hub admin for the file of this peer (./deploy <hub> peer <request>).",
            path.display(),
            bad.join("\n  ")
        );
    }
    println!(
        "handover file of hub {}: peer {}, groups {}{}",
        if h.hub.is_empty() { "?" } else { &h.hub },
        h.peer,
        if h.access_groups.is_empty() {
            "–".to_string()
        } else {
            h.access_groups.join(", ")
        },
        if h.setup_key_expires.is_empty() {
            String::new()
        } else {
            format!(", key valid until {}", h.setup_key_expires)
        }
    );
    Ok(h)
}

/// what peer.yml asks for but the file does not bring (an older hub, or the request was
/// not imported again after the change)
pub fn missing(h: &Handover, cfg: &PeerConfig) -> Vec<&'static str> {
    let c = h.credentials.as_ref();
    let mut out = vec![];
    let wants_gateway =
        cfg.credentials.ai_gateway || cfg.profile == crate::profile::Profile::AiFrontend;
    if wants_gateway && c.and_then(|c| c.ai_gateway.as_ref()).is_none() {
        out.push("API key of the AI gateway");
    }
    if cfg.credentials.oidc.is_some() && c.and_then(|c| c.oidc.as_ref()).is_none() {
        out.push("OIDC client");
    }
    out
}

/// write the credentials: all of them to .netbirdbuddy/hub.env, and the ones named in
/// credentials.env of peer.yml to the project's .env (both 0600). Returns the .env keys.
pub fn store_credentials(dir: &Path, cfg: &PeerConfig, c: &HubCredentials) -> Result<Vec<String>> {
    let values = c.values();
    if values.is_empty() {
        return Ok(vec![]);
    }
    let upper: Vec<(String, String)> = values
        .iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v.clone()))
        .collect();
    let mut hub: Vec<(&str, &str)> = upper
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if let Some(g) = &c.ai_gateway {
        if !g.url.is_empty() {
            hub.push(("AI_GATEWAY_URL", &g.url));
        }
        if !g.fqdn.is_empty() {
            hub.push(("AI_GATEWAY_FQDN", &g.fqdn));
        }
    }
    envfile::set(&dir.join(STATE_DIR).join(HUB_ENV), &hub, 0o600)?;
    let mapped: Vec<(&str, &str)> = values
        .iter()
        .filter_map(|(k, v)| {
            cfg.credentials
                .env
                .get(*k)
                .map(|e| (e.as_str(), v.as_str()))
        })
        .collect();
    if !mapped.is_empty() {
        envfile::set(&dir.join(".env"), &mapped, 0o600)?;
    }
    Ok(mapped.iter().map(|(k, _)| k.to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    fn file(peer: &str, url: &str, dns: &str) -> String {
        format!(
            r#"{{"format": 1, "hub": "hub-1", "hub_units": [], "peer": "{peer}",
               "management_url": "{url}", "dns_domain": "{dns}", "services": ["wiki"],
               "access_groups": ["dienste-alle"], "setup_key": "ABCDEFGH-1234-5678-9ABC-DEF012345678",
               "setup_key_expires": "2026-12-26"}}"#
        )
    }

    #[test]
    fn credentials_go_to_env() {
        let mut c = sample();
        c.profile = crate::profile::Profile::AiFrontend;
        c.credentials.oidc = Some(crate::config::OidcClient {
            name: None,
            redirect_paths: vec!["/cb".into()],
        });
        c.credentials
            .env
            .insert("ai_gateway_api_key".into(), "APP_KEY".into());
        c.credentials
            .env
            .insert("oidc_discovery_url".into(), "APP_DISCOVERY".into());
        let text = format!(
            r#"{{"format": 1, "peer": "{}", "management_url": "{}", "dns_domain": "{}",
               "services": ["wiki"], "setup_key": "ABCDEFGH-1234-5678-9ABC-DEF012345678",
               "credentials": {{"generation": 1,
                 "ai_gateway": {{"fqdn": "ai.nb.example.org", "url": "https://ai.nb.example.org/v1", "api_key": "sk-nb-1"}},
                 "oidc": {{"issuer": "https://auth.example.org/application/o/peer-wiki/", "client_id": "peer-wiki",
                          "client_secret": "s3cret", "redirect_uris": ["https://wiki.nb.example.org/cb"]}}}}}}"#,
            c.name, c.hub.management_url, c.hub.dns_domain
        );
        let h = parse(&text).unwrap();
        assert!(mismatches(&h, &c).is_empty(), "{:?}", mismatches(&h, &c));
        assert!(missing(&h, &c).is_empty());
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(".env"), "OTHER=1\nAPP_KEY=\n").unwrap();
        let keys = store_credentials(d.path(), &c, h.credentials.as_ref().unwrap()).unwrap();
        assert_eq!(keys, vec!["APP_KEY", "APP_DISCOVERY"]);
        let env = d.path().join(".env");
        assert_eq!(envfile::get(&env, "APP_KEY").as_deref(), Some("sk-nb-1"));
        assert_eq!(envfile::get(&env, "OTHER").as_deref(), Some("1"));
        assert_eq!(
            envfile::get(&env, "APP_DISCOVERY").as_deref(),
            Some(
                "https://auth.example.org/application/o/peer-wiki/.well-known/openid-configuration"
            )
        );
        let hub = d.path().join(".netbirdbuddy/hub.env");
        assert_eq!(
            envfile::get(&hub, "OIDC_CLIENT_SECRET").as_deref(),
            Some("s3cret")
        );
        assert_eq!(
            envfile::get(&hub, "AI_GATEWAY_FQDN").as_deref(),
            Some("ai.nb.example.org")
        );
        assert_eq!(
            envfile::get(&hub, "AI_GATEWAY_URL").as_deref(),
            Some("https://ai.nb.example.org/v1")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&hub).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&env).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // a redirect URI of another name is refused; a file without credentials misses them
        let evil = text.replace("https://wiki.nb.example.org/cb", "https://evil.org/cb");
        assert_eq!(mismatches(&parse(&evil).unwrap(), &c).len(), 1);
        let bare = parse(&file(&c.name, &c.hub.management_url, &c.hub.dns_domain)).unwrap();
        assert_eq!(
            missing(&bare, &c),
            vec!["API key of the AI gateway", "OIDC client"]
        );
    }

    #[test]
    fn fits_and_mismatches() {
        let c = sample();
        let ok = parse(&file(&c.name, &c.hub.management_url, &c.hub.dns_domain)).unwrap();
        assert!(mismatches(&ok, &c).is_empty(), "{:?}", mismatches(&ok, &c));
        let other = parse(&file("other", "https://nb.other.org/", "nb.other.org")).unwrap();
        assert_eq!(mismatches(&other, &c).len(), 3);
        assert!(parse("{\"format\": 2, \"peer\": \"x\", \"management_url\": \"\", \"dns_domain\": \"\", \"setup_key\": \"\"}").is_err());
        assert!(parse("not json").is_err());
    }
}
