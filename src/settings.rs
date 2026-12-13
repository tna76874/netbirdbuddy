//! Settings of a peer that the dashboard may change: preview first (what changes, which
//! containers restart, what to do afterwards), then apply. Name, host name, hub, profile and
//! target are shown, never changed here: the hub knows the peer by them.
//!
//! Not in the form (they stay as they are): basic_auth (hashes; `netbirdbuddy security`),
//! acme.resolvers, crowdsec.ui_port, gate.attestation outside security-key mode.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::collections::BTreeMap;
use std::path::Path;

use crate::config::{ClientMode, PeerConfig};
use crate::runtime::Runtime;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Security {
    pub headers: bool,
    pub rate_limit: Option<crate::security::RateLimit>,
    pub in_flight: u32,
    pub max_body_mb: u32,
    pub ip_allow: Vec<String>,
    pub tls_min: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Acme {
    pub email: String,
    pub provider: String,
    pub staging: bool,
    pub delegate: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Crowdsec {
    pub enabled: bool,
    pub ban_hours: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gate {
    pub enabled: bool,
    pub registration: crate::gate::Registration,
    pub keys: crate::gate::Keys,
    pub session_hours: u32,
    pub bypass: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub gate: Gate,
    pub logging: crate::crowdsec::Logging,
    pub crowdsec: Crowdsec,
    pub updates: crate::imgupdate::Updates,
    pub security: Security,
    pub watch: crate::config::Watch,
    pub acme: Acme,
}

/// what the page shows next to the form
#[derive(Debug, Clone, Serialize)]
pub struct View {
    pub settings: Settings,
    pub name: String,
    pub fqdn: String,
    pub hub: String,
    pub profile: String,
    pub target: String,
    /// people use this profile: the gate is possible
    pub gate_possible: bool,
    /// kernel or netstack (what runs)
    pub mode: String,
    pub providers: Vec<Provider>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Provider {
    pub name: String,
    pub title: String,
    pub env: Vec<String>,
}

/// credentials that are never shown again
pub fn is_secret(k: &str) -> bool {
    ["TOKEN", "KEY", "PASSWORD", "SECRET"]
        .iter()
        .any(|s| k.contains(s))
}

pub fn providers() -> Vec<Provider> {
    let mut v: Vec<Provider> = crate::dns::PROVIDERS
        .iter()
        .map(|p| Provider {
            name: p.name.into(),
            title: p.title.into(),
            env: p.env.iter().map(|s| s.to_string()).collect(),
        })
        .collect();
    v.push(Provider {
        name: "manual".into(),
        title: "by hand: you create the TXT record (zone without API; renewal needs a person)"
            .into(),
        env: vec![],
    });
    v
}

pub fn from_cfg(cfg: &PeerConfig) -> Settings {
    let s = &cfg.security;
    Settings {
        gate: Gate {
            enabled: cfg.gate.on(cfg.profile),
            registration: cfg.gate.registration,
            keys: cfg.gate.keys,
            session_hours: cfg.gate.session_hours,
            bypass: cfg.gate.bypass.clone(),
        },
        logging: cfg.logging.clone(),
        crowdsec: Crowdsec {
            enabled: cfg.crowdsec.enabled,
            ban_hours: cfg.crowdsec.ban_hours,
        },
        updates: cfg.updates.clone(),
        security: Security {
            headers: s.headers,
            rate_limit: s.rate_limit,
            in_flight: s.in_flight,
            max_body_mb: s.max_body_mb,
            ip_allow: s.ip_allow.clone(),
            tls_min: s.tls_min.clone(),
        },
        watch: cfg.watch.clone(),
        acme: Acme {
            email: cfg.acme.email.clone(),
            provider: cfg.acme.provider.clone(),
            staging: cfg.acme.staging,
            delegate: cfg.acme.delegate.clone(),
        },
    }
}

pub fn view(cfg: &PeerConfig) -> View {
    View {
        settings: from_cfg(cfg),
        name: cfg.name.clone(),
        fqdn: cfg.fqdn(),
        hub: cfg.hub.management_url.clone(),
        profile: cfg.profile.to_string(),
        target: format!(
            "{}://{}:{}",
            cfg.target.scheme, cfg.target.service, cfg.target.port
        ),
        gate_possible: crate::gate::default_on(cfg.profile),
        mode: format!("{:?}", cfg.client_mode()).to_lowercase(),
        providers: providers(),
    }
}

/// the configuration with the new settings (everything else as it was), checked
pub fn merged(cfg: &PeerConfig, s: &Settings) -> Result<PeerConfig> {
    let mut c = cfg.clone();
    // the gate: only an explicit choice differs from the profile's default
    c.gate.enabled =
        if s.gate.enabled == crate::gate::default_on(cfg.profile) && cfg.gate.enabled.is_none() {
            None
        } else {
            Some(s.gate.enabled)
        };
    c.gate.registration = s.gate.registration;
    c.gate.keys = s.gate.keys;
    if s.gate.keys != crate::gate::Keys::SecurityKey {
        c.gate.attestation = "none".into();
    }
    c.gate.session_hours = s.gate.session_hours;
    c.gate.bypass = s
        .gate
        .bypass
        .iter()
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .collect();
    c.logging = s.logging.clone();
    c.crowdsec.enabled = s.crowdsec.enabled;
    c.crowdsec.ban_hours = s.crowdsec.ban_hours;
    c.updates = s.updates.clone();
    c.security.headers = s.security.headers;
    c.security.rate_limit = s.security.rate_limit;
    c.security.in_flight = s.security.in_flight;
    c.security.max_body_mb = s.security.max_body_mb;
    c.security.ip_allow = s
        .security
        .ip_allow
        .iter()
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect();
    c.security.tls_min = s.security.tls_min.clone();
    c.watch = s.watch.clone();
    c.acme.email = s.acme.email.trim().to_string();
    c.acme.provider = s.acme.provider.trim().to_string();
    c.acme.staging = s.acme.staging;
    c.acme.delegate = s
        .acme
        .delegate
        .as_ref()
        .map(|d| d.trim().trim_end_matches('.').to_string())
        .filter(|d| !d.is_empty());
    if c.acme.provider != "manual"
        && !c
            .acme
            .provider
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '.')
    {
        bail!("acme.provider: a lego provider name (letters, digits, -)");
    }
    c.validate()?;
    Ok(c)
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub field: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Preview {
    pub changes: Vec<Change>,
    /// containers that are recreated
    pub restarts: Vec<String>,
    /// containers that go away / come new
    pub removed: Vec<String>,
    pub added: Vec<String>,
    /// Traefik reads its route again (no restart)
    pub route_changes: bool,
    pub notes: Vec<String>,
    /// the settings are not valid (nothing would change)
    pub error: String,
}

fn flatten(prefix: &str, v: &Json, out: &mut BTreeMap<String, String>) {
    match v {
        Json::Object(m) => {
            for (k, x) in m {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&p, x, out);
            }
        }
        Json::Null => {
            out.insert(prefix.into(), "–".into());
        }
        Json::String(s) => {
            out.insert(prefix.into(), s.clone());
        }
        Json::Array(a) if a.is_empty() => {
            out.insert(prefix.into(), "–".into());
        }
        Json::Array(a) => {
            out.insert(
                prefix.into(),
                a.iter()
                    .map(|x| {
                        x.as_str()
                            .map(String::from)
                            .unwrap_or_else(|| x.to_string())
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        x => {
            out.insert(prefix.into(), x.to_string());
        }
    }
}

/// the rendered services of the overlay: name -> YAML
fn services(
    cfg: &PeerConfig,
    project: &crate::compose::Project,
) -> Result<BTreeMap<String, String>> {
    let text = crate::overlay::render(cfg, project)?;
    let v: serde_yaml::Value = serde_yaml::from_str(&text)?;
    let mut out = BTreeMap::new();
    if let Some(m) = v.get("services").and_then(|s| s.as_mapping()) {
        for (k, x) in m {
            if let Some(k) = k.as_str() {
                out.insert(k.to_string(), serde_yaml::to_string(x)?);
            }
        }
    }
    Ok(out)
}

pub fn preview(dir: &Path, cfg: &PeerConfig, s: &Settings) -> Preview {
    let mut p = Preview {
        changes: vec![],
        restarts: vec![],
        removed: vec![],
        added: vec![],
        route_changes: false,
        notes: vec![],
        error: String::new(),
    };
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    flatten(
        "",
        &serde_json::to_value(from_cfg(cfg)).unwrap_or(Json::Null),
        &mut a,
    );
    flatten("", &serde_json::to_value(s).unwrap_or(Json::Null), &mut b);
    for (k, to) in &b {
        let from = a.get(k).cloned().unwrap_or_else(|| "–".into());
        if &from != to {
            p.changes.push(Change {
                field: k.clone(),
                from,
                to: to.clone(),
            });
        }
    }
    let new = match merged(cfg, s) {
        Ok(c) => c,
        Err(e) => {
            p.error = format!("{e:#}");
            return p;
        }
    };
    if p.changes.is_empty() {
        return p;
    }
    match crate::project::load_project(dir, cfg)
        .and_then(|proj| Ok((services(cfg, &proj)?, services(&new, &proj)?)))
    {
        Ok((old_s, new_s)) => {
            for (k, v) in &new_s {
                match old_s.get(k) {
                    None => p.added.push(k.clone()),
                    Some(o) if o != v => p.restarts.push(k.clone()),
                    _ => {}
                }
            }
            p.removed = old_s
                .keys()
                .filter(|k| !new_s.contains_key(*k))
                .cloned()
                .collect();
        }
        Err(e) => p.error = format!("the compose project cannot be read: {e:#}"),
    }
    p.route_changes =
        crate::overlay::traefik_route(cfg).ok() != crate::overlay::traefik_route(&new).ok();
    if cfg.client_mode() != new.client_mode() {
        p.notes.push(match new.client_mode() {
            ClientMode::Kernel => "NetBird becomes the kernel client (needs /dev/net/tun on this machine) and reconnects: the service is unreachable for a few seconds".into(),
            ClientMode::Netstack => "NetBird becomes the netstack client and reconnects: the service is unreachable for a few seconds".into(),
        });
    }
    if new.gate.on(new.profile) && !cfg.gate.on(cfg.profile) {
        p.notes
            .push(crate::gate::MISSING_LABEL_NOTE.replace("{id}", &crate::gate::id_fqdn(&new)));
    }
    if crate::cert::domains(cfg) != crate::cert::domains(&new) {
        p.notes.push(format!(
            "the certificate needs other names ({}): renew it afterwards (Certificate)",
            crate::cert::domains(&new).join(", ")
        ));
    }
    if new.acme.provider != cfg.acme.provider && new.acme.provider != "manual" {
        p.notes.push(format!(
            "new DNS provider {}: enter its credentials (Certificate) before the next renewal",
            new.acme.provider
        ));
    }
    if new.acme.delegate != cfg.acme.delegate {
        p.notes.push("CNAME delegation changed: send the peer request to the hub admin again (netbirdbuddy export)".into());
    }
    if new.crowdsec.enabled && !cfg.crowdsec.enabled {
        p.notes
            .push("CrowdSec starts; its web UI opens under Security".into());
    }
    if p.route_changes && p.restarts.is_empty() && p.added.is_empty() && p.removed.is_empty() {
        p.notes
            .push("only the route changes: Traefik reloads it, nothing restarts".into());
    }
    p
}

/// save, write the files, bring the containers to the new state
pub fn apply(rt: Runtime, dir: &Path, s: &Settings, out: &mut dyn FnMut(&str)) -> Result<()> {
    let cfg = crate::config::load(dir)?;
    let new = merged(&cfg, s)?;
    if serde_json::to_value(from_cfg(&cfg))? == serde_json::to_value(from_cfg(&new))? {
        out("nothing changed");
        return Ok(());
    }
    let running = crate::control::is_running(rt, dir, &cfg);
    crate::config::save(dir, &new)?;
    for n in crate::project::apply(dir, &new)? {
        out(&format!("note: {n}"));
    }
    let new = crate::config::load(dir)?;
    if !running {
        out("saved; the peer is not running: the settings take effect at its next start");
        return Ok(());
    }
    out("bringing the containers to the new settings …");
    out(&crate::control::compose(
        rt,
        dir,
        &["up", "-d", "--remove-orphans"],
    )?);
    if new.gate.on(new.profile) {
        if let Err(e) = crate::gate::after_up(rt, dir, &new) {
            out(&format!("warning: gate: {e:#}"));
        }
    }
    if new.crowdsec.enabled {
        if let Err(e) = crate::crowdsec::after_up(rt, dir, &new) {
            out(&format!("warning: CrowdSec web UI: {e:#}"));
        }
    }
    out("done");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    #[test]
    fn roundtrip_and_merge() {
        let cfg = sample();
        let s = from_cfg(&cfg);
        let m = merged(&cfg, &s).unwrap();
        // nothing changes, and the profile default of the gate stays implicit
        assert_eq!(m.gate.enabled, cfg.gate.enabled);
        assert_eq!(
            serde_json::to_value(from_cfg(&m)).unwrap(),
            serde_json::to_value(&s).unwrap()
        );
        let mut s2 = s.clone();
        s2.logging.keep_days = 0;
        assert!(merged(&cfg, &s2).is_err());
        let mut s3 = s.clone();
        s3.acme.provider = "x; rm".into();
        assert!(merged(&cfg, &s3).is_err());
        let mut s4 = s.clone();
        s4.security.ip_allow = vec![" 100.92.0.0/16 ".into(), "".into()];
        assert_eq!(
            merged(&cfg, &s4).unwrap().security.ip_allow,
            vec!["100.92.0.0/16"]
        );
    }

    #[test]
    fn preview_lists_changes() {
        let d = tempdir();
        let cfg = sample();
        std::fs::write(
            d.join("compose.yaml"),
            "services:\n  app:\n    image: x\n    networks: [front]\nnetworks:\n  front: {}\n",
        )
        .unwrap();
        let mut s = from_cfg(&cfg);
        assert!(preview(&d, &cfg, &s).changes.is_empty());
        s.crowdsec.enabled = true;
        s.security.in_flight = 20;
        let p = preview(&d, &cfg, &s);
        assert!(p.error.is_empty(), "{}", p.error);
        let fields: Vec<&str> = p.changes.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(fields, ["crowdsec.enabled", "security.in_flight"]);
        assert!(p.added.contains(&"wiki-crowdsec".to_string()));
        assert!(
            p.restarts.contains(&"wiki-proxy".to_string()),
            "{:?}",
            p.restarts
        );
        assert!(p.route_changes);
        s.logging.max_mb = 0;
        assert!(!preview(&d, &cfg, &s).error.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn tempdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nbb-settings-{}-{}",
            std::process::id(),
            crate::templates::random_hex(4).unwrap()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
