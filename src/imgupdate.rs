//! Updates of the containers netbirdbuddy adds to a project (`netbirdbuddy update`): NetBird
//! client, Traefik, the gate (Pocket ID, oauth2-proxy), the namespace holder, socat, lego.
//! The project's own services are not touched.
//!
//! Like `podsctl update` on the hub:
//!   check     tags from the registries (OCI tags/list, anonymous token): the newest version
//!             within the allowed step (patch: same major.minor; minor: same major; major)
//!   apply     functional test -> backup (restic, every default repository; no backup, no
//!             update unless --no-backup) -> new image in peer.yml -> pull -> recreate the
//!             changed services -> functional test; on failure the old images come back and
//!             the failed version is remembered, so the automatic run does not try it again
//!   auto      `updates.mode: auto` in peer.yml (default, level patch): the dashboard service
//!             runs it once a day, or a timer runs `netbirdbuddy update --auto --all`
//! State: .netbirdbuddy/update.json (last check, available versions, last result, failed).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use crate::config::{PeerConfig, STATE_DIR};
use crate::runtime::Runtime;

pub const STATE_FILE: &str = "update.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// 1.2.3 -> 1.2.4 (bug and security fixes)
    #[default]
    Patch,
    /// 1.2.3 -> 1.3.0 (0.x: 0.84 -> 0.85 is a minor step)
    Minor,
    /// 1.2.3 -> 2.0.0
    Major,
}

impl std::str::FromStr for Level {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "patch" => Ok(Self::Patch),
            "minor" => Ok(Self::Minor),
            "major" => Ok(Self::Major),
            _ => Err(format!("{s:?}: patch, minor or major")),
        }
    }
}

impl std::fmt::Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Level::Patch => "patch",
            Level::Minor => "minor",
            Level::Major => "major",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// install updates up to `level` by itself (daily)
    #[default]
    Auto,
    /// only show them (dashboard, `netbirdbuddy update`)
    Notify,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Updates {
    #[serde(default)]
    pub mode: Mode,
    /// how far the automatic run goes (a person can go further: update --level minor)
    #[serde(default)]
    pub level: Level,
    /// no update without a backup first (rollback of the data is possible)
    #[serde(default = "yes")]
    pub backup: bool,
}

fn yes() -> bool {
    true
}

impl Default for Updates {
    fn default() -> Self {
        Updates {
            mode: Mode::default(),
            level: Level::default(),
            backup: true,
        }
    }
}

/// a version as tags write it: v1.2.3, 0.84.0, 3.10, 1.8.0.3 (2 to 4 numbers)
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ver(pub Vec<u64>);

impl Ver {
    pub fn parse(tag: &str) -> Option<(Ver, bool)> {
        let (v, prefixed) = match tag.strip_prefix('v') {
            Some(r) => (r, true),
            None => (tag, false),
        };
        let parts: Vec<u64> = v
            .split('.')
            .map(|p| {
                if p.is_empty() || p.len() > 9 || !p.chars().all(|c| c.is_ascii_digit()) {
                    None
                } else {
                    p.parse().ok()
                }
            })
            .collect::<Option<_>>()?;
        (2..=4)
            .contains(&parts.len())
            .then_some((Ver(parts), prefixed))
    }

    fn get(&self, i: usize) -> u64 {
        self.0.get(i).copied().unwrap_or(0)
    }

    /// the step from self to other
    pub fn step(&self, other: &Ver) -> Level {
        if self.get(0) != other.get(0) {
            Level::Major
        } else if self.get(1) != other.get(1) {
            Level::Minor
        } else {
            Level::Patch
        }
    }
}

/// one updatable image of the overlay
#[derive(Debug, Clone, Serialize)]
pub struct Component {
    /// key in peer.yml images (netbird_version, traefik, …)
    pub key: &'static str,
    /// repository, e.g. docker.io/library/traefik
    pub repo: String,
    /// the tag in use, e.g. v3.7.19
    pub tag: String,
    /// compose services that run it (empty: lego, started only for certificates)
    pub services: Vec<String>,
}

fn split_image(img: &str) -> Option<(String, String)> {
    let (repo, tag) = img.rsplit_once(':')?;
    if tag.contains('/') {
        return None;
    }
    Some((repo.to_string(), tag.to_string()))
}

pub fn components(cfg: &PeerConfig) -> Vec<Component> {
    let im = &cfg.images;
    let gate = cfg.gate.on(cfg.profile);
    let mut out = vec![Component {
        key: "netbird_version",
        repo: "docker.io/netbirdio/netbird".into(),
        tag: im.netbird_version.clone(),
        services: if cfg.watch.enabled {
            vec![cfg.nb_service(), cfg.watch_service()]
        } else {
            vec![cfg.nb_service()]
        },
    }];
    let mut add = |key: &'static str, img: &str, services: Vec<String>| {
        if let Some((repo, tag)) = split_image(img) {
            out.push(Component {
                key,
                repo,
                tag,
                services,
            });
        }
    };
    add("traefik", &im.traefik, vec![cfg.proxy_service()]);
    if gate {
        add(
            "pocket_id",
            &im.pocket_id,
            vec![crate::gate::id_service(cfg)],
        );
        add(
            "oauth2_proxy",
            &im.oauth2_proxy,
            vec![crate::gate::proxy_service(cfg)],
        );
    }
    if cfg.crowdsec.enabled {
        add(
            "crowdsec",
            &im.crowdsec,
            vec![crate::crowdsec::service(cfg)],
        );
        add(
            "crowdsec_ui",
            &im.crowdsec_ui,
            vec![crate::crowdsec::ui_service(cfg)],
        );
    }
    // the namespace holder: every service of the overlay joins it
    add("pause", &im.pause, vec![]);
    if !cfg.egress.is_empty() {
        add(
            "socat",
            &im.socat,
            (1..=cfg.egress.len())
                .map(|i| format!("{}-{i}", cfg.egress_service()))
                .collect(),
        );
    }
    add("lego", &im.lego, vec![]);
    out
}

/// the new image reference of a component (netbird_version is only the version)
fn set_image(cfg: &mut PeerConfig, key: &str, repo: &str, tag: &str) {
    let im = &mut cfg.images;
    let full = format!("{repo}:{tag}");
    match key {
        "netbird_version" => im.netbird_version = tag.into(),
        "traefik" => im.traefik = full,
        "pocket_id" => im.pocket_id = full,
        "oauth2_proxy" => im.oauth2_proxy = full,
        "crowdsec" => im.crowdsec = full,
        "crowdsec_ui" => im.crowdsec_ui = full,
        "pause" => im.pause = full,
        "socat" => im.socat = full,
        "lego" => im.lego = full,
        _ => {}
    }
}

// --- registry -------------------------------------------------------------------------------

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .user_agent(&format!("netbirdbuddy/{}", env!("CARGO_PKG_VERSION")))
        .build()
}

/// registry host and path: docker.io/library/traefik -> (registry-1.docker.io, library/traefik)
fn registry_of(repo: &str) -> (String, String) {
    let (host, path) = repo.split_once('/').unwrap_or(("docker.io", repo));
    if !host.contains('.') && !host.contains(':') {
        return ("registry-1.docker.io".into(), repo.into());
    }
    let host = if host == "docker.io" {
        "registry-1.docker.io"
    } else {
        host
    };
    (host.into(), path.into())
}

/// Bearer realm="…",service="…",scope="…" -> token URL
fn token_url(www_auth: &str, path: &str) -> Option<String> {
    let rest = www_auth.strip_prefix("Bearer ")?;
    let mut realm = None;
    let mut params = vec![];
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        let v = v.trim_matches('"');
        match k {
            "realm" => realm = Some(v.to_string()),
            "service" => params.push(format!("service={v}")),
            _ => {}
        }
    }
    params.push(format!("scope=repository:{path}:pull"));
    Some(format!("{}?{}", realm?, params.join("&")))
}

/// all tags of a repository (follows the Link header of paged answers)
pub fn tags(repo: &str) -> Result<Vec<String>> {
    let (host, path) = registry_of(repo);
    let a = agent();
    let mut url = format!("https://{host}/v2/{path}/tags/list?n=1000");
    let mut token: Option<String> = None;
    let mut out = vec![];
    for _ in 0..50 {
        let mut req = a.get(&url);
        if let Some(t) = &token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(401, r)) if token.is_none() => {
                let h = r.header("www-authenticate").unwrap_or("").to_string();
                let tu = token_url(&h, &path)
                    .with_context(|| format!("{host}: no token service ({h})"))?;
                let v: serde_json::Value = a.get(&tu).call()?.into_json()?;
                token = v["token"]
                    .as_str()
                    .or_else(|| v["access_token"].as_str())
                    .map(String::from);
                if token.is_none() {
                    bail!("{host}: no anonymous token");
                }
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("tags of {repo}")),
        };
        let link = resp.header("link").map(String::from);
        let v: serde_json::Value = resp.into_json()?;
        if let Some(a) = v["tags"].as_array() {
            out.extend(a.iter().filter_map(|t| t.as_str().map(String::from)));
        }
        match link.and_then(|l| {
            l.split(';')
                .next()
                .map(|u| u.trim().trim_matches(|c| c == '<' || c == '>').to_string())
        }) {
            Some(next) if !next.is_empty() => {
                url = if next.starts_with("http") {
                    next
                } else {
                    format!("https://{host}{next}")
                }
            }
            _ => return Ok(out),
        }
    }
    Ok(out)
}

/// the newest tag of the same form (v prefix, number of parts) within `level`, newer than
/// `current`; netbird needs the -rootless variant as well, which every release has
pub fn newest(current: &str, tags: &[String], level: Level) -> Option<String> {
    let (cur, prefixed) = Ver::parse(current)?;
    tags.iter()
        .filter_map(|t| Ver::parse(t).map(|(v, p)| (t, v, p)))
        .filter(|(_, v, p)| *p == prefixed && v.0.len() == cur.0.len())
        .filter(|(_, v, _)| *v > cur && cur.step(v) <= level)
        .max_by(|a, b| a.1.cmp(&b.1))
        .map(|(t, _, _)| t.clone())
}

// --- state ----------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub checked: String,
    /// key -> newest tag per level ("patch", "minor", "major")
    #[serde(default)]
    pub available: BTreeMap<String, BTreeMap<String, String>>,
    /// key -> tag that failed (not tried again automatically)
    #[serde(default)]
    pub failed: BTreeMap<String, String>,
    #[serde(default)]
    pub last: String,
    #[serde(default)]
    pub last_time: String,
}

pub fn load_state(dir: &Path) -> State {
    std::fs::read_to_string(dir.join(STATE_DIR).join(STATE_FILE))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_state(dir: &Path, s: &State) -> Result<()> {
    crate::fsutil::write_atomic(
        &dir.join(STATE_DIR).join(STATE_FILE),
        serde_json::to_string_pretty(s)?.as_bytes(),
        None,
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct Offer {
    pub key: String,
    pub current: String,
    pub patch: Option<String>,
    pub minor: Option<String>,
    pub major: Option<String>,
    pub failed: Option<String>,
}

/// asks the registries; notes the result in update.json
pub fn check(dir: &Path, cfg: &PeerConfig, out: &mut dyn FnMut(&str)) -> Result<Vec<Offer>> {
    let mut st = load_state(dir);
    let mut offers = vec![];
    for c in components(cfg) {
        let tags = match tags(&c.repo) {
            Ok(t) => t,
            Err(e) => {
                out(&format!("{}: {e:#}", c.key));
                continue;
            }
        };
        let pick = |l| newest(&c.tag, &tags, l);
        // netbird: only versions that also have the -rootless image (netstack)
        let ok = |t: Option<String>| -> Option<String> {
            t.filter(|t| c.key != "netbird_version" || tags.contains(&format!("{t}-rootless")))
        };
        let o = Offer {
            key: c.key.into(),
            current: c.tag.clone(),
            patch: ok(pick(Level::Patch)),
            minor: ok(pick(Level::Minor)),
            major: ok(pick(Level::Major)),
            failed: st.failed.get(c.key).cloned(),
        };
        let mut m = BTreeMap::new();
        for (l, v) in [
            ("patch", &o.patch),
            ("minor", &o.minor),
            ("major", &o.major),
        ] {
            if let Some(v) = v {
                m.insert(l.to_string(), v.clone());
            }
        }
        st.available.insert(c.key.into(), m);
        offers.push(o);
    }
    st.checked = crate::fsutil::now_rfc3339();
    save_state(dir, &st)?;
    Ok(offers)
}

/// what an update run would change: key -> new tag
pub fn plan(offers: &[Offer], level: Level, auto: bool) -> Vec<(String, String)> {
    offers
        .iter()
        .filter_map(|o| {
            let t = match level {
                Level::Patch => o.patch.clone(),
                Level::Minor => o.minor.clone().or_else(|| o.patch.clone()),
                Level::Major => o
                    .major
                    .clone()
                    .or_else(|| o.minor.clone())
                    .or_else(|| o.patch.clone()),
            }?;
            // the automatic run never tries a version that failed here
            if auto && o.failed.as_deref() == Some(t.as_str()) {
                return None;
            }
            Some((o.key.clone(), t))
        })
        .collect()
}

// --- functional test ------------------------------------------------------------------------

/// the overlay works: its services run (not unhealthy), NetBird is connected to the hub,
/// Pocket ID answers when the gate is on
pub fn healthy(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<()> {
    let cs = crate::control::containers(rt, dir)?;
    let mut want = vec![cfg.ns_service(), cfg.nb_service(), cfg.proxy_service()];
    if cfg.gate.on(cfg.profile) {
        want.push(crate::gate::id_service(cfg));
        want.push(crate::gate::proxy_service(cfg));
    }
    if cfg.crowdsec.enabled {
        want.push(crate::crowdsec::service(cfg));
        want.push(crate::crowdsec::ui_service(cfg));
    }
    for w in &want {
        match cs.iter().find(|c| &c.service == w) {
            None => bail!("{w}: no container"),
            Some(c) if c.state != "running" => bail!("{w}: {}", c.state),
            Some(c) if c.health == "unhealthy" => bail!("{w}: unhealthy"),
            Some(c) if c.health == "starting" => bail!("{w}: still starting"),
            _ => {}
        }
    }
    match crate::control::netbird(rt, dir, cfg) {
        Some(n) if n.management => {}
        Some(n) => bail!("NetBird: no connection to the hub {}", n.management_error),
        None => bail!("NetBird does not answer"),
    }
    if cfg.crowdsec.enabled {
        crate::control::compose(
            rt,
            dir,
            &[
                "exec",
                "-T",
                &crate::crowdsec::service(cfg),
                "cscli",
                "lapi",
                "status",
            ],
        )
        .context("CrowdSec does not answer")?;
    }
    if cfg.gate.on(cfg.profile) {
        let r = crate::gate::Api::new(rt, dir, cfg)?.call("GET", "/healthz", None)?;
        if r.status >= 500 {
            bail!("Pocket ID: {}", r.status);
        }
    }
    Ok(())
}

fn wait_healthy(rt: Runtime, dir: &Path, cfg: &PeerConfig, secs: u64) -> Result<()> {
    let until = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match healthy(rt, dir, cfg) {
            Ok(()) => return Ok(()),
            Err(e) if std::time::Instant::now() >= until => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_secs(5)),
        }
    }
}

// --- apply ----------------------------------------------------------------------------------

pub struct Options {
    pub backup: bool,
    pub auto: bool,
}

/// install `changes` (key -> tag) on one peer; Ok(true) when something changed
pub fn apply(
    rt: Runtime,
    dir: &Path,
    changes: &[(String, String)],
    opt: &Options,
    out: &mut dyn FnMut(&str),
) -> Result<bool> {
    if changes.is_empty() {
        out("everything is up to date");
        return Ok(false);
    }
    let old = crate::config::load(dir)?;
    let comps = components(&old);
    let mut new = old.clone();
    let mut services: Vec<String> = vec![];
    let mut all = false;
    for (k, t) in changes {
        let c = comps
            .iter()
            .find(|c| c.key == k)
            .with_context(|| format!("unknown component {k}"))?;
        out(&format!("{k}: {} -> {t}", c.tag));
        set_image(&mut new, k, &c.repo, t);
        if k == "pause" {
            all = true;
        }
        services.extend(c.services.iter().cloned());
    }
    let running = crate::control::containers(rt, dir)
        .map(|cs| cs.iter().any(|c| c.state == "running"))
        .unwrap_or(false);
    if !running {
        // a stopped peer: only the configuration, it starts with the new images
        crate::config::save(dir, &new)?;
        crate::project::apply(dir, &new)?;
        out("the peer is stopped: new images take effect at the next start");
        return Ok(true);
    }
    out("functional test before the update …");
    healthy(rt, dir, &old).context("the peer is not healthy before the update: not touched")?;
    if opt.backup {
        let g = crate::runtime::load_global_checked()?;
        for repo in g.backup.selected(&[])? {
            crate::backup::backup_peer(rt, &g.backup, &repo, dir, &old, true, out)
                .with_context(|| format!("backup to {} failed: no update", repo.name))?;
        }
    } else {
        out("without a backup (--no-backup)");
    }
    let _m = crate::backup::Maintenance::start(dir, "update")?;
    // pull first: a missing image or a full disk stops here, nothing is down yet
    crate::config::save(dir, &new)?;
    crate::project::apply(dir, &new)?;
    let mut pull = vec!["pull"];
    let svc_refs: Vec<&str> = services.iter().map(String::as_str).collect();
    if !all {
        pull.extend(svc_refs.iter());
    }
    let pulled = if all || !svc_refs.is_empty() {
        crate::control::compose(rt, dir, &pull).map(|_| ())
    } else {
        Ok(())
    };
    let result = pulled.and_then(|_| {
        let mut up = vec!["up", "-d"];
        if !all {
            up.extend(svc_refs.iter());
        }
        if all || !svc_refs.is_empty() {
            out("restarting the changed services …");
            crate::control::compose(rt, dir, &up)?;
            out("functional test after the update …");
            wait_healthy(rt, dir, &new, 180)?;
            for l in crate::control::after_start(rt, dir).lines() {
                out(l);
            }
        }
        Ok(())
    });
    let mut st = load_state(dir);
    st.last_time = crate::fsutil::now_rfc3339();
    match result {
        Ok(()) => {
            for (k, _) in changes {
                st.failed.remove(k);
            }
            st.last = format!(
                "ok: {}",
                changes
                    .iter()
                    .map(|(k, t)| format!("{k} {t}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            save_state(dir, &st)?;
            out("update done, the peer is healthy");
            Ok(true)
        }
        Err(e) => {
            out(&format!("update failed: {e:#}"));
            out("going back to the previous images …");
            crate::config::save(dir, &old)?;
            crate::project::apply(dir, &old)?;
            let back = crate::control::compose(rt, dir, &["up", "-d"])
                .and_then(|_| wait_healthy(rt, dir, &old, 180));
            if back.is_ok() {
                for l in crate::control::after_start(rt, dir).lines() {
                    out(l);
                }
            }
            for (k, t) in changes {
                st.failed.insert(k.clone(), t.clone());
            }
            st.last = format!("failed: {e:#}");
            save_state(dir, &st)?;
            match back {
                Ok(()) => out("previous images running again, the peer is healthy"),
                Err(b) => out(&format!(
                    "the previous images do not come up either ({b:#}): restore the backup from \
                     before the update (netbirdbuddy backup restore {})",
                    old.name
                )),
            }
            if opt.auto {
                out("the automatic update will not try these versions again");
            }
            Err(e)
        }
    }
}

/// the automatic run for one peer (updates.mode auto, up to updates.level)
pub fn auto(rt: Runtime, dir: &Path, out: &mut dyn FnMut(&str)) -> Result<bool> {
    let cfg = crate::config::load(dir)?;
    if cfg.updates.mode != Mode::Auto {
        return Ok(false);
    }
    if crate::backup::in_maintenance(dir) {
        out("a backup or restore is running: later");
        return Ok(false);
    }
    let offers = check(dir, &cfg, out)?;
    let changes = plan(&offers, cfg.updates.level, true);
    apply(
        rt,
        dir,
        &changes,
        &Options {
            backup: cfg.updates.backup,
            auto: true,
        },
        out,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    fn t(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn versions() {
        assert_eq!(Ver::parse("v3.7.19"), Some((Ver(vec![3, 7, 19]), true)));
        assert_eq!(Ver::parse("0.84.0"), Some((Ver(vec![0, 84, 0]), false)));
        assert_eq!(Ver::parse("3.10"), Some((Ver(vec![3, 10]), false)));
        assert!(Ver::parse("latest").is_none());
        assert!(Ver::parse("v3.7.19-rc1").is_none());
        assert!(Ver::parse("0.84.0-rootless").is_none());
        let a = Ver(vec![0, 84, 0]);
        assert_eq!(a.step(&Ver(vec![0, 84, 3])), Level::Patch);
        assert_eq!(a.step(&Ver(vec![0, 85, 0])), Level::Minor);
        assert_eq!(a.step(&Ver(vec![1, 0, 0])), Level::Major);
    }

    #[test]
    fn newest_within_level() {
        let tags = t(&[
            "v3.7.18",
            "v3.7.19",
            "v3.7.21",
            "v3.8.2",
            "v4.0.0",
            "3.9.0",
            "latest",
            "v3.7.22-rc1",
        ]);
        assert_eq!(
            newest("v3.7.19", &tags, Level::Patch),
            Some("v3.7.21".into())
        );
        assert_eq!(
            newest("v3.7.19", &tags, Level::Minor),
            Some("v3.8.2".into())
        );
        assert_eq!(
            newest("v3.7.19", &tags, Level::Major),
            Some("v4.0.0".into())
        );
        assert_eq!(newest("v3.7.21", &t(&["v3.7.21"]), Level::Major), None);
        // never older, never another form (3.9.0 without v)
        assert_eq!(newest("v3.8.2", &tags, Level::Minor), None);
    }

    #[test]
    fn plan_skips_failed_in_auto() {
        let offers = vec![Offer {
            key: "traefik".into(),
            current: "v3.7.19".into(),
            patch: Some("v3.7.21".into()),
            minor: Some("v3.8.2".into()),
            major: None,
            failed: Some("v3.7.21".into()),
        }];
        assert!(plan(&offers, Level::Patch, true).is_empty());
        assert_eq!(
            plan(&offers, Level::Patch, false),
            vec![("traefik".into(), "v3.7.21".into())]
        );
        assert_eq!(
            plan(&offers, Level::Minor, true),
            vec![("traefik".into(), "v3.8.2".into())]
        );
    }

    #[test]
    fn components_and_images() {
        let mut c = sample();
        let comps = components(&c);
        let keys: Vec<&str> = comps.iter().map(|x| x.key).collect();
        assert_eq!(
            keys,
            [
                "netbird_version",
                "traefik",
                "pocket_id",
                "oauth2_proxy",
                "pause",
                "lego"
            ]
        );
        assert_eq!(comps[1].repo, "docker.io/library/traefik");
        assert_eq!(comps[1].services, ["wiki-proxy"]);
        set_image(&mut c, "traefik", "docker.io/library/traefik", "v3.8.2");
        assert_eq!(c.images.traefik, "docker.io/library/traefik:v3.8.2");
        set_image(
            &mut c,
            "netbird_version",
            "docker.io/netbirdio/netbird",
            "0.85.1",
        );
        assert_eq!(c.images.netbird_version, "0.85.1");
    }

    #[test]
    fn registries() {
        assert_eq!(
            registry_of("docker.io/library/traefik"),
            ("registry-1.docker.io".into(), "library/traefik".into())
        );
        assert_eq!(
            registry_of("quay.io/oauth2-proxy/oauth2-proxy"),
            ("quay.io".into(), "oauth2-proxy/oauth2-proxy".into())
        );
        assert_eq!(
            token_url(
                r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#,
                "library/traefik"
            )
            .unwrap(),
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/traefik:pull"
        );
    }
}
