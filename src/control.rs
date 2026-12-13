//! Running peers: container state, NetBird state and the actions (start, stop, restart,
//! reconnect), always through `docker|podman compose` in the project directory, so they act
//! on exactly the project's containers.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::Path;
use std::process::Stdio;

use crate::config::PeerConfig;
use crate::runtime::Runtime;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Container {
    pub service: String,
    pub name: String,
    /// running, exited, restarting, created, paused, dead
    pub state: String,
    /// healthy, unhealthy, starting or ""
    pub health: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct NbStatus {
    pub management: bool,
    pub signal: bool,
    pub management_error: String,
    pub peers_connected: u64,
    pub peers_total: u64,
    pub ip: String,
    pub fqdn: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerStatus {
    pub name: String,
    pub dir: String,
    pub fqdn: String,
    pub profile: String,
    pub hub: String,
    pub stopped: bool,
    /// the watch service (<name>-watch) runs
    pub watched: bool,
    /// up (all running, NetBird connected), degraded, down, stopped, error
    pub state: String,
    pub detail: String,
    pub containers: Vec<Container>,
    pub netbird: Option<NbStatus>,
}

/// `compose <args>`: its stdout (podman compose writes notes of its own to stderr, they
/// must not end up in IDs or JSON); Err with stdout and stderr when it fails
pub fn compose(rt: Runtime, dir: &Path, args: &[&str]) -> Result<String> {
    // every start: the data folders first (migration of old volumes, owners)
    let mut notes = String::new();
    if args.first() == Some(&"up") {
        if let Ok(cfg) = crate::config::load(dir) {
            let p = crate::datadir::prepare(rt, dir, &cfg)?;
            for n in p.notes {
                notes.push_str(&format!("note: {n}\n"));
            }
        }
    }
    let mut c = rt.compose(dir);
    c.args(args);
    let o = c
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run {:?}", c.get_program()))?;
    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
    if o.status.success() {
        return Ok(notes + &stdout);
    }
    let mut out = stdout;
    out.push_str(&String::from_utf8_lossy(&o.stderr));
    bail!(
        "{} compose {} failed:\n{}",
        rt.bin(),
        args.join(" "),
        out.trim()
    )
}

/// one of the services netbirdbuddy adds (namespace, NetBird, proxy, watch, egress)
pub fn is_overlay_service(cfg: &PeerConfig, svc: &str) -> bool {
    svc == cfg.ns_service()
        || svc == cfg.nb_service()
        || svc == cfg.proxy_service()
        || svc == cfg.watch_service()
        || svc == crate::gate::id_service(cfg)
        || svc == crate::gate::proxy_service(cfg)
        || svc == crate::crowdsec::service(cfg)
        || svc == crate::crowdsec::ui_service(cfg)
        || svc
            .strip_prefix(&format!("{}-", cfg.egress_service()))
            .is_some_and(|n| n.parse::<u32>().is_ok())
}

/// the project's own services (not the overlay): what a backup stops, so the peer's
/// NetBird connection stays up for a repository reached through it
pub fn app_services(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<Vec<String>> {
    Ok(compose(rt, dir, &["config", "--services"])?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_overlay_service(cfg, s))
        .map(String::from)
        .collect())
}

/// compose <verb> <the project's own services>
pub fn app_compose(rt: Runtime, dir: &Path, cfg: &PeerConfig, verb: &[&str]) -> Result<String> {
    let svcs = app_services(rt, dir, cfg)?;
    let mut args: Vec<&str> = verb.to_vec();
    args.extend(svcs.iter().map(String::as_str));
    compose(rt, dir, &args)
}

/// compose ps --format json: one object per line (newer) or one array (older)
pub fn parse_ps(raw: &str) -> Vec<Container> {
    let mut items: Vec<serde_json::Value> = vec![];
    let t = raw.trim();
    if t.starts_with('[') {
        if let Ok(serde_json::Value::Array(a)) = serde_json::from_str(t) {
            items = a;
        }
    } else {
        for l in t.lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(l.trim()) {
                items.push(v);
            }
        }
    }
    let field = |v: &serde_json::Value, k: &[&str]| -> String {
        k.iter()
            .find_map(|k| v.get(*k).and_then(|x| x.as_str()))
            .unwrap_or("")
            .to_string()
    };
    let mut out: Vec<Container> = items
        .iter()
        .map(|v| Container {
            service: field(v, &["Service", "service"]),
            name: field(v, &["Name", "Names", "name"]),
            state: field(v, &["State", "state"]).to_lowercase(),
            health: field(v, &["Health", "health"]).to_lowercase(),
        })
        .filter(|c| !c.service.is_empty())
        .collect();
    out.sort_by(|a, b| a.service.cmp(&b.service));
    out
}

/// the peer runs: its NetBird container is up. A changed setting is then brought to the
/// containers at once; otherwise it only waits in peer.yml for the next start (a new peer
/// without setup key or certificate must not be started by a setting).
pub fn is_running(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> bool {
    containers(rt, dir)
        .map(|cs| {
            cs.iter()
                .any(|c| c.service == cfg.nb_service() && c.state == "running")
        })
        .unwrap_or(false)
}

pub fn containers(rt: Runtime, dir: &Path) -> Result<Vec<Container>> {
    Ok(parse_ps(&compose(
        rt,
        dir,
        &["ps", "-a", "--format", "json"],
    )?))
}

pub fn parse_nb_status(raw: &str) -> Option<NbStatus> {
    let v: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let b = |p: &[&str]| -> bool {
        p.iter()
            .try_fold(&v, |cur, k| cur.get(*k))
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
    };
    let s = |p: &[&str]| -> String {
        p.iter()
            .try_fold(&v, |cur, k| cur.get(*k))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string()
    };
    let n = |p: &[&str]| -> u64 {
        p.iter()
            .try_fold(&v, |cur, k| cur.get(*k))
            .and_then(|x| x.as_u64())
            .unwrap_or(0)
    };
    Some(NbStatus {
        management: b(&["management", "connected"]),
        signal: b(&["signal", "connected"]),
        management_error: s(&["management", "error"]),
        peers_connected: n(&["peers", "connected"]),
        peers_total: n(&["peers", "total"]),
        ip: s(&["netbirdIp"]),
        fqdn: s(&["fqdn"]),
    })
}

/// `netbird status --json` in the NetBird container (None: not running / no answer)
pub fn netbird(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Option<NbStatus> {
    let mut c = rt.compose(dir);
    c.args([
        "exec",
        "-T",
        &cfg.nb_service(),
        "netbird",
        "status",
        "--json",
    ]);
    let o = c.stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    if !o.status.success() {
        return None;
    }
    parse_nb_status(&String::from_utf8_lossy(&o.stdout))
}

/// NetBird connects again at once (down + up), instead of waiting for its back-off
pub fn reconnect(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<()> {
    let nb = cfg.nb_service();
    let _ = compose(rt, dir, &["exec", "-T", &nb, "netbird", "down"]);
    compose(rt, dir, &["exec", "-T", &nb, "netbird", "up"])?;
    Ok(())
}

pub fn start(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<String> {
    crate::project::apply(dir, cfg)?;
    up(rt, dir)
}

/// `compose up -d`. podman cannot recreate the namespace container (<name>-ns) while the
/// containers in its namespace exist ("has dependent containers"); docker compose handles
/// that itself. Then: down (volumes stay) and up again.
pub fn up(rt: Runtime, dir: &Path) -> Result<String> {
    let mut out = match compose(rt, dir, &["up", "-d"]) {
        Ok(out) => out,
        Err(e) if format!("{e:#}").contains("dependent containers") => {
            let mut out = compose(rt, dir, &["down", "--remove-orphans"])?;
            out.push_str(&compose(rt, dir, &["up", "-d"])?);
            out
        }
        Err(e) => return Err(e),
    };
    out.push_str(&after_start(rt, dir));
    Ok(out)
}

/// after every start: what lives in the databases of the started containers (the OIDC
/// client of the login layer in Pocket ID, the web UI user of CrowdSec). Every way of
/// starting goes through here (CLI, dashboard, rejoin, restore, update), not only
/// `netbirdbuddy up`. Never fails: problems come back as warning lines.
pub fn after_start(rt: Runtime, dir: &Path) -> String {
    let Ok(cfg) = crate::config::load(dir) else {
        return String::new();
    };
    let mut out = String::new();
    if cfg.crowdsec.enabled {
        if let Err(e) = crate::crowdsec::after_up(rt, dir, &cfg) {
            out.push_str(&format!("warning: CrowdSec web UI: {e:#}\n"));
        }
    }
    if cfg.gate.on(cfg.profile) {
        match crate::gate::after_up(rt, dir, &cfg) {
            Ok(()) => out.push_str(&format!(
                "login layer: https://{} (registration {})\n",
                crate::gate::id_fqdn(&cfg),
                cfg.gate.registration
            )),
            Err(e) => out.push_str(&format!(
                "warning: login layer (Pocket ID) not set up: {e:#}\n  repair: netbirdbuddy gate repair\n"
            )),
        }
    }
    out
}

pub fn stop(rt: Runtime, dir: &Path) -> Result<String> {
    compose(rt, dir, &["stop"])
}

/// stop and remove the containers (also the overlay's). Never the data: it is in the folder
/// (no `-v`, named volumes of the app stay too)
pub fn down(rt: Runtime, dir: &Path) -> Result<String> {
    compose(rt, dir, &["down", "--remove-orphans"])
}

/// the namespace belongs to <name>-ns, so the order does not matter
pub fn restart(rt: Runtime, dir: &Path) -> Result<String> {
    let mut out = compose(rt, dir, &["restart"])?;
    out.push_str(&after_start(rt, dir));
    Ok(out)
}

pub fn logs(rt: Runtime, dir: &Path, tail: u32, service: Option<&str>) -> Result<String> {
    let t = tail.clamp(1, 5000).to_string();
    let mut args = vec!["logs", "--no-color", "--tail", t.as_str()];
    if let Some(s) = service {
        args.push(s);
    }
    compose(rt, dir, &args)
}

/// everything about one registered peer, never failing (errors go into state/detail)
pub fn status(rt: Runtime, e: &crate::registry::Entry) -> PeerStatus {
    let mut st = PeerStatus {
        name: e.name.clone(),
        dir: e.dir.display().to_string(),
        fqdn: String::new(),
        profile: String::new(),
        hub: String::new(),
        stopped: e.stopped,
        watched: false,
        state: "error".into(),
        detail: String::new(),
        containers: vec![],
        netbird: None,
    };
    let cfg = match crate::config::load(&e.dir) {
        Ok(c) => c,
        Err(err) => {
            st.detail = format!("{err:#}");
            return st;
        }
    };
    st.fqdn = cfg.fqdn();
    st.profile = cfg.profile.to_string();
    st.hub = cfg.hub.management_url.clone();
    match containers(rt, &e.dir) {
        Ok(c) => st.containers = c,
        Err(err) => {
            st.detail = format!("{err:#}");
            return st;
        }
    }
    let running = st
        .containers
        .iter()
        .filter(|c| c.state == "running")
        .count();
    st.watched = st
        .containers
        .iter()
        .any(|c| c.service == cfg.watch_service() && c.state == "running");
    let nb_running = st
        .containers
        .iter()
        .any(|c| c.service == cfg.nb_service() && c.state == "running");
    if nb_running {
        st.netbird = netbird(rt, &e.dir, &cfg);
    }
    let (state, detail) = judge(&st, running);
    st.state = state.into();
    st.detail = detail;
    st
}

fn judge(st: &PeerStatus, running: usize) -> (&'static str, String) {
    if st.containers.is_empty() || running == 0 {
        return if st.stopped {
            ("stopped", "stopped on purpose".into())
        } else {
            ("down", "no container running".into())
        };
    }
    let not_running: Vec<&str> = st
        .containers
        .iter()
        .filter(|c| c.state != "running" && !c.service.ends_with("-pull"))
        .map(|c| c.service.as_str())
        .collect();
    let unhealthy: Vec<&str> = st
        .containers
        .iter()
        .filter(|c| c.health == "unhealthy")
        .map(|c| c.service.as_str())
        .collect();
    let mut problems = vec![];
    if !not_running.is_empty() {
        problems.push(format!("not running: {}", not_running.join(", ")));
    }
    if !unhealthy.is_empty() {
        problems.push(format!("unhealthy: {}", unhealthy.join(", ")));
    }
    match &st.netbird {
        None => problems.push("NetBird does not answer".into()),
        Some(n) if !n.management => problems.push(format!(
            "NetBird: no connection to the hub{}",
            if n.management_error.is_empty() {
                String::new()
            } else {
                format!(" ({})", n.management_error)
            }
        )),
        Some(n) if !n.signal => problems.push("NetBird: no signal connection".into()),
        Some(_) => {}
    }
    if problems.is_empty() {
        let n = st.netbird.as_ref().unwrap();
        (
            "up",
            format!(
                "{} – {}/{} peers connected",
                n.ip, n.peers_connected, n.peers_total
            ),
        )
    } else {
        ("degraded", problems.join("; "))
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn overlay_services() {
        let c = crate::config::tests::sample();
        for s in [
            "wiki-ns",
            "nb-wiki",
            "wiki-proxy",
            "wiki-watch",
            "wiki-egress-1",
        ] {
            assert!(is_overlay_service(&c, s), "{s}");
        }
        for s in ["wiki", "db", "wiki-egress-x", "wiki-db"] {
            assert!(!is_overlay_service(&c, s), "{s}");
        }
    }
    use super::*;

    #[test]
    fn ps_formats() {
        let lines = r#"{"Name":"wiki-app-1","Service":"app","State":"running","Health":""}
{"Name":"wiki-nb-wiki-1","Service":"nb-wiki","State":"running","Health":"healthy"}"#;
        let c = parse_ps(lines);
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].service, "nb-wiki");
        assert_eq!(c[1].health, "healthy");
        let arr = r#"[{"Name":"x","Service":"app","State":"Exited"}]"#;
        assert_eq!(parse_ps(arr)[0].state, "exited");
        assert!(parse_ps("").is_empty());
    }

    #[test]
    fn nb_status() {
        let raw = r#"{"management":{"url":"https://nb","connected":true,"error":""},
            "signal":{"connected":true},"peers":{"connected":2,"total":3},
            "netbirdIp":"100.77.2.239/16","fqdn":"chat.nb.x"}"#;
        let s = parse_nb_status(raw).unwrap();
        assert!(s.management && s.signal);
        assert_eq!((s.peers_connected, s.peers_total), (2, 3));
        assert_eq!(s.ip, "100.77.2.239/16");
        assert!(parse_nb_status("not json").is_none());
    }

    #[test]
    fn judged() {
        let mut st = PeerStatus {
            name: "wiki".into(),
            dir: "/x".into(),
            fqdn: String::new(),
            profile: String::new(),
            hub: String::new(),
            stopped: false,
            watched: true,
            state: String::new(),
            detail: String::new(),
            containers: vec![],
            netbird: None,
        };
        assert_eq!(judge(&st, 0).0, "down");
        st.stopped = true;
        assert_eq!(judge(&st, 0).0, "stopped");
        st.containers = parse_ps(
            r#"{"Service":"app","State":"running"}
{"Service":"nb-wiki","State":"running"}
{"Service":"ollama-pull","State":"exited"}"#,
        );
        assert_eq!(judge(&st, 2).0, "degraded", "NetBird does not answer");
        st.netbird = Some(NbStatus {
            management: true,
            signal: true,
            ..Default::default()
        });
        assert_eq!(
            judge(&st, 2).0,
            "up",
            "one-off -pull service may have exited"
        );
        st.netbird.as_mut().unwrap().management = false;
        assert!(judge(&st, 2).1.contains("no connection to the hub"));
    }
}
