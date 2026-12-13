//! Local web page to control all registered peers (`netbirdbuddy dashboard`, part of
//! `netbirdbuddy daemon`): state, start, stop, restart, reconnect, logs, backups, restore.
//!
//! Default: bound to 127.0.0.1:7979, no access from other machines. Prepared, off by default
//! (~/.config/netbirdbuddy/config.yml, `dashboard:`):
//!   bind: 0.0.0.0:7979 / <NetBird address>:7979   only with allow_remote: true
//!   allow_remote: true        others may connect; then a token is required
//!                             (~/.config/netbirdbuddy/dashboard.token, created on first start;
//!                             log in once with http://<host>:7979/login?token=<token>)
//!   allowed_networks: [...]   only these client networks (CIDR), e.g. [100.64.0.0/10] = NetBird
//!   public_host: host:port    the name in the browser's address bar (DNS rebinding protection)
//!
//! Protection: Host header check (DNS rebinding), every change needs the session's CSRF token
//! (POST with header X-Netbirdbuddy-Csrf), remote: token cookie (HttpOnly, SameSite=Strict);
//! security headers (CSP without inline script, no framing).
//!
//! The page is a Vite project in dashboard/ (TypeScript, no framework), built into
//! dashboard/dist by `make dashboard` (Node in a container) and embedded into the binary.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::backup;
use crate::control;
use crate::registry;
use crate::runtime::Runtime;

pub const DEFAULT_BIND: &str = "127.0.0.1:7979";
const MAX_BODY: u64 = 16 * 1024;
const JOB_LOG_LINES: usize = 400;
const MAX_JOBS: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardCfg {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default)]
    pub allow_remote: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
}

fn default_bind() -> String {
    DEFAULT_BIND.into()
}

impl Default for DashboardCfg {
    fn default() -> Self {
        DashboardCfg {
            bind: default_bind(),
            allow_remote: false,
            allowed_networks: vec![],
            public_host: None,
            token_file: None,
        }
    }
}

/// a.b.c.d/n contains ip?
pub fn in_network(ip: IpAddr, cidr: &str) -> bool {
    let (net, bits) = cidr.split_once('/').unwrap_or((cidr, ""));
    let Ok(net) = net.parse::<IpAddr>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let b: u32 = bits.parse().unwrap_or(32).min(32);
            let mask = if b == 0 { 0 } else { u32::MAX << (32 - b) };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let b: u32 = bits.parse().unwrap_or(128).min(128);
            let mask = if b == 0 { 0 } else { u128::MAX << (128 - b) };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

impl DashboardCfg {
    pub fn addr(&self) -> Result<SocketAddr> {
        let a: SocketAddr = self
            .bind
            .parse()
            .with_context(|| format!("dashboard.bind {:?}: <address>:<port>", self.bind))?;
        if !a.ip().is_loopback() && !self.allow_remote {
            bail!(
                "dashboard.bind {} is reachable from other machines: set dashboard.allow_remote: true \
                 (then a token is required) or bind to 127.0.0.1",
                self.bind
            );
        }
        for n in &self.allowed_networks {
            crate::security::check_cidr(n).context("dashboard.allowed_networks")?;
        }
        Ok(a)
    }

    pub fn token_path(&self) -> Result<PathBuf> {
        match &self.token_file {
            Some(p) => Ok(p.clone()),
            None => Ok(crate::runtime::config_dir()
                .context("no home directory")?
                .join("dashboard.token")),
        }
    }

    /// may this client connect at all?
    pub fn client_allowed(&self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        self.allow_remote
            && (self.allowed_networks.is_empty()
                || self.allowed_networks.iter().any(|n| in_network(ip, n)))
    }

    /// Host header: the names this page is opened under (anything else: DNS rebinding)
    pub fn host_allowed(&self, host: &str, port: u16) -> bool {
        let ok_local = [
            format!("localhost:{port}"),
            format!("127.0.0.1:{port}"),
            format!("[::1]:{port}"),
        ];
        if ok_local.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            return true;
        }
        if !self.allow_remote {
            return false;
        }
        match &self.public_host {
            Some(p) => p.eq_ignore_ascii_case(host),
            // remote without public_host: the token protects (no cookie for other names)
            None => true,
        }
    }
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("random numbers");
    hex::encode(b)
}

/// constant-time comparison
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct Job {
    pub id: u64,
    pub title: String,
    pub peer: String,
    /// running, ok, failed
    pub state: String,
    pub started: String,
    pub log: Vec<String>,
}

struct App {
    rt: Runtime,
    cfg: DashboardCfg,
    port: u16,
    csrf: String,
    token: Option<String>,
    jobs: Mutex<BTreeMap<u64, Job>>,
    next_job: Mutex<u64>,
    /// one action per peer at a time
    busy: Mutex<Vec<String>>,
}

type Resp = tiny_http::Response<std::io::Cursor<Vec<u8>>>;
/// a background action; every output line goes to the sink
type JobFn = Box<dyn FnOnce(&mut dyn FnMut(&str)) -> Result<()> + Send>;

fn header(k: &str, v: &str) -> tiny_http::Header {
    tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("header")
}

fn respond(status: u16, ctype: &str, body: Vec<u8>) -> Resp {
    tiny_http::Response::from_data(body)
        .with_status_code(status)
        .with_header(header("Content-Type", ctype))
        .with_header(header("Cache-Control", "no-store"))
        .with_header(header("X-Content-Type-Options", "nosniff"))
        .with_header(header("X-Frame-Options", "DENY"))
        .with_header(header("Referrer-Policy", "no-referrer"))
        .with_header(header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
             frame-ancestors 'none'; form-action 'none'; base-uri 'none'",
        ))
}

fn json<T: Serialize>(status: u16, v: &T) -> Resp {
    respond(
        status,
        "application/json",
        serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn error(status: u16, msg: &str) -> Resp {
    json(status, &serde_json::json!({ "error": msg }))
}

fn get_header<'a>(r: &'a tiny_http::Request, name: &str) -> Option<&'a str> {
    r.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn cookie(r: &tiny_http::Request, name: &str) -> Option<String> {
    get_header(r, "Cookie")?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn query(url: &str) -> BTreeMap<String, String> {
    url.split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// the page, built by Vite from dashboard/ (make dashboard; fixed names, vite.config.ts)
const ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "/",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/dist/index.html"),
    ),
    (
        "/app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/dist/app.js"),
    ),
    (
        "/index.css",
        "text/css; charset=utf-8",
        include_bytes!("../dashboard/dist/index.css"),
    ),
];

impl App {
    fn job_start(self: &Arc<Self>, peer: &str, title: &str, f: JobFn) -> Result<u64> {
        {
            let mut b = self.busy.lock().unwrap();
            if !peer.is_empty() && b.iter().any(|p| p == peer) {
                bail!("{peer}: another action is still running");
            }
            if !peer.is_empty() {
                b.push(peer.to_string());
            }
        }
        let id = {
            let mut n = self.next_job.lock().unwrap();
            *n += 1;
            *n
        };
        {
            let mut jobs = self.jobs.lock().unwrap();
            jobs.insert(
                id,
                Job {
                    id,
                    title: title.into(),
                    peer: peer.into(),
                    state: "running".into(),
                    started: crate::fsutil::now_rfc3339(),
                    log: vec![],
                },
            );
            while jobs.len() > MAX_JOBS {
                let first = *jobs.keys().next().unwrap();
                jobs.remove(&first);
            }
        }
        let app = Arc::clone(self);
        let peer = peer.to_string();
        std::thread::spawn(move || {
            let mut sink = |l: &str| {
                if let Some(j) = app.jobs.lock().unwrap().get_mut(&id) {
                    j.log.push(l.to_string());
                    if j.log.len() > JOB_LOG_LINES {
                        let cut = j.log.len() - JOB_LOG_LINES;
                        j.log.drain(..cut);
                    }
                }
            };
            let res = f(&mut sink);
            if let Err(e) = &res {
                sink(&format!("error: {e:#}"));
            }
            if let Some(j) = app.jobs.lock().unwrap().get_mut(&id) {
                j.state = if res.is_ok() { "ok" } else { "failed" }.into();
            }
            app.busy.lock().unwrap().retain(|p| p != &peer);
        });
        Ok(id)
    }

    fn authorized(&self, r: &tiny_http::Request, remote: IpAddr) -> bool {
        let Some(token) = &self.token else {
            return remote.is_loopback();
        };
        if remote.is_loopback() && !self.cfg.allow_remote {
            return true;
        }
        let bearer = get_header(r, "Authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|s| s.to_string());
        bearer
            .or_else(|| cookie(r, "nbb_token"))
            .is_some_and(|t| same(&t, token))
    }

    fn handle(self: &Arc<Self>, mut r: tiny_http::Request) {
        let remote = r
            .remote_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let resp = self
            .route(&mut r, remote)
            .unwrap_or_else(|e| error(400, &format!("{e:#}")));
        let _ = r.respond(resp);
    }

    fn route(self: &Arc<Self>, r: &mut tiny_http::Request, remote: IpAddr) -> Result<Resp> {
        if !self.cfg.client_allowed(remote) {
            return Ok(error(403, "this address may not use the dashboard"));
        }
        let host = get_header(r, "Host").unwrap_or("").to_string();
        if !self.cfg.host_allowed(&host, self.port) {
            return Ok(error(
                421,
                "unexpected Host header (open the dashboard by its address)",
            ));
        }
        let url = r.url().to_string();
        let path = url.split('?').next().unwrap_or("").to_string();
        let method = r.method().as_str().to_string();

        // login for remote use: sets the token cookie
        if path == "/login" && method == "GET" {
            let q = query(&url);
            let ok = match (&self.token, q.get("token")) {
                (Some(t), Some(given)) => same(t, given),
                _ => false,
            };
            if !ok {
                return Ok(error(403, "wrong or missing token"));
            }
            let t = self.token.clone().unwrap_or_default();
            return Ok(respond(303, "text/plain", b"logged in".to_vec())
                .with_header(header("Location", "/"))
                .with_header(header(
                    "Set-Cookie",
                    &format!("nbb_token={t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000"),
                )));
        }
        if !self.authorized(r, remote) {
            return Ok(error(401, "log in first: /login?token=<dashboard token>"));
        }
        if method == "POST" {
            let csrf = get_header(r, "X-Netbirdbuddy-Csrf").unwrap_or("");
            if !same(csrf, &self.csrf) {
                return Ok(error(403, "missing CSRF token (reload the page)"));
            }
        }
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        if method == "GET" {
            if let Some((_, ctype, body)) = ASSETS.iter().find(|a| a.0 == path) {
                return Ok(respond(200, ctype, body.to_vec()));
            }
        }
        match (method.as_str(), parts.as_slice()) {
            // the page reads its CSRF token here (other sites cannot read it: same-origin
            // policy, and the Host check stops DNS rebinding)
            ("GET", ["api", "session"]) => Ok(json(
                200,
                &serde_json::json!({
                    "csrf": self.csrf,
                    "machine": backup::machine(),
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            )),
            ("GET", ["api", "peers"]) => {
                let reg = registry::load()?;
                let st: Vec<control::PeerStatus> = std::thread::scope(|s| {
                    let hs: Vec<_> = reg
                        .peers
                        .iter()
                        .map(|e| s.spawn(|| control::status(self.rt, e)))
                        .collect();
                    hs.into_iter().filter_map(|h| h.join().ok()).collect()
                });
                Ok(json(200, &st))
            }
            ("GET", ["api", "jobs"]) => {
                let jobs: Vec<Job> = self.jobs.lock().unwrap().values().rev().cloned().collect();
                Ok(json(200, &jobs))
            }
            ("GET", ["api", "repos"]) => {
                let g = crate::runtime::load_global_checked()?;
                let repos: Vec<serde_json::Value> = g
                    .backup
                    .effective()?
                    .iter()
                    .map(|x| {
                        serde_json::json!({
                            "name": x.name, "url": x.display_url(), "via": x.via,
                            "local": x.is_local_path(),
                            "password_file": x.password_path().ok().map(|p| p.display().to_string()),
                        })
                    })
                    .collect();
                Ok(json(200, &repos))
            }
            ("GET", ["api", "peers", name, "logs"]) => {
                let (e, _) = registry::open(name)?;
                let tail = query(&url)
                    .get("tail")
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(200);
                let out = control::logs(self.rt, &e.dir, tail, None)?;
                Ok(respond(200, "text/plain; charset=utf-8", out.into_bytes()))
            }
            ("GET", ["api", "peers", name, "snapshots"]) => {
                let g = crate::runtime::load_global_checked()?;
                let q = query(&url);
                let repo = g.backup.find(
                    q.get("repo")
                        .map(|s| s.as_str())
                        .unwrap_or(backup::LOCAL_REPO),
                )?;
                let s = backup::snapshots(self.rt, &g.backup, &repo, Some(name))?;
                Ok(json(200, &s))
            }
            ("POST", ["api", "peers", name, action]) => {
                let name = name.to_string();
                let action = action.to_string();
                let mut body = String::new();
                r.as_reader().take(MAX_BODY).read_to_string(&mut body)?;
                let args: BTreeMap<String, String> = if body.trim().is_empty() {
                    BTreeMap::new()
                } else {
                    serde_json::from_str(&body).context("body: JSON object of strings")?
                };
                let id = self.peer_action(&name, &action, args)?;
                Ok(json(202, &serde_json::json!({ "job": id })))
            }
            ("POST", ["api", "repos", name, "init"]) => {
                let g = crate::runtime::load_global_checked()?;
                let repo = g.backup.find(name)?;
                let rt = self.rt;
                let id = self.job_start(
                    "",
                    &format!("init repository {name}"),
                    Box::new(move |out| backup::init(rt, &g.backup, &repo, out)),
                )?;
                Ok(json(202, &serde_json::json!({ "job": id })))
            }
            _ => Ok(error(404, "not found")),
        }
    }

    fn peer_action(
        self: &Arc<Self>,
        name: &str,
        action: &str,
        args: BTreeMap<String, String>,
    ) -> Result<u64> {
        let (e, cfg) = registry::open(name)?;
        let rt = self.rt;
        let dir = e.dir.clone();
        let peer = name.to_string();
        let set_stopped = |stopped: bool| -> Result<()> {
            let mut reg = registry::load()?;
            reg.get_mut(&peer)?.stopped = stopped;
            registry::save(&reg)
        };
        let job: JobFn = match action {
            "start" => {
                set_stopped(false)?;
                Box::new(move |out| {
                    out(&control::start(rt, &dir, &cfg)?);
                    Ok(())
                })
            }
            "stop" => {
                set_stopped(true)?;
                Box::new(move |out| {
                    out(&control::stop(rt, &dir)?);
                    Ok(())
                })
            }
            "restart" => Box::new(move |out| {
                out(&control::restart(rt, &dir)?);
                Ok(())
            }),
            "reconnect" => Box::new(move |out| {
                control::reconnect(rt, &dir, &cfg)?;
                out("NetBird reconnected");
                Ok(())
            }),
            "backup" => {
                let g = crate::runtime::load_global_checked()?;
                let asked: Vec<String> = args
                    .get("repo")
                    .map(|r| vec![r.clone()])
                    .unwrap_or_default();
                let repos = g.backup.selected(&asked)?;
                let live = args.get("live").is_some_and(|v| v == "true");
                Box::new(move |out| {
                    for repo in &repos {
                        backup::backup_peer(rt, &g.backup, repo, &dir, &cfg, live, out)?;
                    }
                    Ok(())
                })
            }
            "restore" => {
                let g = crate::runtime::load_global_checked()?;
                let repo = g.backup.find(
                    args.get("repo")
                        .map(|s| s.as_str())
                        .unwrap_or(backup::LOCAL_REPO),
                )?;
                let snap = args
                    .get("snapshot")
                    .cloned()
                    .unwrap_or_else(|| "latest".into());
                if args.get("confirm").map(|s| s.as_str()) != Some(name) {
                    bail!("restore: confirm with the peer name");
                }
                Box::new(move |out| {
                    backup::restore_peer(rt, &g.backup, &repo, &dir, &cfg, &snap, out)
                })
            }
            _ => bail!("unknown action {action:?}"),
        };
        self.job_start(name, &format!("{action} {name}"), job)
    }
}

/// serve until the process ends
pub fn serve(rt: Runtime, cfg: &DashboardCfg) -> Result<()> {
    let addr = cfg.addr()?;
    let token = if cfg.allow_remote {
        let p = cfg.token_path()?;
        if !p.is_file() {
            crate::fsutil::write_atomic(&p, random_hex(24).as_bytes(), Some(0o600))?;
            println!("dashboard token written to {} (0600)", p.display());
        }
        Some(
            std::fs::read_to_string(&p)
                .with_context(|| format!("cannot read {}", p.display()))?
                .trim()
                .to_string(),
        )
        .filter(|t| t.len() >= 24)
        .context("dashboard token too short (24+ characters)")
        .map(Some)?
    } else {
        None
    };
    let server = tiny_http::Server::http(addr)
        .map_err(|e| anyhow::anyhow!("cannot listen on {addr}: {e}"))?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|a| a.port())
        .unwrap_or(addr.port());
    let app = Arc::new(App {
        rt,
        cfg: cfg.clone(),
        port,
        csrf: random_hex(24),
        token,
        jobs: Mutex::new(BTreeMap::new()),
        next_job: Mutex::new(0),
        busy: Mutex::new(vec![]),
    });
    println!(
        "dashboard: http://{}{}",
        if addr.ip().is_loopback() {
            format!("127.0.0.1:{port}")
        } else {
            format!("{}:{port}", addr.ip())
        },
        if cfg.allow_remote {
            " (remote allowed: log in with /login?token=<token>)"
        } else {
            " (only this machine)"
        }
    );
    let server = Arc::new(server);
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let server = Arc::clone(&server);
            let app = Arc::clone(&app);
            std::thread::spawn(move || {
                while let Ok(r) = server.recv() {
                    app.handle(r);
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_rules() {
        let mut c = DashboardCfg::default();
        assert!(c.addr().unwrap().ip().is_loopback());
        c.bind = "0.0.0.0:7979".into();
        assert!(c.addr().is_err(), "remote bind without allow_remote");
        c.allow_remote = true;
        assert!(c.addr().is_ok());
        c.allowed_networks = vec!["100.64.0.0/10".into()];
        assert!(c.client_allowed("100.77.2.239".parse().unwrap()));
        assert!(!c.client_allowed("192.168.1.5".parse().unwrap()));
        assert!(c.client_allowed("127.0.0.1".parse().unwrap()));
        let local = DashboardCfg::default();
        assert!(!local.client_allowed("100.77.2.239".parse().unwrap()));
    }

    #[test]
    fn hosts() {
        let c = DashboardCfg::default();
        assert!(c.host_allowed("127.0.0.1:7979", 7979));
        assert!(c.host_allowed("localhost:7979", 7979));
        assert!(!c.host_allowed("evil.example:7979", 7979), "DNS rebinding");
        assert!(!c.host_allowed("localhost:80", 7979));
        let mut r = DashboardCfg {
            allow_remote: true,
            ..Default::default()
        };
        r.public_host = Some("nas.nb.example.org:7979".into());
        assert!(r.host_allowed("nas.nb.example.org:7979", 7979));
        assert!(!r.host_allowed("evil.example:7979", 7979));
    }

    #[test]
    fn networks_and_compare() {
        assert!(in_network("10.1.2.3".parse().unwrap(), "10.0.0.0/8"));
        assert!(!in_network("11.1.2.3".parse().unwrap(), "10.0.0.0/8"));
        assert!(in_network("fd00::1".parse().unwrap(), "fd00::/8"));
        assert!(!in_network("10.1.2.3".parse().unwrap(), "fd00::/8"));
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
        assert_eq!(query("/x?a=1&b=2")["b"], "2");
    }

    #[test]
    fn page_has_no_inline_script() {
        let index = String::from_utf8_lossy(ASSETS[0].2);
        assert!(!index.contains("<script>"), "CSP forbids inline scripts");
        assert!(index.contains(r#"src="/app.js""#), "{index}");
        assert!(index.contains(r#"href="/index.css""#), "{index}");
    }
}
