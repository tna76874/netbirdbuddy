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

/// lego waits for a TXT record (provider manual): the page shows it, a person says go on
struct CertWait {
    records: Vec<crate::cert::TxtRecord>,
    waiting: Option<crate::cert::TxtRecord>,
    go: std::sync::mpsc::Sender<bool>,
}

fn dns_report(cfg: &crate::config::PeerConfig, txt: Option<&str>) -> serde_json::Value {
    let r = crate::dns::check(&crate::dns::CheckInput {
        fqdn: &cfg.fqdn(),
        dns_domain: &cfg.hub.dns_domain,
        provider: &cfg.acme.provider,
        delegate: cfg.acme.delegate.as_deref(),
        txt,
        authoritative: true,
    });
    let level = |l: crate::dns::Level| match l {
        crate::dns::Level::Ok => "ok",
        crate::dns::Level::Info => "info",
        crate::dns::Level::Warn => "warn",
        crate::dns::Level::Fail => "fail",
    };
    serde_json::json!({
        "findings": r.findings.iter().map(|f| serde_json::json!({"level": level(f.level), "text": f.text})).collect::<Vec<_>>(),
        "ok": !r.findings.iter().any(|f| f.level == crate::dns::Level::Fail),
        "suggest_delegate": r.suggest_delegate,
    })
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
    /// a certificate job of provider manual waiting for a person (per peer)
    cert_waits: Mutex<BTreeMap<String, CertWait>>,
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
                .map(|(k, v)| (k.to_string(), pct_decode(v)))
                .collect()
        })
        .unwrap_or_default()
}

/// %XX and + of a query value (encodeURIComponent)
fn pct_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = |c: u8| (c as char).to_digit(16);
                match (hex(b[i + 1]), hex(b[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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
            ("GET", ["api", "peers", name, "updates"]) => {
                let (e, cfg) = registry::open(name)?;
                Ok(json(
                    200,
                    &serde_json::json!({
                        "mode": cfg.updates.mode,
                        "level": cfg.updates.level,
                        "components": crate::imgupdate::components(&cfg),
                        "state": crate::imgupdate::load_state(&e.dir),
                    }),
                ))
            }
            ("GET", ["api", "peers", name, "access"]) => {
                let (e, cfg) = registry::open(name)?;
                let q = query(&url);
                let page = crate::crowdsec::explore(
                    self.rt,
                    &e.dir,
                    &cfg,
                    &crate::crowdsec::Query::from_map(&q),
                )?;
                Ok(json(200, &page))
            }
            ("GET", ["api", "peers", name, "security"]) => {
                let (e, cfg) = registry::open(name)?;
                let mut st = crate::crowdsec::status(self.rt, &e.dir, &cfg, 5000);
                // the page shows the password of the local web UI (this machine only)
                let pass = crate::crowdsec::ui_password(&e.dir).unwrap_or_default();
                let mut v = serde_json::to_value(&mut st)?;
                v["ui_password"] = serde_json::Value::String(pass);
                v["mode"] = serde_json::to_value(cfg.client_mode())?;
                v["keep_days"] = cfg.logging.keep_days.into();
                v["max_mb"] = cfg.logging.max_mb.into();
                Ok(json(200, &v))
            }
            ("GET", ["api", "peers", name, "gate"]) => {
                let (e, cfg) = registry::open(name)?;
                Ok(json(200, &crate::gate::status(Some(self.rt), &e.dir, &cfg)))
            }
            // links right away (to copy in the dialog), not as a job
            ("POST", ["api", "peers", name, "gate", kind @ ("invite" | "link")]) => {
                let (e, cfg) = registry::open(name)?;
                if !cfg.gate.on(cfg.profile) {
                    bail!("the login layer is off");
                }
                let mut body = String::new();
                r.as_reader().take(MAX_BODY).read_to_string(&mut body)?;
                let args: BTreeMap<String, String> = if body.trim().is_empty() {
                    BTreeMap::new()
                } else {
                    serde_json::from_str(&body).context("body: JSON object of strings")?
                };
                let api = crate::gate::Api::new(self.rt, &e.dir, &cfg)?;
                let (url, note) = if *kind == "invite" {
                    if cfg.gate.registration == crate::gate::Registration::Closed {
                        bail!("registration is closed: set it to invite first");
                    }
                    let uses: u32 = args.get("uses").map_or(Ok(1), |v| v.parse())?;
                    let hours: u32 = args.get("hours").map_or(Ok(72), |v| v.parse())?;
                    if !(1..=100).contains(&uses) || !(1..=720).contains(&hours) {
                        bail!("uses 1 to 100, hours 1 to 720");
                    }
                    let n = if uses == 1 {
                        "one person".to_string()
                    } else {
                        format!("{uses} people")
                    };
                    (
                        api.invite(uses, hours)?,
                        format!("Sign-up link for {n}, valid {hours} hours"),
                    )
                } else {
                    let user = args.get("user").context("user")?;
                    let u = api.find(user)?;
                    (
                        api.login_link(&u, 24)?,
                        format!(
                            "One-time login for {user}, valid 24 hours: then add a new passkey"
                        ),
                    )
                };
                Ok(json(200, &serde_json::json!({ "url": url, "note": note })))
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
            ("GET", ["api", "peers", name, "settings"]) => {
                let (_, cfg) = registry::open(name)?;
                Ok(json(200, &crate::settings::view(&cfg)))
            }
            ("POST", ["api", "peers", name, "settings", step]) => {
                let (e, cfg) = registry::open(name)?;
                let mut body = String::new();
                r.as_reader().take(MAX_BODY).read_to_string(&mut body)?;
                let s: crate::settings::Settings =
                    serde_json::from_str(&body).context("body: the settings")?;
                match *step {
                    "preview" => Ok(json(200, &crate::settings::preview(&e.dir, &cfg, &s))),
                    "apply" => {
                        // checked before the job starts: a wrong value never reaches peer.yml
                        crate::settings::merged(&cfg, &s)?;
                        let (rt, dir) = (self.rt, e.dir.clone());
                        let id = self.job_start(
                            name,
                            &format!("settings of {name}"),
                            Box::new(move |out| crate::settings::apply(rt, &dir, &s, out)),
                        )?;
                        Ok(json(202, &serde_json::json!({ "job": id })))
                    }
                    _ => Ok(error(404, "not found")),
                }
            }
            ("GET", ["api", "peers", name, "cert"]) => {
                let (e, cfg) = registry::open(name)?;
                let env = e
                    .dir
                    .join(crate::config::STATE_DIR)
                    .join(crate::overlay::ACME_ENV);
                let keys: Vec<String> = crate::dns::provider(&cfg.acme.provider)
                    .map(|p| p.env.iter().map(|s| s.to_string()).collect())
                    .unwrap_or_else(|| crate::envfile::keys(&env).unwrap_or_default());
                let creds: Vec<serde_json::Value> = keys
                    .iter()
                    .map(|k| {
                        let set = crate::envfile::get(&env, k).is_some_and(|v| !v.is_empty());
                        serde_json::json!({ "key": k, "set": set, "secret": crate::settings::is_secret(k) })
                    })
                    .collect();
                let waits = self.cert_waits.lock().unwrap();
                let wait = waits
                    .get(*name)
                    .map(|w| serde_json::json!({ "records": w.records, "waiting": w.waiting }));
                Ok(json(
                    200,
                    &serde_json::json!({
                        "info": crate::cert::info(&e.dir, &cfg),
                        "fqdn": cfg.fqdn(),
                        "dns_domain": cfg.hub.dns_domain,
                        "provider": cfg.acme.provider,
                        "provider_title": crate::dns::provider(&cfg.acme.provider).map(|p| p.title).unwrap_or(""),
                        "manual": cfg.acme.provider == "manual",
                        "delegate": cfg.acme.delegate,
                        "email": cfg.acme.email,
                        "credentials": creds,
                        "wait": wait,
                    }),
                ))
            }
            ("GET", ["api", "peers", name, "dnscheck"]) => {
                let (_, cfg) = registry::open(name)?;
                let q = query(&url);
                let txt = q.get("txt").filter(|t| !t.is_empty()).cloned();
                Ok(json(200, &dns_report(&cfg, txt.as_deref())))
            }
            ("POST", ["api", "peers", name, "dns", "fix"]) => {
                // take over the CNAME found in DNS (dns check --fix)
                let (e, mut cfg) = registry::open(name)?;
                let r = crate::dns::check(&crate::dns::CheckInput {
                    fqdn: &cfg.fqdn(),
                    dns_domain: &cfg.hub.dns_domain,
                    provider: &cfg.acme.provider,
                    delegate: cfg.acme.delegate.as_deref(),
                    txt: None,
                    authoritative: true,
                });
                let Some(target) = r.suggest_delegate else {
                    return Ok(error(409, "no other CNAME found in DNS"));
                };
                cfg.acme.delegate = Some(target.clone());
                crate::config::save(&e.dir, &cfg)?;
                let req = e.dir.join(format!("{}.peer-request.yml", cfg.name));
                crate::fsutil::write_atomic(&req, crate::export::render(&cfg)?.as_bytes(), None)?;
                Ok(json(
                    200,
                    &serde_json::json!({ "delegate": target, "peer_request": req.display().to_string() }),
                ))
            }
            ("POST", ["api", "peers", name, "dns", "credentials"]) => {
                let (e, cfg) = registry::open(name)?;
                let mut body = String::new();
                r.as_reader().take(MAX_BODY).read_to_string(&mut body)?;
                let given: BTreeMap<String, String> =
                    serde_json::from_str(&body).context("body: JSON object of strings")?;
                let allowed: Vec<String> = match crate::dns::provider(&cfg.acme.provider) {
                    Some(p) => p.env.iter().map(|s| s.to_string()).collect(),
                    None if cfg.acme.provider == "manual" => {
                        bail!("provider manual needs no credentials")
                    }
                    // another lego provider: its variables, upper case
                    None => given.keys().cloned().collect(),
                };
                let mut pairs = vec![];
                for (k, v) in &given {
                    if !allowed.contains(k)
                        || k.is_empty()
                        || !k
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    {
                        bail!("{k}: not a variable of the provider {}", cfg.acme.provider);
                    }
                    let v = v.trim();
                    if v.is_empty() {
                        continue; // empty: keep what is stored
                    }
                    if v.contains(['\n', '\r']) || v.len() > 4096 {
                        bail!("{k}: one line, at most 4096 characters");
                    }
                    pairs.push((k.as_str(), v));
                }
                let path = e
                    .dir
                    .join(crate::config::STATE_DIR)
                    .join(crate::overlay::ACME_ENV);
                crate::envfile::set(&path, &pairs, 0o600)?;
                Ok(json(200, &serde_json::json!({ "stored": pairs.len() })))
            }
            ("POST", ["api", "peers", name, "cert", "continue"]) => {
                let mut body = String::new();
                r.as_reader().take(MAX_BODY).read_to_string(&mut body)?;
                let args: BTreeMap<String, String> =
                    serde_json::from_str(&body).context("body: {\"go\": \"yes\"|\"no\"}")?;
                let go = args.get("go").is_some_and(|v| v == "yes");
                let waits = self.cert_waits.lock().unwrap();
                let Some(w) = waits.get(*name).filter(|w| w.waiting.is_some()) else {
                    return Ok(error(409, "the certificate job is not waiting"));
                };
                let _ = w.go.send(go);
                Ok(json(200, &serde_json::json!({ "go": go })))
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

    /// once a day per peer, as one job: renew the certificate when less than 30 days are left
    /// (providers with an API; `manual` needs a person: the Certificate page), then the
    /// automatic updates (updates.mode auto)
    fn auto_updates(self: &Arc<Self>) {
        let Ok(reg) = registry::load() else { return };
        for e in reg.peers.iter().filter(|e| !e.stopped) {
            let Ok(cfg) = crate::config::load(&e.dir) else {
                continue;
            };
            let update = cfg.updates.mode == crate::imgupdate::Mode::Auto;
            let i = crate::cert::info(&e.dir, &cfg);
            let renew = cfg.acme.provider != "manual"
                && i.exists
                && (i.missing_names || (0..30).contains(&i.days_left));
            if !update && !renew {
                continue;
            }
            let (rt, dir) = (self.rt, e.dir.clone());
            let _ = self.job_start(
                &e.name,
                &format!("daily maintenance {}", e.name),
                Box::new(move |out| {
                    let mut failed = None;
                    if renew {
                        out("the certificate is due: renewing");
                        if let Err(err) =
                            crate::cert::obtain_piped(&dir, &cfg, rt, false, out, &|_| false)
                        {
                            out(&format!("certificate: {err:#}"));
                            failed = Some(err);
                        }
                    }
                    if update {
                        crate::imgupdate::auto(rt, &dir, out)?;
                    }
                    failed.map_or(Ok(()), Err)
                }),
            );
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
            "update-check" => Box::new(move |out| {
                for o in crate::imgupdate::check(&dir, &cfg, out)? {
                    let next = o.patch.or(o.minor).or(o.major);
                    out(&format!(
                        "{}: {} {}",
                        o.key,
                        o.current,
                        next.map(|n| format!("-> {n}"))
                            .unwrap_or("up to date".into())
                    ));
                }
                Ok(())
            }),
            "update" => {
                let level: crate::imgupdate::Level = args
                    .get("level")
                    .map(|l| l.as_str())
                    .unwrap_or("patch")
                    .parse()
                    .map_err(anyhow::Error::msg)?;
                let backup = cfg.updates.backup;
                Box::new(move |out| {
                    let offers = crate::imgupdate::check(&dir, &cfg, out)?;
                    let changes = crate::imgupdate::plan(&offers, level, false);
                    crate::imgupdate::apply(
                        rt,
                        &dir,
                        &changes,
                        &crate::imgupdate::Options {
                            backup,
                            auto: false,
                        },
                        out,
                    )
                    .map(|_| ())
                })
            }
            "gate-on" | "gate-off" => {
                let on = action == "gate-on";
                Box::new(move |out| {
                    for n in crate::gate::set_enabled(rt, &dir, on)? {
                        out(&n);
                    }
                    Ok(())
                })
            }
            "gate-registration" => {
                let r: crate::gate::Registration = args
                    .get("mode")
                    .context("mode: open, invite or closed")?
                    .parse()
                    .map_err(anyhow::Error::msg)?;
                Box::new(move |out| {
                    crate::gate::set_registration(rt, &dir, r)?;
                    out(&format!("registration: {r}"));
                    Ok(())
                })
            }
            "gate-keys" => {
                let k: crate::gate::Keys = args
                    .get("kind")
                    .context("kind: device, any or security-key")?
                    .parse()
                    .map_err(anyhow::Error::msg)?;
                Box::new(move |out| {
                    crate::gate::set_keys(rt, &dir, k)?;
                    out(&format!("new registrations: {k} passkeys"));
                    Ok(())
                })
            }
            "cert" => {
                let force = args.get("force").is_some_and(|v| v == "yes");
                let app = Arc::clone(self);
                let peer2 = peer.clone();
                // the entry is made by the job itself: a refused second start (the peer is
                // busy) must not replace the channel of the job that waits
                Box::new(move |out| {
                    let (tx, rx) = std::sync::mpsc::channel::<bool>();
                    app.cert_waits.lock().unwrap().insert(
                        peer2.clone(),
                        CertWait {
                            records: vec![],
                            waiting: None,
                            go: tx,
                        },
                    );
                    let confirm = |t: &crate::cert::TxtRecord| -> bool {
                        if let Some(w) = app.cert_waits.lock().unwrap().get_mut(&peer2) {
                            w.records.push(t.clone());
                            w.waiting = Some(t.clone());
                        }
                        // a person has half an hour to create the record
                        let go = rx
                            .recv_timeout(std::time::Duration::from_secs(1800))
                            .unwrap_or(false);
                        if let Some(w) = app.cert_waits.lock().unwrap().get_mut(&peer2) {
                            w.waiting = None;
                        }
                        go
                    };
                    let res = crate::cert::obtain_piped(&dir, &cfg, rt, force, out, &confirm);
                    app.cert_waits.lock().unwrap().remove(&peer2);
                    res
                })
            }
            "crowdsec-on" | "crowdsec-off" => {
                let on = action == "crowdsec-on";
                Box::new(move |out| {
                    for n in crate::crowdsec::set_enabled(rt, &dir, on)? {
                        out(&n);
                    }
                    Ok(())
                })
            }
            "crowdsec-unban" => {
                let ip = args.get("ip").cloned().context("ip")?;
                Box::new(move |out| {
                    crate::crowdsec::unban(rt, &dir, &cfg, &ip)?;
                    out(&format!("{ip} is no longer banned"));
                    Ok(())
                })
            }
            "crowdsec-ban" => {
                let ip = args.get("ip").cloned().context("ip")?;
                let hours: u32 = args.get("hours").map_or(Ok(24), |v| v.parse())?;
                Box::new(move |out| {
                    crate::crowdsec::ban(rt, &dir, &cfg, &ip, hours)?;
                    out(&format!("{ip} banned for {hours} h"));
                    Ok(())
                })
            }
            "crowdsec-ban-hours" => {
                let hours: u32 = args.get("hours").context("hours")?.parse()?;
                Box::new(move |out| {
                    crate::crowdsec::set_ban_hours(rt, &dir, hours)?;
                    out(&format!("automatic bans now last {hours} h"));
                    Ok(())
                })
            }
            "log-rotate" => Box::new(move |out| {
                let o = crate::crowdsec::rotate(rt, &dir, &cfg, true)?;
                out(if o.is_empty() {
                    "nothing to rotate"
                } else {
                    &o
                });
                Ok(())
            }),
            "gate-rm" => {
                let user = args.get("user").cloned().context("user")?;
                if args.get("confirm") != Some(&user) {
                    bail!("remove: confirm with the user name");
                }
                Box::new(move |out| {
                    crate::gate::remove_user(rt, &dir, &cfg, &user)?;
                    out(&format!("removed {user}; all gate sessions ended"));
                    Ok(())
                })
            }
            "gate-invite" => {
                if cfg.gate.registration == crate::gate::Registration::Closed {
                    bail!("registration is closed: set it to invite first");
                }
                let uses: u32 = args.get("uses").map_or(Ok(1), |v| v.parse())?;
                let hours: u32 = args.get("hours").map_or(Ok(72), |v| v.parse())?;
                if !(1..=100).contains(&uses) || !(1..=720).contains(&hours) {
                    bail!("uses 1 to 100, hours 1 to 720");
                }
                Box::new(move |out| {
                    let l = crate::gate::Api::new(rt, &dir, &cfg)?.invite(uses, hours)?;
                    out(&format!("sign-up link ({uses}x, {hours} h): {l}"));
                    Ok(())
                })
            }
            "gate-repair" => Box::new(move |out| {
                crate::gate::after_up(rt, &dir, &cfg)?;
                out("login layer set up again (OIDC client in Pocket ID)");
                Ok(())
            }),
            "gate-link" => {
                let user = args.get("user").cloned().context("user")?;
                Box::new(move |out| {
                    let api = crate::gate::Api::new(rt, &dir, &cfg)?;
                    let u = api.find(&user)?;
                    let l = api.login_link(&u, 24)?;
                    out(&format!(
                        "one-time login for {user} (24 h, then add a passkey): {l}"
                    ));
                    Ok(())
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
        cert_waits: Mutex::new(BTreeMap::new()),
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
    // log rotation: hourly (daily rotation, or earlier above logging.max_mb)
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
        let Ok(reg) = registry::load() else { continue };
        for e in reg.peers.iter().filter(|e| !e.stopped) {
            if let Ok(cfg) = crate::config::load(&e.dir) {
                if cfg.logging.access {
                    if let Err(err) = crate::crowdsec::rotate(rt, &e.dir, &cfg, false) {
                        eprintln!("log rotation {}: {err:#}", e.name);
                    }
                }
            }
        }
    });
    // certificate renewal and automatic updates: 15 minutes after the start, then daily; each
    // run is a job, so it shows under Actions
    {
        let app = Arc::clone(&app);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(15 * 60));
            loop {
                app.auto_updates();
                std::thread::sleep(std::time::Duration::from_secs(24 * 3600));
            }
        });
    }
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
        assert_eq!(
            query("/x?q=%2Fwp-login.php%3Fa&s=a+b")["q"],
            "/wp-login.php?a"
        );
        assert_eq!(query("/x?s=a+b&t=%")["s"], "a b");
        assert_eq!(query("/x?t=50%")["t"], "50%");
    }

    #[test]
    fn page_has_no_inline_script() {
        let index = String::from_utf8_lossy(ASSETS[0].2);
        assert!(!index.contains("<script>"), "CSP forbids inline scripts");
        assert!(index.contains(r#"src="/app.js""#), "{index}");
        assert!(index.contains(r#"href="/index.css""#), "{index}");
    }
}
