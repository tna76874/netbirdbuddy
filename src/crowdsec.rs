//! CrowdSec and the request log of a peer (`crowdsec:` and `logging:` in peer.yml).
//!
//!   logging     Traefik writes every request it gets as one JSON line to
//!               /var/log/netbirdbuddy/access.log (volume <name>-logs); the watch service adds
//!               devices.log: which NetBird address belongs to which device, with its public
//!               address:port when the connection is direct (P2P) or the relay it uses.
//!               Rotation (`netbirdbuddy access --rotate`, the dashboard service hourly): daily
//!               or above max_mb, renamed + Traefik reopens (USR1), gzip, deleted after
//!               keep_days.
//!   crowdsec    <name>-crowdsec reads access.log (collection crowdsecurity/traefik:
//!               scanners, brute force, known CVE probes) and decides bans; Traefik asks it
//!               for every request (bouncer plugin, stream mode: a local copy, refreshed
//!               every 15 s). No online API: nothing leaves the peer, no community block list
//!               (the addresses here are NetBird addresses anyway).
//!               <name>-crowdsec-ui: crowdsec-web-ui (alerts, decisions, metrics) on
//!               127.0.0.1:<ui_port> of the host only; its admin is created by netbirdbuddy.
//!
//! CrowdSec bans per client address. NetBird in netstack mode hands every connection to
//! Traefik from 127.0.0.1 (a ban would lock out everyone), so a peer with CrowdSec runs the
//! kernel client: the real NetBird address of each device reaches Traefik.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use std::path::Path;

use crate::config::{PeerConfig, STATE_DIR};
use crate::runtime::Runtime;

pub const DEFAULT_CROWDSEC_IMAGE: &str = "docker.io/crowdsecurity/crowdsec:v1.8.3";
pub const DEFAULT_UI_IMAGE: &str = "ghcr.io/theduffman85/crowdsec-web-ui:2026.12.5";
pub const BOUNCER_PLUGIN: &str = "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin";
pub const DEFAULT_BOUNCER_VERSION: &str = "v1.8.4";
/// below the state dir: acquis.yaml, config.yaml.local, profiles.yaml, bouncer.key
pub const DIR: &str = "crowdsec";
pub const ENV: &str = "crowdsec.env";
pub const UI_PASS: &str = "ui-admin.pass";
pub const UI_USER: &str = "admin";
pub const LAPI_PORT: u16 = 8080;
pub const UI_PORT: u16 = 3000;
pub const LOG_DIR: &str = "/var/log/netbirdbuddy";
pub const BOUNCER_KEY_MOUNT: &str = "/etc/traefik/crowdsec-bouncer.key";
/// host ports for the web UIs of the peers on this machine
const UI_PORTS: std::ops::RangeInclusive<u16> = 39100..=39499;

fn yes() -> bool {
    true
}
fn d_keep() -> u32 {
    14
}
fn d_max() -> u32 {
    100
}
fn d_ban() -> u32 {
    4
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logging {
    /// every request as a JSON line (needed by CrowdSec)
    #[serde(default = "yes")]
    pub access: bool,
    /// rotated files are kept this many days (gzip)
    #[serde(default = "d_keep")]
    pub keep_days: u32,
    /// rotate earlier when a file grows beyond this
    #[serde(default = "d_max")]
    pub max_mb: u32,
}

impl Default for Logging {
    fn default() -> Self {
        Logging {
            access: true,
            keep_days: d_keep(),
            max_mb: d_max(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Crowdsec {
    /// off by default: only devices inside NetBird reach a peer, so the community block list
    /// and the internet's scanners do not matter; on for services many devices use
    #[serde(default)]
    pub enabled: bool,
    /// how long an address stays banned
    #[serde(default = "d_ban")]
    pub ban_hours: u32,
    /// host port of the web UI on 127.0.0.1 (0: chosen by netbirdbuddy apply)
    #[serde(default)]
    pub ui_port: u16,
}

impl Default for Crowdsec {
    fn default() -> Self {
        Crowdsec {
            enabled: false,
            ban_hours: d_ban(),
            ui_port: 0,
        }
    }
}

impl Crowdsec {
    pub fn validate(&self, logging: &Logging) -> Result<()> {
        if self.enabled && !logging.access {
            bail!("crowdsec needs logging.access: true (it reads the request log)");
        }
        if !(1..=720).contains(&self.ban_hours) {
            bail!("crowdsec.ban_hours: 1 to 720");
        }
        if self.ui_port != 0 && self.ui_port < 1024 {
            bail!("crowdsec.ui_port: 1024 or above (0: chosen by netbirdbuddy)");
        }
        Ok(())
    }
}

impl Logging {
    pub fn validate(&self) -> Result<()> {
        if !(1..=365).contains(&self.keep_days) {
            bail!("logging.keep_days: 1 to 365");
        }
        if !(1..=10_000).contains(&self.max_mb) {
            bail!("logging.max_mb: 1 to 10000");
        }
        Ok(())
    }
}

pub fn service(cfg: &PeerConfig) -> String {
    format!("{}-crowdsec", cfg.name)
}
pub fn ui_service(cfg: &PeerConfig) -> String {
    format!("{}-crowdsec-ui", cfg.name)
}
pub fn logs_volume(cfg: &PeerConfig) -> String {
    format!("{}-logs", cfg.name)
}
pub fn volumes(cfg: &PeerConfig) -> Vec<String> {
    let mut v = vec![];
    if cfg.logging.access {
        v.push(logs_volume(cfg));
    }
    if cfg.crowdsec.enabled {
        v.push(format!("{}-crowdsec-db", cfg.name));
        v.push(format!("{}-crowdsec-config", cfg.name));
        v.push(format!("{}-crowdsec-ui", cfg.name));
    }
    v
}
pub fn middleware_name(cfg: &PeerConfig) -> String {
    format!("{}-crowdsec", cfg.name)
}
pub fn ui_url(cfg: &PeerConfig) -> String {
    format!("http://127.0.0.1:{}/", cfg.crowdsec.ui_port)
}

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}
fn map(entries: Vec<(&str, Value)>) -> Value {
    let mut m = Mapping::new();
    for (k, v) in entries {
        m.insert(s(k), v);
    }
    Value::Mapping(m)
}
fn seq<I: IntoIterator<Item = String>>(items: I) -> Value {
    Value::Sequence(items.into_iter().map(Value::String).collect())
}

// --- Traefik --------------------------------------------------------------------------------

/// arguments for Traefik: the access log, the bouncer plugin
pub fn traefik_args(cfg: &PeerConfig) -> Vec<String> {
    let mut a = vec![];
    if cfg.logging.access {
        a.extend([
            "--accesslog=true".to_string(),
            format!("--accesslog.filepath={LOG_DIR}/access.log"),
            "--accesslog.format=json".into(),
            // written in batches of 64 lines (one write per batch, not per request)
            "--accesslog.bufferingsize=64".into(),
            "--accesslog.fields.defaultmode=keep".into(),
            // no cookies, no authorization: only what tells who and what
            "--accesslog.fields.headers.defaultmode=drop".into(),
            "--accesslog.fields.headers.names.User-Agent=keep".into(),
            "--accesslog.fields.headers.names.Referer=keep".into(),
            "--accesslog.fields.headers.names.Content-Type=keep".into(),
        ]);
    }
    if cfg.crowdsec.enabled {
        a.extend([
            format!("--experimental.plugins.crowdsec.modulename={BOUNCER_PLUGIN}"),
            format!(
                "--experimental.plugins.crowdsec.version={}",
                cfg.images.crowdsec_bouncer
            ),
        ]);
    }
    a
}

/// volumes for Traefik
pub fn traefik_volumes(cfg: &PeerConfig) -> Vec<String> {
    let mut v = vec![];
    if cfg.logging.access {
        v.push(format!("{}:{LOG_DIR}", logs_volume(cfg)));
    }
    if cfg.crowdsec.enabled {
        v.push(format!(
            "./{STATE_DIR}/{DIR}/bouncer.key:{BOUNCER_KEY_MOUNT}:ro"
        ));
    }
    v
}

/// the bouncer middleware (first of all middlewares: a banned address gets nothing else)
pub fn middleware(cfg: &PeerConfig) -> (String, Value) {
    (
        middleware_name(cfg),
        map(vec![(
            "plugin",
            map(vec![(
                "crowdsec",
                map(vec![
                    ("enabled", Value::Bool(true)),
                    ("crowdsecMode", s("stream")),
                    ("updateIntervalSeconds", Value::Number(15.into())),
                    ("crowdsecLapiScheme", s("http")),
                    ("crowdsecLapiHost", s(&format!("127.0.0.1:{LAPI_PORT}"))),
                    ("crowdsecLapiKeyFile", s(BOUNCER_KEY_MOUNT)),
                    // the client address is the NetBird address of the connection; headers
                    // from clients are never trusted
                    ("forwardedHeadersTrustedIPs", Value::Sequence(vec![])),
                ]),
            )]),
        )]),
    )
}

// --- services -------------------------------------------------------------------------------

pub fn services(cfg: &PeerConfig) -> Vec<(String, Value)> {
    let ns = format!("service:{}", cfg.ns_service());
    let env_file = seq([format!("{STATE_DIR}/{ENV}")]);
    let conf = |f: &str, to: &str| format!("./{STATE_DIR}/{DIR}/{f}:{to}:ro");
    let crowdsec = map(vec![
        ("image", s(&cfg.images.crowdsec)),
        ("network_mode", s(&ns)),
        ("restart", s("unless-stopped")),
        ("depends_on", seq([cfg.ns_service()])),
        ("env_file", env_file.clone()),
        (
            "environment",
            map(vec![
                (
                    "COLLECTIONS",
                    s("crowdsecurity/traefik crowdsecurity/http-cve"),
                ),
                // nothing leaves the peer; the community list knows no NetBird addresses
                ("DISABLE_ONLINE_API", s("true")),
                ("LOCAL_API_URL", s(&format!("http://127.0.0.1:{LAPI_PORT}"))),
                ("CUSTOM_HOSTNAME", s(&cfg.name)),
                ("USE_WAL", s("true")),
                ("TZ", s("UTC")),
            ]),
        ),
        (
            "volumes",
            seq([
                format!("{}-crowdsec-db:/var/lib/crowdsec/data", cfg.name),
                format!("{}-crowdsec-config:/etc/crowdsec", cfg.name),
                format!("{}:{LOG_DIR}:ro", logs_volume(cfg)),
                conf("acquis.yaml", "/etc/crowdsec/acquis.d/netbirdbuddy.yaml"),
                conf("config.yaml.local", "/etc/crowdsec/config.yaml.local"),
                conf("profiles.yaml", "/etc/crowdsec/profiles.yaml"),
            ]),
        ),
        ("security_opt", seq(["no-new-privileges:true".into()])),
        (
            "healthcheck",
            map(vec![
                (
                    "test",
                    seq(["CMD".into(), "cscli".into(), "lapi".into(), "status".into()]),
                ),
                ("interval", s("30s")),
                ("timeout", s("10s")),
                ("start_period", s("120s")),
                ("retries", Value::Number(3.into())),
            ]),
        ),
    ]);
    let ui = map(vec![
        ("image", s(&cfg.images.crowdsec_ui)),
        ("network_mode", s(&ns)),
        ("restart", s("unless-stopped")),
        ("depends_on", seq([service(cfg)])),
        ("env_file", env_file),
        (
            "environment",
            map(vec![
                (
                    "CONFIG_INSTANCE_LAPI_URL",
                    s(&format!("http://127.0.0.1:{LAPI_PORT}")),
                ),
                ("CONFIG_SERVER_PORT", s(&UI_PORT.to_string())),
                ("CONFIG_AUTH_ENABLED", s("true")),
                ("CONFIG_UPDATES_ENABLED", s("false")),
            ]),
        ),
        (
            "volumes",
            seq([format!("{}-crowdsec-ui:/app/data", cfg.name)]),
        ),
        ("security_opt", seq(["no-new-privileges:true".into()])),
    ]);
    vec![(service(cfg), crowdsec), (ui_service(cfg), ui)]
}

/// published port of the namespace holder: the web UI on the host's loopback only
pub fn ns_ports(cfg: &PeerConfig) -> Vec<String> {
    if cfg.crowdsec.enabled && cfg.crowdsec.ui_port != 0 {
        vec![format!("127.0.0.1:{}:{UI_PORT}", cfg.crowdsec.ui_port)]
    } else {
        vec![]
    }
}

// --- files ----------------------------------------------------------------------------------

pub fn acquis() -> String {
    format!(
        "# written by netbirdbuddy apply\nfilenames:\n  - {LOG_DIR}/access.log\nlabels:\n  type: traefik\n"
    )
}

pub fn config_local() -> String {
    format!(
        "# written by netbirdbuddy apply: everything on the loopback of the peer's namespace\n\
         api:\n  server:\n    listen_uri: 127.0.0.1:{LAPI_PORT}\n\
         prometheus:\n  listen_addr: 127.0.0.1\n  listen_port: 6060\n"
    )
}

pub fn profiles(cfg: &PeerConfig) -> String {
    format!(
        "# written by netbirdbuddy apply (crowdsec.ban_hours in peer.yml)\n\
         name: default_ip_remediation\n\
         filters:\n  - Alert.Remediation == true && Alert.GetScope() == \"Ip\"\n\
         decisions:\n  - type: ban\n    duration: {}h\n\
         on_success: break\n",
        cfg.crowdsec.ban_hours
    )
}

/// the files below .netbirdbuddy/crowdsec and the secrets (created once)
pub fn write_files(dir: &Path, cfg: &PeerConfig) -> Result<()> {
    if !cfg.crowdsec.enabled {
        return Ok(());
    }
    let state = dir.join(STATE_DIR);
    let d = state.join(DIR);
    std::fs::create_dir_all(&d)?;
    crate::fsutil::set_mode(&d, 0o700)?;
    crate::fsutil::write_atomic(&d.join("acquis.yaml"), acquis().as_bytes(), Some(0o644))?;
    crate::fsutil::write_atomic(
        &d.join("config.yaml.local"),
        config_local().as_bytes(),
        Some(0o644),
    )?;
    crate::fsutil::write_atomic(
        &d.join("profiles.yaml"),
        profiles(cfg).as_bytes(),
        Some(0o644),
    )?;
    let env = state.join(ENV);
    let key_file = d.join("bouncer.key");
    if !env.exists() || !key_file.exists() {
        let key = crate::templates::random_hex(24)?;
        let agent = crate::templates::random_hex(24)?;
        crate::fsutil::write_atomic(
            &env,
            format!(
                "# written once by netbirdbuddy apply: bouncer key of Traefik, login of the web UI at CrowdSec\n\
                 BOUNCER_KEY_traefik={key}\n\
                 AGENT_USERNAME=webui\nAGENT_PASSWORD={agent}\n\
                 CONFIG_INSTANCE_LAPI_AUTH_USERNAME=webui\nCONFIG_INSTANCE_LAPI_AUTH_PASSWORD={agent}\n"
            )
            .as_bytes(),
            Some(0o600),
        )?;
        crate::fsutil::write_atomic(&key_file, key.as_bytes(), Some(0o600))?;
    }
    let pass = d.join(UI_PASS);
    let ok = std::fs::read_to_string(&pass).is_ok_and(|p| ui_password_ok(p.trim()));
    if !ok {
        crate::fsutil::write_atomic(&pass, new_ui_password()?.as_bytes(), Some(0o600))?;
    }
    Ok(())
}

/// the web UI's rule: 8+ characters, lower and upper case letters, a digit
pub fn ui_password_ok(p: &str) -> bool {
    p.len() >= 8
        && p.chars().any(|c| c.is_ascii_lowercase())
        && p.chars().any(|c| c.is_ascii_uppercase())
        && p.chars().any(|c| c.is_ascii_digit())
}

fn new_ui_password() -> Result<String> {
    // 96 random bits; the prefix only satisfies the rule
    Ok(format!("Nb1-{}", crate::templates::random_hex(12)?))
}

/// a host port for the web UI: free, not taken by another registered peer
pub fn ensure_ui_port(dir: &Path, cfg: &PeerConfig) -> Result<Option<PeerConfig>> {
    if !cfg.crowdsec.enabled || cfg.crowdsec.ui_port != 0 {
        return Ok(None);
    }
    let mut taken = vec![];
    if let Ok(reg) = crate::registry::load() {
        for e in &reg.peers {
            if e.dir != dir {
                if let Ok(c) = crate::config::load(&e.dir) {
                    taken.push(c.crowdsec.ui_port);
                }
            }
        }
    }
    let port = UI_PORTS
        .clone()
        .find(|p| !taken.contains(p) && std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok())
        .context("no free port for the CrowdSec web UI (39100-39499)")?;
    let mut c = cfg.clone();
    c.crowdsec.ui_port = port;
    crate::config::save(dir, &c)?;
    Ok(Some(c))
}

// --- running peer ---------------------------------------------------------------------------

fn exec(rt: Runtime, dir: &Path, svc: &str, args: &[&str]) -> Result<String> {
    let mut a = vec!["exec", "-T", svc];
    a.extend(args);
    crate::control::compose(rt, dir, &a)
}

/// the web UI's first admin (only while it has none); the password stays in
/// .netbirdbuddy/crowdsec/ui-admin.pass
pub fn after_up(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<()> {
    if !cfg.crowdsec.enabled {
        return Ok(());
    }
    let pass = std::fs::read_to_string(dir.join(STATE_DIR).join(DIR).join(UI_PASS))
        .context("no password for the web UI: netbirdbuddy apply")?;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        match ui_call(rt, dir, cfg, "GET", "/api/auth/status", None) {
            Ok(r) if r.status == 200 => break r.body,
            _ if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_secs(3))
            }
            Ok(r) => bail!("CrowdSec web UI: {} {}", r.status, r.body),
            Err(e) => return Err(e),
        }
    };
    let needs_setup = ["setupRequired", "needsSetup", "setup_required"]
        .iter()
        .any(|k| status[k].as_bool() == Some(true));
    if needs_setup {
        let r = ui_call(
            rt,
            dir,
            cfg,
            "POST",
            "/api/auth/setup",
            Some(&json!({"username": UI_USER, "password": pass.trim()})),
        )?;
        if !(200..300).contains(&r.status) {
            bail!(
                "CrowdSec web UI: creating the admin failed: {} {}",
                r.status,
                r.body
            );
        }
    }
    Ok(())
}

fn ui_call(
    rt: Runtime,
    dir: &Path,
    cfg: &PeerConfig,
    method: &str,
    path: &str,
    body: Option<&Json>,
) -> Result<crate::gate::Response> {
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{UI_PORT}\r\nAccept: application/json\r\n\
         Origin: http://127.0.0.1:{UI_PORT}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    let raw = crate::gate::exec_http(rt, dir, &service(cfg), UI_PORT, req.as_bytes())?;
    crate::gate::parse_response(&raw)
}

#[derive(Debug, Clone, Serialize)]
pub struct Ban {
    pub id: i64,
    pub ip: String,
    pub device: String,
    pub reason: String,
    pub until: String,
    pub origin: String,
}

/// devices.log -> NetBird address -> (device, public endpoint or relay)
pub fn parse_devices(text: &str) -> BTreeMap<String, (String, String)> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        // <time> seen <ip> <device> <P2P|Relayed> <endpoint>
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 6 && f[1] == "seen" {
            m.insert(
                f[2].to_string(),
                (f[3].to_string(), format!("{} {}", f[4], f[5])),
            );
        }
    }
    m
}

pub fn devices(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> BTreeMap<String, (String, String)> {
    exec(
        rt,
        dir,
        &cfg.proxy_service(),
        &[
            "sh",
            "-c",
            &format!("tail -n 5000 {LOG_DIR}/devices.log 2>/dev/null; true"),
        ],
    )
    .map(|t| parse_devices(&t))
    .unwrap_or_default()
}

pub fn parse_bans(raw: &str, devs: &BTreeMap<String, (String, String)>) -> Vec<Ban> {
    let v: Json = serde_json::from_str(raw.trim()).unwrap_or(Json::Null);
    let mut out = vec![];
    for alert in v.as_array().into_iter().flatten() {
        for d in alert["decisions"].as_array().into_iter().flatten() {
            let ip = d["value"].as_str().unwrap_or("").to_string();
            out.push(Ban {
                id: d["id"].as_i64().unwrap_or(0),
                device: devs.get(&ip).map(|x| x.0.clone()).unwrap_or_default(),
                ip,
                reason: d["scenario"]
                    .as_str()
                    .or_else(|| alert["scenario"].as_str())
                    .unwrap_or("")
                    .to_string(),
                until: d["duration"].as_str().unwrap_or("").to_string(),
                origin: d["origin"].as_str().unwrap_or("").to_string(),
            });
        }
    }
    out
}

pub fn bans(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<Vec<Ban>> {
    let raw = exec(
        rt,
        dir,
        &service(cfg),
        &["cscli", "decisions", "list", "-o", "json"],
    )?;
    Ok(parse_bans(&raw, &devices(rt, dir, cfg)))
}

fn check_ip(ip: &str) -> Result<()> {
    let plain = ip.split_once('/').map(|x| x.0).unwrap_or(ip);
    if plain.parse::<std::net::IpAddr>().is_err() {
        bail!("{ip:?} is not an IP address");
    }
    Ok(())
}

pub fn unban(rt: Runtime, dir: &Path, cfg: &PeerConfig, ip: &str) -> Result<String> {
    check_ip(ip)?;
    exec(
        rt,
        dir,
        &service(cfg),
        &["cscli", "decisions", "delete", "--ip", ip],
    )
}

pub fn ban(rt: Runtime, dir: &Path, cfg: &PeerConfig, ip: &str, hours: u32) -> Result<String> {
    check_ip(ip)?;
    if !(1..=8760).contains(&hours) {
        bail!("hours: 1 to 8760");
    }
    exec(
        rt,
        dir,
        &service(cfg),
        &[
            "cscli",
            "decisions",
            "add",
            "--ip",
            ip,
            "--duration",
            &format!("{hours}h"),
            "--reason",
            "manual (netbirdbuddy)",
        ],
    )
}

// --- request log ----------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct Client {
    pub ip: String,
    pub device: String,
    pub endpoint: String,
    pub requests: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub requests: u64,
    pub from: String,
    pub to: String,
    /// "2xx" -> n
    pub status: BTreeMap<String, u64>,
    pub blocked: u64,
    pub clients: Vec<Client>,
    /// paths that answered 404 most often (scanners)
    pub not_found: Vec<(String, u64)>,
    pub log_bytes: u64,
    pub archives: u64,
}

pub fn summarize(lines: &str, devs: &BTreeMap<String, (String, String)>) -> Summary {
    let mut s = Summary::default();
    let mut clients: BTreeMap<String, Client> = BTreeMap::new();
    let mut nf: BTreeMap<String, u64> = BTreeMap::new();
    for l in lines.lines() {
        let Ok(v) = serde_json::from_str::<Json>(l) else {
            continue;
        };
        s.requests += 1;
        let t = v["StartUTC"].as_str().unwrap_or("").to_string();
        if s.from.is_empty() || t < s.from {
            s.from = t.clone();
        }
        if t > s.to {
            s.to = t;
        }
        let code = v["DownstreamStatus"].as_u64().unwrap_or(0);
        *s.status.entry(format!("{}xx", code / 100)).or_default() += 1;
        // the bouncer answers 403 without a backend
        if code == 403 && v["ServiceName"].is_null() {
            s.blocked += 1;
        }
        let ip = v["ClientHost"].as_str().unwrap_or("").to_string();
        let c = clients.entry(ip.clone()).or_insert_with(|| {
            let (device, endpoint) = devs.get(&ip).cloned().unwrap_or_default();
            Client {
                ip: ip.clone(),
                device,
                endpoint,
                ..Default::default()
            }
        });
        c.requests += 1;
        if code >= 400 {
            c.errors += 1;
        }
        if code == 404 {
            let p = v["RequestPath"].as_str().unwrap_or("");
            let p: String = p.split('?').next().unwrap_or("").chars().take(80).collect();
            *nf.entry(p).or_default() += 1;
        }
    }
    let mut cl: Vec<Client> = clients.into_values().collect();
    cl.sort_by_key(|a| std::cmp::Reverse(a.requests));
    cl.truncate(15);
    s.clients = cl;
    let mut nf: Vec<(String, u64)> = nf.into_iter().collect();
    nf.sort_by_key(|a| std::cmp::Reverse(a.1));
    nf.truncate(10);
    s.not_found = nf;
    s
}

/// the last `lines` requests, with the size of the log directory
pub fn summary(rt: Runtime, dir: &Path, cfg: &PeerConfig, lines: u32) -> Result<Summary> {
    if !cfg.logging.access {
        bail!("no request log (logging.access: false)");
    }
    let text = exec(
        rt,
        dir,
        &cfg.proxy_service(),
        &[
            "sh",
            "-c",
            &format!("tail -n {lines} {LOG_DIR}/access.log 2>/dev/null; true"),
        ],
    )?;
    let mut s = summarize(&text, &devices(rt, dir, cfg));
    if let Ok(du) = exec(
        rt,
        dir,
        &cfg.proxy_service(),
        &[
            "sh",
            "-c",
            &format!("cd {LOG_DIR} && du -sk . | cut -f1 && ls | grep -c '\\.gz$'; true"),
        ],
    ) {
        let mut it = du.lines();
        s.log_bytes = it
            .next()
            .and_then(|x| x.trim().parse::<u64>().ok())
            .unwrap_or(0)
            * 1024;
        s.archives = it.next().and_then(|x| x.trim().parse().ok()).unwrap_or(0);
    }
    Ok(s)
}

// --- exploring the request log (dashboard: Requests) --------------------------------------

/// one request of the log, as the dashboard shows it
#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub time: String,
    pub ip: String,
    pub device: String,
    pub endpoint: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u64,
    pub ms: f64,
    pub bytes: u64,
    pub agent: String,
    pub router: String,
    /// answered by the CrowdSec bouncer (403 without a service)
    pub blocked: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Query {
    /// access.log or one of its rotated files (access.log.<time>[.gz])
    pub file: String,
    /// how many of the newest lines of that file are searched
    pub lines: u32,
    /// NetBird address or part of a device name
    pub who: String,
    /// 2xx..5xx, blocked, or a code (404)
    pub status: String,
    /// part of the path or host
    pub text: String,
    pub method: String,
    /// most entries returned (newest first)
    pub limit: usize,
}

impl Query {
    pub fn from_map(m: &BTreeMap<String, String>) -> Query {
        let g = |k: &str| m.get(k).cloned().unwrap_or_default();
        Query {
            file: g("file"),
            lines: m.get("lines").and_then(|v| v.parse().ok()).unwrap_or(5000),
            who: g("who"),
            status: g("status"),
            text: g("q"),
            method: g("method"),
            limit: m.get("limit").and_then(|v| v.parse().ok()).unwrap_or(500),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LogFile {
    pub name: String,
    pub bytes: u64,
    /// last change (unix seconds)
    pub modified: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceRow {
    pub ip: String,
    pub device: String,
    /// "P2P 203.0.113.7:41641" or "Relayed relay:…"
    pub endpoint: String,
    /// seen (connected) or gone
    pub state: String,
    pub since: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Page {
    pub file: String,
    pub files: Vec<LogFile>,
    /// lines read, lines that matched (entries holds at most `limit` of them)
    pub scanned: u64,
    pub matched: u64,
    pub entries: Vec<Entry>,
    pub devices: Vec<DeviceRow>,
}

/// only names netbirdbuddy writes: access.log, devices.log and their rotated files
pub fn check_log_name(n: &str) -> Result<()> {
    let ok = (n.starts_with("access.log") || n.starts_with("devices.log"))
        && !n.contains("..")
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '.');
    if !ok {
        bail!("{n:?}: not a log file of the peer");
    }
    Ok(())
}

pub fn parse_files(raw: &str) -> Vec<LogFile> {
    let mut v: Vec<LogFile> = raw
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let name = f.next()?.to_string();
            check_log_name(&name).ok()?;
            Some(LogFile {
                name,
                bytes: f.next()?.parse().ok()?,
                modified: f.next()?.parse().ok()?,
            })
        })
        .collect();
    v.sort_by_key(|f| std::cmp::Reverse(f.modified));
    v
}

/// the newest state of every device in devices.log
pub fn device_rows(text: &str) -> Vec<DeviceRow> {
    let mut m: BTreeMap<String, DeviceRow> = BTreeMap::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 6 && (f[1] == "seen" || f[1] == "gone") {
            // a changed endpoint writes "gone old" and "seen new" at the same time: keep seen
            if f[1] == "gone"
                && m.get(f[2]).is_some_and(|r| {
                    r.state == "seen"
                        && r.since == f[0]
                        && r.endpoint != format!("{} {}", f[4], f[5])
                })
            {
                continue;
            }
            m.insert(
                f[2].to_string(),
                DeviceRow {
                    ip: f[2].into(),
                    device: f[3].into(),
                    endpoint: format!("{} {}", f[4], f[5]),
                    state: f[1].into(),
                    since: f[0].into(),
                },
            );
        }
    }
    let mut v: Vec<DeviceRow> = m.into_values().collect();
    v.sort_by(|a, b| a.state.cmp(&b.state).reverse().then(b.since.cmp(&a.since)));
    v
}

fn status_matches(code: u64, blocked: bool, want: &str) -> bool {
    match want {
        "" => true,
        "blocked" => blocked,
        w if w.len() == 3 && w.ends_with("xx") => {
            w[..1].parse::<u64>().is_ok_and(|c| code / 100 == c)
        }
        w => w.parse::<u64>().is_ok_and(|c| c == code),
    }
}

pub fn filter(
    lines: &str,
    devs: &BTreeMap<String, (String, String)>,
    q: &Query,
) -> (u64, u64, Vec<Entry>) {
    let who = q.who.to_lowercase();
    let text = q.text.to_lowercase();
    let method = q.method.to_uppercase();
    let limit = q.limit.clamp(1, 5000);
    let (mut scanned, mut matched) = (0u64, 0u64);
    let mut out = vec![];
    for l in lines.lines().rev() {
        let Ok(v) = serde_json::from_str::<Json>(l) else {
            continue;
        };
        scanned += 1;
        let st = |k: &str| v[k].as_str().unwrap_or("").to_string();
        let ip = st("ClientHost");
        let (device, endpoint) = devs.get(&ip).cloned().unwrap_or_default();
        let status = v["DownstreamStatus"].as_u64().unwrap_or(0);
        let blocked = status == 403 && v["ServiceName"].is_null();
        let path = st("RequestPath");
        let host = st("RequestHost");
        if !who.is_empty() && !ip.contains(&who) && !device.to_lowercase().contains(&who) {
            continue;
        }
        if !status_matches(status, blocked, &q.status) {
            continue;
        }
        if !text.is_empty()
            && !path.to_lowercase().contains(&text)
            && !host.to_lowercase().contains(&text)
        {
            continue;
        }
        let m = st("RequestMethod");
        if !method.is_empty() && m != method {
            continue;
        }
        matched += 1;
        if out.len() < limit {
            out.push(Entry {
                time: st("StartUTC"),
                ip,
                device,
                endpoint,
                method: m,
                host,
                path: path.chars().take(500).collect(),
                status,
                ms: v["Duration"].as_f64().unwrap_or(0.0) / 1_000_000.0,
                bytes: v["DownstreamContentSize"].as_u64().unwrap_or(0),
                agent: st("request_User-Agent").chars().take(200).collect(),
                router: st("RouterName"),
                blocked,
            });
        }
    }
    (scanned, matched, out)
}

/// read and filter one log file of the peer (inside its proxy container)
pub fn explore(rt: Runtime, dir: &Path, cfg: &PeerConfig, q: &Query) -> Result<Page> {
    if !cfg.logging.access {
        bail!("no request log (logging.access: false in peer.yml)");
    }
    let file = if q.file.is_empty() {
        "access.log".to_string()
    } else {
        q.file.clone()
    };
    check_log_name(&file)?;
    if !file.starts_with("access.log") {
        bail!("{file}: choose a request log (access.log…)");
    }
    let lines = q.lines.clamp(100, 200_000);
    let proxy = cfg.proxy_service();
    let files = exec(
        rt,
        dir,
        &proxy,
        &["sh", "-c", &format!("cd {LOG_DIR} 2>/dev/null && stat -c '%n %s %Y' access.log* devices.log* 2>/dev/null; true")],
    )
    .map(|t| parse_files(&t))
    .unwrap_or_default();
    // the name is checked above: only letters, digits and dots
    let read = if file.ends_with(".gz") {
        format!("cd {LOG_DIR} && zcat {file} | tail -n {lines}")
    } else {
        format!("cd {LOG_DIR} && tail -n {lines} {file} 2>/dev/null; true")
    };
    let text = exec(rt, dir, &proxy, &["sh", "-c", &read])?;
    let dev_text = exec(
        rt,
        dir,
        &proxy,
        &[
            "sh",
            "-c",
            &format!("tail -n 20000 {LOG_DIR}/devices.log 2>/dev/null; true"),
        ],
    )
    .unwrap_or_default();
    let devs = parse_devices(&dev_text);
    let (scanned, matched, entries) = filter(&text, &devs, q);
    Ok(Page {
        file,
        files,
        scanned,
        matched,
        entries,
        devices: device_rows(&dev_text),
    })
}

const ROTATE_STATE: &str = "logrotate.json";

/// rotate: daily (or when `force`) and whenever a file is above max_mb; returns what it did
pub fn rotate(rt: Runtime, dir: &Path, cfg: &PeerConfig, force: bool) -> Result<String> {
    if !cfg.logging.access {
        return Ok("no request log".into());
    }
    let state_file = dir.join(STATE_DIR).join(ROTATE_STATE);
    let last: i64 = std::fs::read_to_string(&state_file)
        .ok()
        .and_then(|s| serde_json::from_str::<Json>(&s).ok())
        .and_then(|v| v["last"].as_i64())
        .unwrap_or(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let daily = force || now - last >= 23 * 3600;
    let max = u64::from(cfg.logging.max_mb) * 1024 * 1024;
    // 1. rename (Traefik keeps writing into the renamed file until it reopens)
    let script = format!(
        "cd {LOG_DIR} || exit 0; ts=$(date -u +%Y%m%dT%H%M%SZ); \
         for f in access.log devices.log; do [ -s \"$f\" ] || continue; \
         sz=$(wc -c <\"$f\"); if [ {} = 1 ] || [ \"$sz\" -gt {max} ]; then \
         mv \"$f\" \"$f.$ts\" && echo \"$f\"; fi; done",
        if daily { 1 } else { 0 }
    );
    let rotated = exec(rt, dir, &cfg.proxy_service(), &["sh", "-c", &script])?;
    let mut out = vec![];
    if rotated.lines().any(|l| l.trim() == "access.log") {
        // 2. Traefik reopens its log (USR1)
        crate::control::compose(rt, dir, &["kill", "-s", "USR1", &cfg.proxy_service()])?;
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    for l in rotated.lines().filter(|l| !l.trim().is_empty()) {
        out.push(format!("rotated {}", l.trim()));
    }
    // 3. compress, 4. delete old ones
    let script = format!(
        "cd {LOG_DIR} || exit 0; for f in access.log.* devices.log.*; do \
         case \"$f\" in *.gz|*'*') ;; *) gzip -9 \"$f\" && echo \"compressed $f\";; esac; done; \
         find . -name '*.gz' -mtime +{} -print -delete | sed 's/^/deleted /'",
        cfg.logging.keep_days
    );
    let done = exec(rt, dir, &cfg.proxy_service(), &["sh", "-c", &script])?;
    out.extend(done.lines().map(String::from).filter(|l| !l.is_empty()));
    if daily {
        crate::fsutil::write_atomic(
            &state_file,
            json!({ "last": now }).to_string().as_bytes(),
            None,
        )?;
    }
    Ok(out.join("\n"))
}

// --- status ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub logging: bool,
    pub ui_url: String,
    pub ui_user: String,
    pub ban_hours: u32,
    pub bans: Option<Vec<Ban>>,
    pub summary: Option<Summary>,
    pub error: String,
}

pub fn status(rt: Runtime, dir: &Path, cfg: &PeerConfig, lines: u32) -> Status {
    let mut st = Status {
        enabled: cfg.crowdsec.enabled,
        logging: cfg.logging.access,
        ui_url: if cfg.crowdsec.enabled && cfg.crowdsec.ui_port != 0 {
            ui_url(cfg)
        } else {
            String::new()
        },
        ui_user: UI_USER.into(),
        ban_hours: cfg.crowdsec.ban_hours,
        bans: None,
        summary: None,
        error: String::new(),
    };
    let mut errs = vec![];
    if cfg.crowdsec.enabled {
        match bans(rt, dir, cfg) {
            Ok(b) => st.bans = Some(b),
            Err(e) => errs.push(format!("CrowdSec: {e:#}")),
        }
    }
    if cfg.logging.access {
        match summary(rt, dir, cfg, lines) {
            Ok(s) => st.summary = Some(s),
            Err(e) => errs.push(format!("request log: {e:#}")),
        }
    }
    st.error = errs.join("; ");
    st
}

/// switch CrowdSec on or off and bring the peer to it (on: the NetBird client becomes the
/// kernel client, its container is recreated)
pub fn set_enabled(rt: Runtime, dir: &Path, on: bool) -> Result<Vec<String>> {
    let mut cfg = crate::config::load(dir)?;
    cfg.crowdsec.enabled = on;
    if on {
        cfg.logging.access = true;
    }
    cfg.validate()?;
    crate::config::save(dir, &cfg)?;
    let running = crate::control::is_running(rt, dir, &cfg);
    let mut notes = crate::project::apply(dir, &cfg)?;
    let cfg = crate::config::load(dir)?;
    if !running {
        notes.push(format!(
            "CrowdSec {}: saved; the peer is not running, it takes effect at the next start",
            if on { "on" } else { "off" }
        ));
        return Ok(notes);
    }
    crate::control::compose(rt, dir, &["up", "-d", "--remove-orphans"])?;
    if on {
        after_up(rt, dir, &cfg)?;
        notes.push(format!(
            "CrowdSec on: web UI {} (user {UI_USER}, password: netbirdbuddy crowdsec ui)",
            ui_url(&cfg)
        ));
    } else {
        notes.push("CrowdSec off: no bans any more (the request log stays)".into());
    }
    Ok(notes)
}

pub fn set_ban_hours(rt: Runtime, dir: &Path, hours: u32) -> Result<()> {
    let mut cfg = crate::config::load(dir)?;
    cfg.crowdsec.ban_hours = hours;
    cfg.validate()?;
    crate::config::save(dir, &cfg)?;
    crate::project::apply(dir, &cfg)?;
    if cfg.crowdsec.enabled && crate::control::is_running(rt, dir, &cfg) {
        crate::control::compose(rt, dir, &["restart", &service(&cfg)])?;
    }
    Ok(())
}

pub fn ui_password(dir: &Path) -> Result<String> {
    Ok(
        std::fs::read_to_string(dir.join(STATE_DIR).join(DIR).join(UI_PASS))
            .context("no password yet: netbirdbuddy apply")?
            .trim()
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    #[test]
    fn defaults_and_validation() {
        assert!(!Crowdsec::default().enabled);
        let c = Crowdsec {
            enabled: true,
            ..Default::default()
        };
        c.validate(&Logging::default()).unwrap();
        let off = Logging {
            access: false,
            ..Default::default()
        };
        assert!(c.validate(&off).is_err());
        assert!(Crowdsec {
            ban_hours: 0,
            ..Default::default()
        }
        .validate(&Logging::default())
        .is_err());
    }

    #[test]
    fn traefik_side() {
        let mut cfg = sample();
        cfg.crowdsec.enabled = true;
        let a = traefik_args(&cfg);
        assert!(a.contains(&"--accesslog.format=json".to_string()));
        assert!(a.iter().any(|x| x.contains("plugins.crowdsec.modulename")));
        let (name, mw) = middleware(&cfg);
        assert_eq!(name, "wiki-crowdsec");
        assert_eq!(
            mw["plugin"]["crowdsec"]["crowdsecLapiHost"].as_str(),
            Some("127.0.0.1:8080")
        );
        cfg.crowdsec.enabled = false;
        assert!(!traefik_args(&cfg).iter().any(|x| x.contains("plugins")));
        assert_eq!(
            traefik_volumes(&cfg),
            vec!["wiki-logs:/var/log/netbirdbuddy"]
        );
    }

    #[test]
    fn services_rendered() {
        let mut cfg = sample();
        cfg.crowdsec.enabled = true;
        cfg.crowdsec.ui_port = 39100;
        let svcs = services(&cfg);
        assert_eq!(svcs[0].0, "wiki-crowdsec");
        let env = &svcs[0].1["environment"];
        assert_eq!(env["DISABLE_ONLINE_API"].as_str(), Some("true"));
        assert_eq!(svcs[1].0, "wiki-crowdsec-ui");
        assert_eq!(ns_ports(&cfg), vec!["127.0.0.1:39100:3000"]);
        assert!(config_local().contains("listen_uri: 127.0.0.1:8080"));
        assert!(profiles(&cfg).contains("duration: 4h"));
    }

    #[test]
    fn log_summary() {
        let devs = parse_devices(
            "2026-12-13T10:00:00Z seen 100.92.0.5 anna-laptop.nb.example.org P2P 203.0.113.7:51820\n\
             2026-12-13T10:00:00Z gone 100.92.0.6 old.nb.example.org Relayed relay:rels://hub\n",
        );
        assert_eq!(devs["100.92.0.5"].0, "anna-laptop.nb.example.org");
        assert!(!devs.contains_key("100.92.0.6"));
        let lines = r#"{"ClientHost":"100.92.0.5","StartUTC":"2026-12-13T10:00:01Z","DownstreamStatus":200,"RequestPath":"/","ServiceName":"wiki@file"}
{"ClientHost":"100.92.0.9","StartUTC":"2026-12-13T10:00:02Z","DownstreamStatus":404,"RequestPath":"/wp-login.php?x=1","ServiceName":"wiki@file"}
{"ClientHost":"100.92.0.9","StartUTC":"2026-12-13T10:00:03Z","DownstreamStatus":403,"RequestPath":"/"}
not json"#;
        let s = summarize(lines, &devs);
        assert_eq!(s.requests, 3);
        assert_eq!(s.blocked, 1);
        assert_eq!(s.status["4xx"], 2);
        assert_eq!(s.clients[0].ip, "100.92.0.9");
        assert_eq!(s.clients[1].device, "anna-laptop.nb.example.org");
        assert_eq!(s.not_found, vec![("/wp-login.php".to_string(), 1)]);
        assert_eq!(s.from, "2026-12-13T10:00:01Z");
    }

    #[test]
    fn ui_password_rule() {
        assert!(ui_password_ok(&new_ui_password().unwrap()));
        assert!(!ui_password_ok("0123456789abcdef"));
    }

    #[test]
    fn explore_filter() {
        let devs = parse_devices("t seen 100.92.0.5 anna-laptop.nb P2P 203.0.113.7:41641\n");
        let lines = r#"{"ClientHost":"100.92.0.5","StartUTC":"1","DownstreamStatus":200,"RequestMethod":"GET","RequestPath":"/a","RequestHost":"wiki","ServiceName":"s","Duration":2000000}
{"ClientHost":"100.92.0.9","StartUTC":"2","DownstreamStatus":404,"RequestMethod":"GET","RequestPath":"/wp-login.php","RequestHost":"wiki","ServiceName":"s"}
{"ClientHost":"100.92.0.9","StartUTC":"3","DownstreamStatus":403,"RequestMethod":"POST","RequestPath":"/","RequestHost":"wiki"}"#;
        let q = |f: &dyn Fn(&mut Query)| {
            let mut q = Query {
                limit: 500,
                ..Default::default()
            };
            f(&mut q);
            filter(lines, &devs, &q)
        };
        let (s, m, e) = q(&|_| {});
        assert_eq!((s, m), (3, 3));
        assert_eq!(e[0].time, "3"); // newest first
        assert!(e[0].blocked);
        assert_eq!(e[2].device, "anna-laptop.nb");
        assert_eq!(e[2].ms, 2.0);
        assert_eq!(q(&|q| q.who = "anna".into()).1, 1);
        assert_eq!(q(&|q| q.status = "4xx".into()).1, 2);
        assert_eq!(q(&|q| q.status = "blocked".into()).1, 1);
        assert_eq!(q(&|q| q.status = "404".into()).1, 1);
        assert_eq!(q(&|q| q.text = "WP-LOGIN".into()).1, 1);
        assert_eq!(q(&|q| q.method = "post".into()).1, 1);
        assert_eq!(q(&|q| q.limit = 1).2.len(), 1);
    }

    #[test]
    fn log_names_and_devices() {
        assert!(check_log_name("access.log").is_ok());
        assert!(check_log_name("access.log.20261213T120000Z.gz").is_ok());
        assert!(check_log_name("access.log;rm").is_err());
        assert!(check_log_name("../access.log").is_err());
        assert!(check_log_name("other.log").is_err());
        let f = parse_files(
            "access.log 120 1700000100\naccess.log.20261212T000000Z.gz 50 1700000000\nevil;x 1 1\n",
        );
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].name, "access.log");
        let rows = device_rows(
            "t1 seen 100.92.0.5 anna P2P 1.2.3.4:5\n\
             t2 seen 100.92.0.6 bob Relayed relay:x\n\
             t3 gone 100.92.0.6 bob Relayed relay:x\n",
        );
        assert_eq!(rows[0].ip, "100.92.0.5");
        assert_eq!(rows[0].state, "seen");
        assert_eq!(rows[1].state, "gone");
    }

    #[test]
    fn bans_parsed() {
        let raw = r#"[{"scenario":"crowdsecurity/http-probing","decisions":[{"id":7,"value":"100.92.0.9","duration":"3h59m","origin":"crowdsec","scenario":"crowdsecurity/http-probing"}]}]"#;
        let b = parse_bans(raw, &BTreeMap::new());
        assert_eq!(b[0].ip, "100.92.0.9");
        assert_eq!(b[0].id, 7);
        assert!(parse_bans("null", &BTreeMap::new()).is_empty());
        assert!(check_ip("100.92.0.9").is_ok());
        assert!(check_ip("100.64.0.0/10").is_ok());
        assert!(check_ip("1.2.3.4; rm").is_err());
    }
}
