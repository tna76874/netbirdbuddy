//! The gate (`gate:` in peer.yml): a login with a hardware key in front of the service, made of
//! two existing programs in the peer's network namespace, independent of the hub:
//!
//!   <name>-id    Pocket ID (passkey-only OpenID provider, SQLite in the volume <name>-gate).
//!                Served at https://id.<fqdn>: NetBird resolves that name because the peer
//!                registers the extra DNS label id.<hostname> (the hub's setup keys allow it),
//!                the certificate covers it as *.<fqdn> (same DNS-01 record as <fqdn>).
//!                Settings come from the environment only (UI_CONFIG_DISABLED), no e-mail
//!                login. Which passkeys (gate.keys): device (Windows Hello, Touch ID, Android,
//!                password manager; default), any, or security-key. A security key always needs
//!                its PIN here: Pocket ID creates discoverable credentials only, and for those
//!                Chrome sets credProtect "UV required" on the key (and makes the user set a PIN
//!                if there is none). Pocket ID has no setting against it.
//!                Listens on 127.0.0.1 only; nobody is ever its admin, netbirdbuddy manages it
//!                with a static API key (exec into the NetBird container, 127.0.0.1:1411).
//!   <name>-gate  oauth2-proxy: Traefik asks it for every request (forwardAuth); no session
//!                means a redirect to Pocket ID. Its own paths below /.nbb-gate/ (callback,
//!                sign out) never collide with the service.
//!
//! Registration: open (anyone NetBird lets through registers a key), invite (only with a link
//! from `netbirdbuddy gate invite`), closed. Removing a user also renews the gate's cookie
//! secret, so a session of that user ends at once (everyone else signs in again without a
//! key prompt while their Pocket ID session lasts).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use serde_yaml::{Mapping, Value};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;

use crate::config::{PeerConfig, STATE_DIR};
use crate::profile::Profile;
use crate::runtime::Runtime;

pub const DEFAULT_POCKET_ID_IMAGE: &str = "docker.io/pocketid/pocket-id:v3.0.0";
pub const DEFAULT_OAUTH2_PROXY_IMAGE: &str = "quay.io/oauth2-proxy/oauth2-proxy:v7.15.6";
/// secrets of Pocket ID (encryption key, static API key)
pub const ID_ENV: &str = "gate-id.env";
/// secrets of oauth2-proxy (client secret, cookie secret)
pub const PROXY_ENV: &str = "gate-proxy.env";
/// the OIDC client of the gate in Pocket ID
pub const CLIENT_ID: &str = "netbirdbuddy-gate";
/// oauth2-proxy's own paths on the service's host name
pub const PREFIX: &str = "/.nbb-gate";
pub const ID_PORT: u16 = 1411;
pub const PROXY_PORT: u16 = 4180;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Registration {
    /// everyone who reaches the peer registers a key
    #[default]
    Open,
    /// only with a link from `netbirdbuddy gate invite`
    Invite,
    /// nobody new
    Closed,
}

impl Registration {
    /// Pocket ID's ALLOW_USER_SIGNUPS
    pub fn pocket_id(&self) -> &'static str {
        match self {
            Registration::Open => "open",
            Registration::Invite => "withToken",
            Registration::Closed => "disabled",
        }
    }
}

impl std::fmt::Display for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Registration::Open => "open",
            Registration::Invite => "invite",
            Registration::Closed => "closed",
        })
    }
}

impl std::str::FromStr for Registration {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "invite" => Ok(Self::Invite),
            "closed" | "close" => Ok(Self::Closed),
            _ => Err(format!("{s:?}: open, invite or closed")),
        }
    }
}

/// which passkeys Pocket ID accepts for new registrations
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Keys {
    /// the passkey of the device or its account (Windows Hello, Touch ID, Android, iCloud /
    /// Google password manager): unlocked by fingerprint, face or the device's own unlock;
    /// the browser does not offer security keys
    #[default]
    Device,
    /// any passkey, also a phone by QR code or a security key
    Any,
    /// security keys only, not synced (Chrome then asks for the key's PIN: Pocket ID always
    /// creates discoverable credentials, for which Chrome requires user verification)
    SecurityKey,
}

impl Keys {
    /// WEBAUTHN_AUTHENTICATOR_ATTACHMENT, WEBAUTHN_ALLOW_SYNCED_PASSKEYS
    pub fn pocket_id(&self) -> (&'static str, &'static str) {
        match self {
            Keys::Device => ("platform", "true"),
            Keys::Any => ("any", "true"),
            Keys::SecurityKey => ("cross-platform", "false"),
        }
    }
}

impl std::fmt::Display for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Keys::Device => "device",
            Keys::Any => "any",
            Keys::SecurityKey => "security-key",
        })
    }
}

impl std::str::FromStr for Keys {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "device" => Ok(Self::Device),
            "any" => Ok(Self::Any),
            "security-key" => Ok(Self::SecurityKey),
            _ => Err(format!("{s:?}: device, any or security-key")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate {
    /// unset: on for the profiles web, ai-frontend and internal (people use them), off for
    /// ai-backend and backup (programs call them, they cannot use a key)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub registration: Registration,
    /// which passkeys: device (default), any, security-key
    #[serde(default)]
    pub keys: Keys,
    /// how long a login lasts (gate cookie and Pocket ID session)
    #[serde(default = "d_hours")]
    pub session_hours: u32,
    /// path prefixes the service protects itself (API with tokens, health checks): no gate
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass: Vec<String>,
    /// certification new keys need: none (any security key), or verified, l1, l2, l3 (FIDO
    /// metadata; Pocket ID downloads it from the FIDO Alliance)
    #[serde(default = "d_attestation")]
    pub attestation: String,
}

fn d_hours() -> u32 {
    12
}

fn d_attestation() -> String {
    "none".into()
}

impl Default for Gate {
    fn default() -> Self {
        Gate {
            enabled: None,
            registration: Registration::default(),
            keys: Keys::default(),
            session_hours: d_hours(),
            bypass: vec![],
            attestation: d_attestation(),
        }
    }
}

/// people use these profiles; the others are called by programs
pub fn default_on(p: Profile) -> bool {
    matches!(p, Profile::Web | Profile::AiFrontend | Profile::Internal)
}

impl Gate {
    pub fn on(&self, p: Profile) -> bool {
        self.enabled.unwrap_or_else(|| default_on(p))
    }

    pub fn validate(&self, p: Profile) -> Result<()> {
        if self.enabled == Some(true) && !default_on(p) {
            bail!("gate: not for profile {p} (programs call it, they cannot log in with a key)");
        }
        if !(1..=720).contains(&self.session_hours) {
            bail!("gate.session_hours: 1 to 720");
        }
        if !matches!(
            self.attestation.as_str(),
            "none" | "verified" | "l1" | "l2" | "l3"
        ) {
            bail!("gate.attestation: none, verified, l1, l2 or l3");
        }
        if self.attestation != "none" && self.keys != Keys::SecurityKey {
            bail!("gate.attestation: only with keys: security-key (device passkeys carry no attestation)");
        }
        if self.bypass.len() > 20 {
            bail!("gate.bypass: at most 20 paths");
        }
        for b in &self.bypass {
            check_path(b)?;
        }
        Ok(())
    }
}

/// a path prefix for a Traefik rule: /api/, /health
pub fn check_path(p: &str) -> Result<()> {
    let ok = p.starts_with('/')
        && p.len() >= 2
        && p.len() <= 100
        && !p.contains("//")
        && !p.starts_with(PREFIX)
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/-_.~".contains(c));
    if !ok {
        bail!("gate.bypass {p:?}: a path like /api/ (letters, digits, / - _ . ~; not / alone)");
    }
    Ok(())
}

/// NetBird takes extra DNS labels only when a peer registers: a peer registered before the
/// gate never gets id.<hostname>
pub const MISSING_LABEL_NOTE: &str = "{id} must resolve inside NetBird. A hub with wildcard \
     names for its service peers (DNS zone *.<name>, NetBird >= 0.84) does that for every peer: \
     the hub admin runs the hub's playbook once. Otherwise NetBird gives the name only at \
     registration: was this peer registered before the gate was on, the name does not resolve \
     (DNS_PROBE_FINISHED_NXDOMAIN); then the hub admin deletes the peer and makes a new handover \
     file (aeg hub: ./deploy <hub> peer-rejoin <name>), here: netbirdbuddy rejoin <name>.json";

/// Pocket ID's host name: id.<fqdn>
pub fn id_fqdn(cfg: &PeerConfig) -> String {
    format!("id.{}", cfg.fqdn())
}

/// the extra DNS label the peer registers in NetBird (below the NetBird domain)
pub fn dns_label(cfg: &PeerConfig) -> String {
    format!("id.{}", cfg.hostname)
}

pub fn id_service(cfg: &PeerConfig) -> String {
    format!("{}-id", cfg.name)
}

pub fn proxy_service(cfg: &PeerConfig) -> String {
    format!("{}-gate", cfg.name)
}

pub fn volume(_cfg: &PeerConfig) -> String {
    crate::datadir::mount("gate")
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

fn hardened(mut v: Vec<(&'static str, Value)>) -> Vec<(&'static str, Value)> {
    v.push(("cap_drop", seq(["ALL".into()])));
    v.push(("security_opt", seq(["no-new-privileges:true".into()])));
    v
}

/// the compose services of the gate: (name, definition)
pub fn services(cfg: &PeerConfig) -> Vec<(String, Value)> {
    let g = &cfg.gate;
    let in_ns = format!("service:{}", cfg.ns_service());
    let id_url = format!("https://{}", id_fqdn(cfg));
    let internal = format!("http://127.0.0.1:{ID_PORT}");
    let (attachment, synced) = g.keys.pocket_id();
    let env = vec![
        ("APP_URL", s(&id_url)),
        ("INTERNAL_APP_URL", s(&internal)),
        ("HOST", s("127.0.0.1")),
        ("PORT", s(&ID_PORT.to_string())),
        // only Traefik in the same namespace talks to it
        ("TRUST_PROXY", s("127.0.0.1/32")),
        ("CACHE_PATH", s("/app/data/cache")),
        ("UI_CONFIG_DISABLED", s("true")),
        ("APP_NAME", s(&cfg.name)),
        ("ALLOW_USER_SIGNUPS", s(g.registration.pocket_id())),
        ("REQUIRE_USER_EMAIL", s("false")),
        ("EMAIL_LOGIN_CODES", s("disabled")),
        ("EMAIL_LOGIN_CODES_FOR_ADMINS", s("false")),
        ("SMTP_ENABLED", s("false")),
        ("DEVICE_LOGIN_ENABLED", s("false")),
        ("AUTO_CREATE_CLIENT_SECRET", s("false")),
        ("SESSION_DURATION", s(&(g.session_hours * 60).to_string())),
        // fingerprint, face, device unlock (or the key's PIN): never a bare tap
        ("WEBAUTHN_USER_VERIFICATION", s("required")),
        ("WEBAUTHN_ALLOW_SYNCED_PASSKEYS", s(synced)),
        ("WEBAUTHN_AUTHENTICATOR_ATTACHMENT", s(attachment)),
        ("WEBAUTHN_ATTESTATION", s(&g.attestation)),
        // nothing leaves the machine unless attestation needs the FIDO metadata
        ("ANALYTICS_DISABLED", s("true")),
        ("VERSION_CHECK_DISABLED", s("true")),
        ("ICON_LIBRARY_URL", s("disabled")),
        ("FIDO_CMDS_URL", s("disabled")),
        (
            "FIDO_MDS_URL",
            s(if g.attestation == "none" {
                "disabled"
            } else {
                "https://mds.fidoalliance.org"
            }),
        ),
        ("LOG_LEVEL", s("info")),
    ];
    let id = map(hardened(vec![
        ("image", s(&cfg.images.pocket_id)),
        ("network_mode", s(&in_ns)),
        ("depends_on", seq([cfg.ns_service()])),
        ("restart", s("unless-stopped")),
        ("env_file", seq([format!("{STATE_DIR}/{ID_ENV}")])),
        ("environment", map(env)),
        ("volumes", seq([format!("{}:/app/data:Z", volume(cfg))])),
        (
            "healthcheck",
            map(vec![
                (
                    "test",
                    seq(["CMD".into(), "/app/pocket-id".into(), "healthcheck".into()]),
                ),
                ("interval", s("60s")),
                ("timeout", s("5s")),
                ("start_period", s("20s")),
                ("retries", Value::Number(3.into())),
            ]),
        ),
    ]));
    let fqdn = cfg.fqdn();
    let args = vec![
        format!("--http-address=127.0.0.1:{PROXY_PORT}"),
        "--provider=oidc".into(),
        "--provider-display-name=Security key".into(),
        format!("--client-id={CLIENT_ID}"),
        format!("--oidc-issuer-url={id_url}"),
        // keys and tokens straight from Pocket ID in the namespace (no TLS, no DNS needed);
        // the browser goes to https://id.<fqdn>/authorize
        "--skip-oidc-discovery=true".into(),
        format!("--login-url={id_url}/authorize"),
        format!("--redeem-url={internal}/api/oidc/token"),
        format!("--oidc-jwks-url={internal}/.well-known/jwks.json"),
        format!("--profile-url={internal}/api/oidc/userinfo"),
        "--scope=openid profile".into(),
        // users have no e-mail address: the user name identifies them
        "--oidc-email-claim=preferred_username".into(),
        "--email-domain=*".into(),
        "--code-challenge-method=S256".into(),
        format!("--redirect-url=https://{fqdn}{PREFIX}/callback"),
        format!("--proxy-prefix={PREFIX}"),
        format!("--whitelist-domain={fqdn}"),
        // forwardAuth: 202 with a session, else the redirect to the login
        "--upstream=static://202".into(),
        "--reverse-proxy=true".into(),
        // only Traefik in the namespace may set X-Forwarded-*
        "--trusted-proxy-ip=127.0.0.1/32".into(),
        "--skip-provider-button=true".into(),
        "--cookie-name=__Host-nbb-gate".into(),
        "--cookie-secure=true".into(),
        "--cookie-samesite=lax".into(),
        format!("--cookie-expire={}h", g.session_hours),
        "--session-cookie-minimal=true".into(),
        "--silence-ping-logging=true".into(),
    ];
    let proxy = map(hardened(vec![
        ("image", s(&cfg.images.oauth2_proxy)),
        ("network_mode", s(&in_ns)),
        ("depends_on", seq([id_service(cfg)])),
        ("restart", s("unless-stopped")),
        ("env_file", seq([format!("{STATE_DIR}/{PROXY_ENV}")])),
        ("command", seq(args)),
    ]));
    vec![(id_service(cfg), id), (proxy_service(cfg), proxy)]
}

/// Traefik: routers and services the gate adds (the service's own router gets the forwardAuth
/// middleware `<name>-gate` from overlay::traefik_route)
pub struct Routes {
    pub routers: Vec<(String, Value)>,
    pub services: Vec<(String, Value)>,
    pub middlewares: Vec<(String, Value)>,
}

pub fn forward_auth_name(cfg: &PeerConfig) -> String {
    format!("{}-gate", cfg.name)
}

pub fn routes(cfg: &PeerConfig, security_mws: &[String], tls: &Value) -> Routes {
    let fqdn = cfg.fqdn();
    let id = id_fqdn(cfg);
    let n = &cfg.name;
    let lb = |url: String| {
        map(vec![(
            "loadBalancer",
            map(vec![(
                "servers",
                Value::Sequence(vec![map(vec![("url", s(&url))])]),
            )]),
        )])
    };
    let router = |rule: String, service: &str, mws: Vec<String>, prio: u64| {
        let mut r = vec![
            ("rule", s(&rule)),
            ("entryPoints", seq(["websecure".into()])),
            ("service", s(service)),
            ("priority", Value::Number(prio.into())),
            ("tls", tls.clone()),
        ];
        if !mws.is_empty() {
            r.push(("middlewares", seq(mws)));
        }
        map(r)
    };
    let mut routers = vec![
        // the first admin of an empty Pocket ID would be whoever comes first, and the static
        // API key is for netbirdbuddy only: both are refused from outside
        (
            format!("{n}-id-deny"),
            router(
                format!(
                    "Host(`{id}`) && (PathPrefix(`/setup`) || PathPrefix(`/signup/setup`) || \
                     PathPrefix(`/api/signup/setup`) || HeaderRegexp(`X-API-Key`, `.+`))"
                ),
                "noop@internal",
                vec![format!("{n}-deny")],
                10_000,
            ),
        ),
        (
            format!("{n}-id"),
            router(
                format!("Host(`{id}`)"),
                &format!("{n}-id"),
                security_mws.to_vec(),
                9_000,
            ),
        ),
        (
            format!("{n}-gate"),
            router(
                format!("Host(`{fqdn}`) && PathPrefix(`{PREFIX}/`)"),
                &format!("{n}-gate"),
                security_mws.to_vec(),
                8_000,
            ),
        ),
    ];
    if !cfg.gate.bypass.is_empty() {
        let paths = cfg
            .gate
            .bypass
            .iter()
            .map(|p| format!("PathPrefix(`{p}`)"))
            .collect::<Vec<_>>()
            .join(" || ");
        routers.push((
            format!("{n}-bypass"),
            router(
                format!("Host(`{fqdn}`) && ({paths})"),
                n,
                security_mws.to_vec(),
                7_000,
            ),
        ));
    }
    Routes {
        routers,
        services: vec![
            (format!("{n}-id"), lb(format!("http://127.0.0.1:{ID_PORT}"))),
            (
                format!("{n}-gate"),
                lb(format!("http://127.0.0.1:{PROXY_PORT}")),
            ),
        ],
        middlewares: vec![
            (
                forward_auth_name(cfg),
                map(vec![(
                    "forwardAuth",
                    map(vec![
                        ("address", s(&format!("http://127.0.0.1:{PROXY_PORT}/"))),
                        ("trustForwardHeader", Value::Bool(false)),
                        // the answer is a redirect or 202, never a page
                        ("maxResponseBodySize", Value::Number(65536.into())),
                    ]),
                )]),
            ),
            (
                format!("{n}-deny"),
                map(vec![(
                    "ipAllowList",
                    // nobody
                    map(vec![("sourceRange", seq(["255.255.255.255/32".into()]))]),
                )]),
            ),
        ],
    }
}

fn random_secret() -> Result<String> {
    crate::templates::random_hex(16)
}

/// create the secrets once (0600); returns notes
pub fn ensure_secrets(state: &Path) -> Result<()> {
    let id_env = state.join(ID_ENV);
    if crate::envfile::get(&id_env, "STATIC_API_KEY")
        .unwrap_or_default()
        .is_empty()
    {
        crate::envfile::set(
            &id_env,
            &[
                ("ENCRYPTION_KEY", &random_secret()?),
                ("STATIC_API_KEY", &random_secret()?),
            ],
            0o600,
        )?;
    }
    let px = state.join(PROXY_ENV);
    if crate::envfile::get(&px, "OAUTH2_PROXY_CLIENT_SECRET")
        .unwrap_or_default()
        .is_empty()
    {
        crate::envfile::set(
            &px,
            &[
                ("OAUTH2_PROXY_CLIENT_SECRET", &random_secret()?),
                ("OAUTH2_PROXY_COOKIE_SECRET", &random_secret()?),
            ],
            0o600,
        )?;
    }
    crate::fsutil::set_mode(&id_env, 0o600)?;
    crate::fsutil::set_mode(&px, 0o600)?;
    Ok(())
}

// --- Pocket ID's admin API ---------------------------------------------------------------

/// one HTTP request to Pocket ID at 127.0.0.1:1411 in the peer's namespace, through bash in
/// the NetBird container (its image has bash; the request with the API key goes over stdin,
/// never on a command line)
pub struct Api<'a> {
    pub rt: Runtime,
    pub dir: &'a Path,
    pub cfg: &'a PeerConfig,
    key: String,
}

pub struct Response {
    pub status: u16,
    pub body: Json,
}

pub fn parse_response(raw: &[u8]) -> Result<Response> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .context("no answer from Pocket ID (is it running? netbirdbuddy ctl status)")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .context("Pocket ID: not an HTTP answer")?;
    let body = if body.trim().is_empty() {
        Json::Null
    } else {
        serde_json::from_str(body.trim()).unwrap_or(Json::String(body.trim().into()))
    };
    Ok(Response { status, body })
}

pub fn build_request(method: &str, path: &str, key: &str, body: Option<&Json>) -> Vec<u8> {
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut r = format!(
        "{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{ID_PORT}\r\nX-API-Key: {key}\r\n\
         Accept: application/json\r\nConnection: close\r\n"
    );
    if body.is_some() {
        r.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    r.push_str("\r\n");
    r.push_str(&payload);
    r.into_bytes()
}

/// one HTTP request to 127.0.0.1:<port> of the peer's namespace, sent through bash in the
/// container `svc` (stdin, so no secret is on a command line); the raw answer
pub fn exec_http(rt: Runtime, dir: &Path, svc: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
    let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port} || exit 7; cat >&3; cat <&3");
    let mut c = rt.compose(dir);
    c.args(["exec", "-T", svc, "bash", "-c", &script]);
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run compose exec")?;
    child
        .stdin
        .take()
        .context("no stdin")?
        .write_all(req)
        .context("cannot send the request")?;
    let o = child.wait_with_output()?;
    if !o.status.success() {
        bail!(
            "{svc}: no answer on port {port} ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(o.stdout)
}

impl<'a> Api<'a> {
    pub fn new(rt: Runtime, dir: &'a Path, cfg: &'a PeerConfig) -> Result<Self> {
        let key = crate::envfile::get(&dir.join(STATE_DIR).join(ID_ENV), "STATIC_API_KEY")
            .filter(|k| !k.is_empty())
            .context("the gate has no API key yet: netbirdbuddy apply")?;
        Ok(Api { rt, dir, cfg, key })
    }

    pub fn call(&self, method: &str, path: &str, body: Option<&Json>) -> Result<Response> {
        let req = build_request(method, path, &self.key, body);
        let raw = exec_http(self.rt, self.dir, &self.cfg.nb_service(), ID_PORT, &req)
            .context("Pocket ID does not answer")?;
        parse_response(&raw)
    }

    fn ok(&self, method: &str, path: &str, body: Option<&Json>) -> Result<Json> {
        let r = self.call(method, path, body)?;
        if !(200..300).contains(&r.status) {
            bail!("Pocket ID {method} {path}: {} {}", r.status, r.body);
        }
        Ok(r.body)
    }

    /// waits until Pocket ID answers (after a start)
    pub fn wait(&self, secs: u64) -> Result<()> {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            match self.call("GET", "/healthz", None) {
                Ok(r) if r.status < 500 => return Ok(()),
                Ok(_) | Err(_) if std::time::Instant::now() < until => {
                    std::thread::sleep(std::time::Duration::from_secs(2))
                }
                Ok(r) => bail!("Pocket ID is not ready: {}", r.status),
                Err(e) => return Err(e),
            }
        }
    }

    /// does Pocket ID know the gate's OIDC client? (missing: the login ends in "The requested
    /// OAuth 2.0 Client does not exist")
    pub fn client_exists(&self) -> Result<bool> {
        let path = format!("/api/admin/clients/{CLIENT_ID}");
        match self.call("GET", &path, None)?.status {
            200 => Ok(true),
            404 => Ok(false),
            s => bail!("Pocket ID GET {path}: {s}"),
        }
    }

    /// the OIDC client of the gate with the secret oauth2-proxy knows
    pub fn ensure_client(&self) -> Result<()> {
        let secret = crate::envfile::get(
            &self.dir.join(STATE_DIR).join(PROXY_ENV),
            "OAUTH2_PROXY_CLIENT_SECRET",
        )
        .context("gate-proxy.env has no client secret")?;
        let fqdn = self.cfg.fqdn();
        // launchURL: the service shows up under "My apps" on the login page
        let client = json!({
            "id": CLIENT_ID,
            "name": self.cfg.name,
            "launchURL": format!("https://{fqdn}/"),
            "callbackURLs": [format!("https://{fqdn}{PREFIX}/callback")],
            "logoutCallbackURLs": [format!("https://{fqdn}/")],
            "isPublic": false,
            "pkceEnabled": true,
            "skipConsent": true,
            "requiresReauthentication": false,
        });
        let path = format!("/api/admin/clients/{CLIENT_ID}");
        let r = self.call("GET", &path, None)?;
        match r.status {
            404 => {
                self.ok("POST", "/api/admin/clients", Some(&client))?;
            }
            200 => {
                let differs = ["name", "launchURL", "callbackURLs"]
                    .iter()
                    .any(|k| r.body.get(*k) != client.get(*k));
                if differs {
                    let mut upd = client.clone();
                    upd.as_object_mut().map(|o| o.remove("id"));
                    self.ok("PUT", &path, Some(&upd))?;
                }
            }
            s => bail!("Pocket ID GET {path}: {s} {}", r.body),
        }
        let secrets = self.ok("GET", &format!("{path}/secrets"), None)?;
        let active = secrets
            .as_array()
            .or_else(|| secrets.get("data").and_then(|d| d.as_array()))
            .map(|a| {
                a.iter()
                    .any(|x| x.get("isActive").and_then(|v| v.as_bool()) != Some(false))
            })
            .unwrap_or(false);
        let prefix_ok = secrets
            .as_array()
            .or_else(|| secrets.get("data").and_then(|d| d.as_array()))
            .map(|a| {
                a.iter().any(|x| {
                    x.get("prefix")
                        .and_then(|p| p.as_str())
                        .is_some_and(|p| !p.is_empty() && secret.starts_with(p))
                })
            })
            .unwrap_or(false);
        if !active || !prefix_ok {
            self.ok(
                "POST",
                &format!("{path}/secrets"),
                Some(&json!({ "secret": secret })),
            )?;
        }
        Ok(())
    }

    pub fn users(&self) -> Result<Vec<GateUser>> {
        let v = self.ok("GET", "/api/admin/users?pagination[limit]=1000", None)?;
        let list = v
            .get("data")
            .and_then(|d| d.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(list
            .iter()
            .map(|u| GateUser {
                id: u["id"].as_str().unwrap_or("").into(),
                username: u["username"].as_str().unwrap_or("").into(),
                name: u["displayName"].as_str().unwrap_or("").into(),
                admin: u["isAdmin"].as_bool().unwrap_or(false),
                disabled: u["disabled"].as_bool().unwrap_or(false),
            })
            .collect())
    }

    pub fn find(&self, username: &str) -> Result<GateUser> {
        self.users()?
            .into_iter()
            .find(|u| u.username == username)
            .with_context(|| format!("no user {username:?} (netbirdbuddy gate users)"))
    }

    pub fn delete_user(&self, u: &GateUser) -> Result<()> {
        self.ok("DELETE", &format!("/api/admin/users/{}", u.id), None)?;
        Ok(())
    }

    /// a sign-up link for `uses` people, valid `hours`
    pub fn invite(&self, uses: u32, hours: u32) -> Result<String> {
        let v = self.ok(
            "POST",
            "/api/admin/signup-tokens",
            Some(&json!({ "ttl": format!("{hours}h"), "usageLimit": uses })),
        )?;
        let t = v["token"].as_str().context("Pocket ID returned no token")?;
        Ok(format!("https://{}/st/{t}", id_fqdn(self.cfg)))
    }

    /// a one-time login link for a user (to add a new key after losing one)
    pub fn login_link(&self, u: &GateUser, hours: u32) -> Result<String> {
        let v = self.ok(
            "POST",
            &format!("/api/admin/users/{}/one-time-access-token", u.id),
            Some(&json!({ "ttl": format!("{hours}h") })),
        )?;
        let t = v["token"].as_str().context("Pocket ID returned no token")?;
        Ok(format!("https://{}/lc/{t}", id_fqdn(self.cfg)))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GateUser {
    pub id: String,
    pub username: String,
    pub name: String,
    pub admin: bool,
    pub disabled: bool,
}

/// a new cookie secret and a restart of oauth2-proxy: every gate session ends (after removing
/// a user); the others pass again without a key while their Pocket ID session lasts
pub fn end_sessions(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<()> {
    crate::envfile::set(
        &dir.join(STATE_DIR).join(PROXY_ENV),
        &[("OAUTH2_PROXY_COOKIE_SECRET", &random_secret()?)],
        0o600,
    )?;
    crate::control::compose(
        rt,
        dir,
        &["up", "-d", "--force-recreate", &proxy_service(cfg)],
    )?;
    Ok(())
}

/// after compose up: Pocket ID knows the gate's client
pub fn after_up(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<()> {
    if !cfg.gate.on(cfg.profile) {
        return Ok(());
    }
    let api = Api::new(rt, dir, cfg)?;
    api.wait(90)?;
    api.ensure_client()
}

// --- operations (CLI and dashboard) -------------------------------------------------------

/// what `netbirdbuddy gate` shows
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub possible: bool,
    pub registration: String,
    pub keys: String,
    pub url: String,
    pub session_hours: u32,
    pub bypass: Vec<String>,
    pub attestation: String,
    /// the certificate lacks *.<fqdn>: `netbirdbuddy cert`
    pub cert_missing_name: bool,
    /// None: Pocket ID not reachable (stopped)
    pub users: Option<Vec<GateUser>>,
    /// Some(false): the OIDC client is missing, the login fails: repair
    pub client_ok: Option<bool>,
    pub error: String,
}

pub fn status(rt: Option<Runtime>, dir: &Path, cfg: &PeerConfig) -> Status {
    let enabled = cfg.gate.on(cfg.profile);
    let (crt, _) = crate::cert::cert_files(dir, cfg);
    let mut st = Status {
        enabled,
        possible: default_on(cfg.profile),
        registration: cfg.gate.registration.to_string(),
        keys: cfg.gate.keys.to_string(),
        url: format!("https://{}", id_fqdn(cfg)),
        session_hours: cfg.gate.session_hours,
        bypass: cfg.gate.bypass.clone(),
        attestation: cfg.gate.attestation.clone(),
        cert_missing_name: enabled && crt.is_file() && crate::cert::needs_new_domains(dir, cfg),
        users: None,
        client_ok: None,
        error: String::new(),
    };
    if enabled {
        if let Some(rt) = rt {
            match Api::new(rt, dir, cfg).and_then(|a| Ok((a.users()?, a.client_exists().ok()))) {
                Ok((u, c)) => {
                    st.users = Some(u);
                    st.client_ok = c;
                }
                Err(e) => st.error = format!("{e:#}"),
            }
        }
    }
    st
}

/// switch the gate on or off: peer.yml, overlay, containers; returns notes
pub fn set_enabled(rt: Runtime, dir: &Path, on: bool) -> Result<Vec<String>> {
    let mut cfg = crate::config::load(dir)?;
    if on && !default_on(cfg.profile) {
        bail!(
            "profile {}: programs call this peer, they cannot log in with a key",
            cfg.profile
        );
    }
    let running = crate::control::is_running(rt, dir, &cfg);
    cfg.gate.enabled = Some(on);
    crate::config::save(dir, &cfg)?;
    let mut notes = crate::project::apply(dir, &cfg)?;
    if on {
        notes.push(MISSING_LABEL_NOTE.replace("{id}", &id_fqdn(&cfg)));
    }
    if !running {
        notes.push(format!(
            "gate {}: saved; the peer is not running, it takes effect at the next start",
            if on { "on" } else { "off" }
        ));
        return Ok(notes);
    }
    // off: the gate's containers are no longer in the overlay
    crate::control::compose(rt, dir, &["up", "-d", "--remove-orphans"])?;
    if on {
        after_up(rt, dir, &cfg)?;
        notes.push(format!(
            "gate on: {} (registration {})",
            format_args!("https://{}", id_fqdn(&cfg)),
            cfg.gate.registration
        ));
    } else {
        notes.push("gate off: the service is reachable without a key again".into());
    }
    Ok(notes)
}

/// open, invite or closed: Pocket ID restarts with the new setting (a few seconds)
pub fn set_registration(rt: Runtime, dir: &Path, r: Registration) -> Result<()> {
    let mut cfg = crate::config::load(dir)?;
    cfg.gate.registration = r;
    crate::config::save(dir, &cfg)?;
    crate::project::apply(dir, &cfg)?;
    if cfg.gate.on(cfg.profile) {
        crate::control::compose(rt, dir, &["up", "-d", &id_service(&cfg)])?;
    }
    Ok(())
}

/// which passkeys new registrations may use (existing ones keep working)
pub fn set_keys(rt: Runtime, dir: &Path, k: Keys) -> Result<()> {
    let mut cfg = crate::config::load(dir)?;
    cfg.gate.keys = k;
    if k != Keys::SecurityKey {
        cfg.gate.attestation = "none".into();
    }
    crate::config::save(dir, &cfg)?;
    crate::project::apply(dir, &cfg)?;
    if cfg.gate.on(cfg.profile) {
        crate::control::compose(rt, dir, &["up", "-d", &id_service(&cfg)])?;
    }
    Ok(())
}

/// remove a user (key lost, left): Pocket ID forgets the user and the keys, every gate
/// session ends at once
pub fn remove_user(rt: Runtime, dir: &Path, cfg: &PeerConfig, username: &str) -> Result<()> {
    let api = Api::new(rt, dir, cfg)?;
    let u = api.find(username)?;
    api.delete_user(&u)?;
    end_sessions(rt, dir, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    #[test]
    fn defaults_by_profile() {
        let g = Gate::default();
        assert!(g.on(Profile::Web) && g.on(Profile::AiFrontend) && g.on(Profile::Internal));
        assert!(!g.on(Profile::AiBackend) && !g.on(Profile::Backup));
        let on = Gate {
            enabled: Some(true),
            ..Gate::default()
        };
        assert!(on.validate(Profile::Backup).is_err());
        on.validate(Profile::Web).unwrap();
    }

    #[test]
    fn bypass_paths() {
        for ok in ["/api/", "/health", "/v1/models"] {
            check_path(ok).unwrap();
        }
        for bad in ["/", "api", "/a b", "/x`)||Host(`y", "/.nbb-gate/x", "//x"] {
            assert!(check_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn services_rendered() {
        let c = sample();
        let sv = services(&c);
        assert_eq!(sv[0].0, "wiki-id");
        let id = &sv[0].1;
        assert_eq!(id["network_mode"].as_str(), Some("service:wiki-ns"));
        let env = &id["environment"];
        assert_eq!(
            env["APP_URL"].as_str(),
            Some("https://id.wiki.nb.example.org")
        );
        assert_eq!(env["ALLOW_USER_SIGNUPS"].as_str(), Some("open"));
        // default: the device's passkey, not a security key
        assert_eq!(
            env["WEBAUTHN_AUTHENTICATOR_ATTACHMENT"].as_str(),
            Some("platform")
        );
        let mut sk = sample();
        sk.gate.keys = Keys::SecurityKey;
        let e2 = &services(&sk)[0].1["environment"];
        assert_eq!(e2["WEBAUTHN_ALLOW_SYNCED_PASSKEYS"].as_str(), Some("false"));
        assert_eq!(
            e2["WEBAUTHN_AUTHENTICATOR_ATTACHMENT"].as_str(),
            Some("cross-platform")
        );
        sk.gate.attestation = "verified".into();
        sk.gate.validate(Profile::Web).unwrap();
        let mut dv = sample();
        dv.gate.attestation = "verified".into();
        assert!(dv.gate.validate(Profile::Web).is_err());
        assert_eq!(env["HOST"].as_str(), Some("127.0.0.1"));
        let px = &sv[1].1;
        let args: Vec<&str> = px["command"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(args.contains(&"--redirect-url=https://wiki.nb.example.org/.nbb-gate/callback"));
        assert!(args.contains(&"--http-address=127.0.0.1:4180"));
        assert!(args.iter().all(|a| !a.contains("SECRET")));
    }

    #[test]
    fn routes_deny_setup_and_api_key() {
        let c = sample();
        let r = routes(&c, &["wiki-ratelimit".into()], &Value::Null);
        let deny = &r.routers[0].1;
        let rule = deny["rule"].as_str().unwrap();
        assert!(rule.contains("/api/signup/setup") && rule.contains("X-API-Key"));
        assert_eq!(deny["service"].as_str(), Some("noop@internal"));
        assert!(r.routers[0].1["priority"].as_u64() > r.routers[1].1["priority"].as_u64());
    }

    #[test]
    fn http_roundtrip() {
        let req = build_request("POST", "/api/x", "k", Some(&json!({"a": 1})));
        let t = String::from_utf8(req).unwrap();
        assert!(t.starts_with("POST /api/x HTTP/1.0\r\n"));
        assert!(t.contains("X-API-Key: k\r\n") && t.ends_with("\r\n\r\n{\"a\":1}"));
        let r = parse_response(b"HTTP/1.0 201 Created\r\nA: b\r\n\r\n{\"token\":\"t\"}").unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.body["token"].as_str(), Some("t"));
        let r = parse_response(b"HTTP/1.0 204 No Content\r\n\r\n").unwrap();
        assert_eq!(r.status, 204);
        assert!(parse_response(b"").is_err());
    }
}
