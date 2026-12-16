//! The certificate: lego (DNS-01) in a throwaway container, state in .netbirdbuddy/lego.
//!
//!   provider API:  credentials from .netbirdbuddy/acme.env, runs unattended (renewal by
//!                  cron / systemd timer: `netbirdbuddy cert`, lego renews < 30 days)
//!   manual:        lego shows the TXT record, you create it at your DNS provider and
//!                  press Enter (also for every renewal, about every 60 days)

use anyhow::{bail, Context, Result};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::config::{PeerConfig, LEGO_DIR, STATE_DIR};
use crate::overlay::ACME_ENV;
use crate::runtime::Runtime;

pub const LE_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LE_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

pub fn cert_files(project: &Path, cfg: &PeerConfig) -> (PathBuf, PathBuf) {
    let d = project.join(STATE_DIR).join(LEGO_DIR).join("certificates");
    let f = cfg.fqdn();
    (d.join(format!("{f}.crt")), d.join(format!("{f}.key")))
}

/// the names in the certificate: <fqdn>, and *.<fqdn> for the gate's id.<fqdn> (a wildcard
/// uses the same TXT record _acme-challenge.<fqdn>, so no new DNS entry and no new delegation)
pub fn domains(cfg: &PeerConfig) -> Vec<String> {
    let mut d = vec![cfg.fqdn()];
    if cfg.gate.on(cfg.profile) {
        d.push(format!("*.{}", cfg.fqdn()));
    }
    d
}

/// lego's directory remembers the names of the last certificate
const DOMAINS_FILE: &str = "domains";

fn domains_marker(project: &Path) -> PathBuf {
    project.join(STATE_DIR).join(LEGO_DIR).join(DOMAINS_FILE)
}

/// the existing certificate was made for other names (gate switched on: *.<fqdn> missing)
pub fn needs_new_domains(project: &Path, cfg: &PeerConfig) -> bool {
    let want = domains(cfg).join(",");
    match std::fs::read_to_string(domains_marker(project)) {
        Ok(had) => had.trim() != want,
        // certificates from before the marker were for <fqdn> alone
        Err(_) => want != cfg.fqdn(),
    }
}

/// public resolvers tried when the configured ones do not answer
const FALLBACK_RESOLVERS: [&str; 6] = [
    "1.1.1.1:53",
    "9.9.9.9:53",
    "8.8.8.8:53",
    "1.0.0.1:53",
    "8.8.4.4:53",
    "149.112.112.112:53",
];

/// how lego gets DNS from here
pub struct LegoDns {
    pub resolvers: Vec<String>,
    pub tcp_only: bool,
    /// authoritative name servers answer on port 53 from here: lego then checks the TXT
    /// record only there (resolver caches can hold an old value for the whole TTL)
    pub authoritative: bool,
    /// the local forwarder (DNS over HTTPS) when port 53 is blocked; runs until exit
    pub forwarder: Option<crate::dohfwd::Forwarder>,
}

/// public resolvers on port 53 if they answer, otherwise the local DNS-over-HTTPS forwarder
/// (checked with a real query through it)
pub fn lego_dns(cfg: &PeerConfig) -> Result<LegoDns> {
    match probe_resolvers(cfg) {
        Ok((resolvers, tcp_only)) => {
            let authoritative = resolvers
                .first()
                .and_then(|r| r.parse::<std::net::SocketAddr>().ok())
                .map(|r| authoritative_reachable(r, &cfg.hub.dns_domain))
                .unwrap_or(false);
            Ok(LegoDns {
                resolvers,
                tcp_only,
                authoritative,
                forwarder: None,
            })
        }
        Err(blocked) => {
            let f = crate::dohfwd::start()?;
            crate::dnswire::query_recursive_at(
                f.addr,
                &cfg.hub.dns_domain,
                crate::dnswire::SOA,
                false,
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "{blocked:#}\nand DNS over HTTPS (1.1.1.1, 8.8.8.8) through the local forwarder \
                     failed too: {e:#}"
                )
            })?;
            println!(
                "port 53 to public resolvers is blocked here: lego asks netbirdbuddy on {}, \
                 which relays over HTTPS (1.1.1.1, 8.8.8.8)",
                f.addr
            );
            let authoritative = authoritative_reachable(f.addr, &cfg.hub.dns_domain);
            Ok(LegoDns {
                resolvers: vec![f.addr.to_string()],
                tcp_only: false,
                authoritative,
                forwarder: Some(f),
            })
        }
    }
}

/// does an authoritative name server of the zone of `name` answer directly on port 53?
/// (`resolver` finds the zone and its servers)
fn authoritative_reachable(resolver: std::net::SocketAddr, name: &str) -> bool {
    use crate::dnswire::{self, A, NS, SOA};
    let Ok(r) = dnswire::query_recursive_at(resolver, name, SOA, false) else {
        return false;
    };
    let Some(zone) = r
        .answers
        .iter()
        .chain(r.authority.iter())
        .find(|x| x.rtype == SOA)
        .map(|x| x.name.clone())
    else {
        return false;
    };
    let Ok(ns) = dnswire::query_recursive_at(resolver, &zone, NS, false) else {
        return false;
    };
    for n in ns.answers.iter().filter(|x| x.rtype == NS).take(2) {
        let Ok(a) = dnswire::query_recursive_at(resolver, &n.data, A, false) else {
            continue;
        };
        for ip in a
            .answers
            .iter()
            .filter(|x| x.rtype == A)
            .filter_map(|x| x.data.parse().ok())
        {
            if dnswire::query(ip, &zone, SOA).is_ok() {
                return true;
            }
        }
    }
    false
}

/// the resolvers lego can use from here: lego asks them on port 53 (UDP, TCP when truncated)
/// and waits in silence when they do not answer, so they are tried first. Returns the
/// working resolvers and whether only TCP gets through.
pub fn probe_resolvers(cfg: &PeerConfig) -> Result<(Vec<String>, bool)> {
    use crate::dnswire;
    println!("checking which DNS resolvers lego can reach (port 53) …");
    let probe = cfg.hub.dns_domain.clone();
    let mut candidates: Vec<String> = cfg.acme.resolvers.clone();
    for r in FALLBACK_RESOLVERS {
        if !candidates.iter().any(|c| c == r) {
            candidates.push(r.to_string());
        }
    }
    let ip = |r: &str| -> Option<std::net::IpAddr> {
        r.parse::<std::net::SocketAddr>()
            .map(|s| s.ip())
            .or_else(|_| r.parse())
            .ok()
    };
    // all at once: a blocked resolver costs a timeout each
    let results: Vec<(String, Result<()>, bool)> = std::thread::scope(|sc| {
        let hs: Vec<_> = candidates
            .iter()
            .filter_map(|r| ip(r).map(|a| (r.clone(), a)))
            .map(|(r, a)| {
                let probe = probe.clone();
                sc.spawn(move || {
                    let u = dnswire::query_recursive(a, &probe, dnswire::SOA, false).map(|_| ());
                    let t =
                        u.is_ok() || dnswire::query_recursive_tcp(a, &probe, dnswire::SOA).is_ok();
                    (r, u, t)
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut udp = vec![];
    let mut tcp = vec![];
    let mut failed = vec![];
    for (r, u, t) in results {
        match u {
            Ok(()) => udp.push(r.clone()),
            Err(e) => failed.push(format!("{r}: {e:#}")),
        }
        if t {
            tcp.push(r);
        }
    }
    udp.truncate(2);
    tcp.truncate(2);
    if !udp.is_empty() {
        if !failed.is_empty() {
            println!(
                "DNS resolvers: {} do not answer on port 53 from here, lego uses {}",
                failed
                    .iter()
                    .map(|f| f.split(':').next().unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join(", "),
                udp.join(", ")
            );
        }
        return Ok((udp, false));
    }
    if !tcp.is_empty() {
        println!(
            "DNS resolvers: UDP port 53 is blocked from here, lego asks {} over TCP",
            tcp.join(", ")
        );
        return Ok((tcp, true));
    }
    bail!(
        "no public DNS resolver answers on port 53 (UDP or TCP) from this machine \
         (router, VPN or firewall blocks it):\n  {}",
        failed.join("\n  ")
    )
}

pub fn lego_args(cfg: &PeerConfig, resolvers: &[String], force: bool) -> Vec<String> {
    let server = if cfg.acme.staging {
        LE_STAGING
    } else {
        LE_PRODUCTION
    };
    let mut a: Vec<String> = vec![
        "run".into(),
        "--path".into(),
        "/data".into(),
        "--server".into(),
        server.into(),
        "--email".into(),
        cfg.acme.email.clone(),
        "--accept-tos".into(),
    ];
    for d in domains(cfg) {
        a.push("--domains".into());
        a.push(d);
    }
    a.extend([
        "--dns".into(),
        cfg.acme.provider.clone(),
        "--renew-days".into(),
        "30".into(),
        "--no-random-sleep".into(),
    ]);
    for r in resolvers {
        a.push("--dns.resolvers".into());
        a.push(r.clone());
    }
    if force {
        a.push("--renew-force".into());
    }
    a
}

pub fn obtain(
    project: &Path,
    cfg: &PeerConfig,
    rt: Runtime,
    force: bool,
    debug: bool,
) -> Result<()> {
    let manual = cfg.acme.provider == "manual";
    let tty = std::io::stdin().is_terminal();
    if manual && !tty {
        bail!("provider manual needs a terminal: you create the TXT record and press Enter (or use the dashboard: Certificate)");
    }
    let (mut c, _dns) = lego_command(project, cfg, rt, force, debug, if tty { "-it" } else { "" })?;
    if manual && domains(cfg).len() > 1 {
        println!(
            "two names ({}): lego shows TWO values for the same TXT record, one after the\n\
             other. Create the first, press Enter; then add the second (keep the first!) and\n\
             press Enter again.",
            domains(cfg).join(", ")
        );
    }
    if manual {
        println!(
            "lego shows a TXT record _acme-challenge.{}: create it at your DNS provider,\n\
             wait until it is visible (netbirdbuddy dns check --txt <value>), then press Enter.\n\
             Remove the record afterwards. lego first follows the CNAMEs (\"Found CNAME entry\");\n\
             if nothing shows up within a minute: Ctrl+C, then netbirdbuddy cert --debug.",
            cfg.fqdn()
        );
    }
    let status = c
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("cannot start {}", rt.bin()))?;
    if !status.success() {
        bail!("lego failed ({status}) – nothing changed for the proxy");
    }
    finish(project, cfg, &mut |l| println!("{l}"))
}

/// a TXT record lego asks for (provider manual)
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TxtRecord {
    pub name: String,
    pub value: String,
}

/// `_acme-challenge.x.example.org. 120 IN TXT "value"` (lego's manual provider)
pub fn parse_txt_line(l: &str) -> Option<TxtRecord> {
    let l = l.trim();
    let (head, rest) = l.split_once(" IN TXT ")?;
    let name = head
        .split_whitespace()
        .next()?
        .trim_end_matches('.')
        .to_string();
    let value = rest
        .trim()
        .strip_prefix('"')?
        .strip_suffix('"')?
        .to_string();
    if value == "..." || !name.contains("_acme-challenge") && !name.contains('.') {
        return None;
    }
    Some(TxtRecord { name, value })
}

/// lego without a terminal (dashboard): its output goes to `out`; with provider manual,
/// `confirm` is asked for every TXT record lego waits for (true: the record is in place,
/// go on; false: cancel)
pub fn obtain_piped(
    project: &Path,
    cfg: &PeerConfig,
    rt: Runtime,
    force: bool,
    out: &mut dyn FnMut(&str),
    confirm: &dyn Fn(&TxtRecord) -> bool,
) -> Result<()> {
    use std::io::{BufRead, Write};
    let manual = cfg.acme.provider == "manual";
    // -i keeps stdin open: lego reads the Enter from it
    let (mut c, _dns) = lego_command(
        project,
        cfg,
        rt,
        force,
        false,
        if manual { "-i" } else { "" },
    )?;
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot start {}", rt.bin()))?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let mut readers = vec![];
    for r in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for l in std::io::BufReader::new(r).lines().map_while(|l| l.ok()) {
                let _ = tx.send(l);
            }
        }));
    }
    drop(tx);
    let mut stdin = child.stdin.take();
    let mut last: Option<TxtRecord> = None;
    for l in rx {
        out(&l);
        if let Some(t) = parse_txt_line(&l) {
            last = Some(t);
        }
        if l.contains("Press 'Enter'") {
            let Some(t) = last.take() else { continue };
            if !confirm(&t) {
                let _ = child.kill();
                let _ = child.wait();
                bail!("cancelled – nothing changed for the proxy (remove the TXT record again)");
            }
            if let Some(s) = stdin.as_mut() {
                s.write_all(b"\n").context("cannot answer lego")?;
                s.flush()?;
            }
        }
    }
    for r in readers {
        let _ = r.join();
    }
    drop(stdin);
    let status = child.wait()?;
    if !status.success() {
        bail!("lego failed ({status}) – nothing changed for the proxy");
    }
    finish(project, cfg, out)
}

/// the lego container, ready to run; the returned LegoDns keeps a local DNS forwarder alive
fn lego_command(
    project: &Path,
    cfg: &PeerConfig,
    rt: Runtime,
    force: bool,
    debug: bool,
    interactive: &str,
) -> Result<(std::process::Command, LegoDns)> {
    let state = project.join(STATE_DIR);
    let lego_dir = state.join(LEGO_DIR);
    std::fs::create_dir_all(&lego_dir)?;
    crate::fsutil::set_mode(&lego_dir, 0o700)?;
    let manual = cfg.acme.provider == "manual";
    let env_file = state.join(ACME_ENV);
    if !manual && !env_file.is_file() {
        bail!(
            "{} is missing: the credentials of the DNS provider {} (netbirdbuddy dns credentials)",
            env_file.display(),
            cfg.acme.provider
        );
    }
    let (crt0, _) = cert_files(project, cfg);
    let renames = crt0.is_file() && needs_new_domains(project, cfg);
    let force = force || renames;
    if renames {
        println!(
            "the certificate gets new names ({}): requesting a new one",
            domains(cfg).join(", ")
        );
    }
    let lego_abs = std::fs::canonicalize(&lego_dir)?;
    let mut c = rt.command();
    // host network: lego only talks outwards (ACME, DNS resolvers, provider API). On the
    // container bridge, DNS on port 53 can be dropped by host firewalls (a VPN client such as
    // NetBird filters forwarded traffic) while HTTPS still works: lego then waits in silence.
    c.arg("run").arg("--rm").arg("--network").arg("host");
    if !interactive.is_empty() {
        c.arg(interactive);
    }
    if rt == Runtime::Docker {
        // the files belong to whoever runs netbirdbuddy, not to root
        if let Some((uid, gid)) = crate::templates::owner(&lego_abs) {
            c.arg("--user").arg(format!("{uid}:{gid}"));
        }
    }
    c.arg("-v").arg(format!(
        "{}:/data{}",
        lego_abs.display(),
        rt.shared_mount_suffix(false)
    ));
    if !manual {
        c.arg("--env-file").arg(&env_file);
    }
    let dns = lego_dns(cfg)?;
    if dns.tcp_only {
        c.arg("-e").arg("LEGO_EXPERIMENTAL_DNS_TCP_ONLY=true");
    }
    if manual {
        // a person edits the zone: give the record time to show up (lego polls meanwhile)
        c.arg("-e").arg("MANUAL_PROPAGATION_TIMEOUT=900");
        c.arg("-e").arg("MANUAL_POLLING_INTERVAL=10");
    }
    if debug {
        // a root flag of lego: as environment variable it works after `run` as well
        c.arg("-e").arg("LEGO_LOG_LEVEL=debug");
    }
    c.arg(&cfg.images.lego)
        .args(lego_args(cfg, &dns.resolvers, force));
    if dns.authoritative {
        // check the TXT record at the authoritative servers only: a resolver may serve an old
        // value from its cache until the TTL runs out
        c.arg("--dns.propagation.disable-rns");
    }
    Ok((c, dns))
}

/// after lego: key private, names noted, route rewritten (Traefik reloads)
fn finish(project: &Path, cfg: &PeerConfig, out: &mut dyn FnMut(&str)) -> Result<()> {
    let (crt, key) = cert_files(project, cfg);
    if !crt.is_file() || !key.is_file() {
        bail!("lego finished, but {} is missing", crt.display());
    }
    crate::fsutil::set_mode(&key, 0o600)?;
    crate::fsutil::write_atomic(
        &domains_marker(project),
        domains(cfg).join(",").as_bytes(),
        None,
    )?;
    crate::project::write_route(project, cfg)?;
    out(&format!("certificate: {}", crt.display()));
    if cfg.acme.staging {
        out("(Let's Encrypt staging: browsers do not trust it. Set acme.staging: false, then renew)");
    }
    Ok(())
}

// --- what the certificate says ----------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize)]
pub struct CertInfo {
    pub exists: bool,
    /// valid until (RFC 3339), empty when unknown
    pub not_after: String,
    pub days_left: i64,
    /// the names the peer needs (fqdn, *.fqdn with the gate)
    pub names: Vec<String>,
    /// the existing certificate lacks one of them
    pub missing_names: bool,
    pub staging: bool,
}

pub fn info(project: &Path, cfg: &PeerConfig) -> CertInfo {
    let (crt, _) = cert_files(project, cfg);
    let mut i = CertInfo {
        exists: crt.is_file(),
        not_after: String::new(),
        days_left: -1,
        names: domains(cfg),
        missing_names: false,
        staging: cfg.acme.staging,
    };
    if !i.exists {
        return i;
    }
    i.missing_names = needs_new_domains(project, cfg);
    if let Some(t) = std::fs::read_to_string(&crt)
        .ok()
        .and_then(|pem| not_after(&pem))
    {
        let now = time::OffsetDateTime::now_utc();
        i.days_left = (t - now).whole_days();
        i.not_after = t
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
    }
    i
}

fn b64(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// one DER element: (tag, content, rest)
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for k in 0..n {
            len = (len << 8) | *b.get(2 + k)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, b.get(hdr..end)?, b.get(end..)?))
}

/// notAfter of the first certificate in a PEM file (the leaf)
pub fn not_after(pem: &str) -> Option<time::OffsetDateTime> {
    let body: String = pem
        .split("-----BEGIN CERTIFICATE-----")
        .nth(1)?
        .split("-----END CERTIFICATE-----")
        .next()?
        .to_string();
    let d = b64(&body)?;
    let (_, cert, _) = der(&d)?; // Certificate SEQUENCE
    let (_, tbs, _) = der(cert)?; // TBSCertificate SEQUENCE
    let mut rest = tbs;
    let (tag, _, r) = der(rest)?;
    rest = if tag == 0xa0 { r } else { rest }; // [0] version
    let (_, _, r) = der(rest)?; // serial
    let (_, _, r) = der(r)?; // signature algorithm
    let (_, _, r) = der(r)?; // issuer
    let (_, validity, _) = der(r)?;
    let (_, _, r) = der(validity)?; // notBefore
    let (tag, t, _) = der(r)?; // notAfter
    let t = std::str::from_utf8(t).ok()?;
    let full = match tag {
        0x17 if t.len() == 13 => {
            let yy: i32 = t[..2].parse().ok()?;
            format!("{}{}", if yy >= 50 { 19 } else { 20 }, t)
        }
        0x18 if t.len() == 15 => t.to_string(),
        _ => return None,
    };
    let n = |a: usize, b: usize| full.get(a..b)?.parse::<u32>().ok();
    let date = time::Date::from_calendar_date(
        n(0, 4)? as i32,
        time::Month::try_from(n(4, 6)? as u8).ok()?,
        n(6, 8)? as u8,
    )
    .ok()?;
    let tm = time::Time::from_hms(n(8, 10)? as u8, n(10, 12)? as u8, n(12, 14)? as u8).ok()?;
    Some(time::PrimitiveDateTime::new(date, tm).assume_utc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    #[test]
    fn args() {
        let mut c = sample();
        let a = lego_args(&c, &c.acme.resolvers, false);
        assert!(a
            .windows(2)
            .any(|w| w == ["--domains", "wiki.nb.example.org"]));
        // the gate (on for web): the wildcard for id.<fqdn>
        assert!(a
            .windows(2)
            .any(|w| w == ["--domains", "*.wiki.nb.example.org"]));
        let mut off = sample();
        off.gate.enabled = Some(false);
        assert_eq!(domains(&off), ["wiki.nb.example.org"]);
        assert!(a.windows(2).any(|w| w == ["--dns", "cloudflare"]));
        assert!(a.contains(&LE_PRODUCTION.to_string()));
        assert!(!a.contains(&"--renew-force".to_string()));
        c.acme.staging = true;
        let a = lego_args(&c, &c.acme.resolvers, true);
        assert!(a.contains(&LE_STAGING.to_string()) && a.contains(&"--renew-force".to_string()));
    }

    #[test]
    fn txt_lines() {
        let t =
            parse_txt_line("_acme-challenge.wiki.nb.example.org. 120 IN TXT \"Xy-Z_123\"").unwrap();
        assert_eq!(t.name, "_acme-challenge.wiki.nb.example.org");
        assert_eq!(t.value, "Xy-Z_123");
        // after a CNAME: the delegated name
        assert_eq!(
            parse_txt_line("wiki.acme.other.net. 120 IN TXT \"v\"")
                .unwrap()
                .name,
            "wiki.acme.other.net"
        );
        assert!(parse_txt_line("_acme-challenge.x.org. 120 IN TXT \"...\"").is_none());
        assert!(parse_txt_line("lego: Press 'Enter' when you are done").is_none());
    }

    const TEST_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBCjCBsqADAgECAgID6DAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDDAR0ZXN0MB4X\nDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowDzENMAsGA1UEAwwEdGVzdDBZ\nMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEWoLn7lyYhuDZuDc6frGluNTz/Tq9gL\nbBGx2a+upiAS+/ig9f/3PWjsjcjhHUFHt7AKRBW8ahIm6+0CAlhP6SQwCgYIKoZI\nzj0EAwIDRwAwRAIgES9MDni/bMG1RovS1y/m46omcUJ6EV7c80V5O63UHw0CIByk\nkoxKgt5U3WfWdv79rX2FyEV1vMz5ZiQHtr6FJc7E\n-----END CERTIFICATE-----\n";

    #[test]
    fn cert_expiry() {
        // a self-signed test certificate, valid until 2036-01-01 00:00:00 UTC
        let t = not_after(TEST_PEM).unwrap();
        assert_eq!((t.year(), u8::from(t.month()), t.day()), (2036, 1, 1));
        assert!(not_after("no certificate").is_none());
    }
}
