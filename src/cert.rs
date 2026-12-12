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
        "--domains".into(),
        cfg.fqdn(),
        "--dns".into(),
        cfg.acme.provider.clone(),
        "--renew-days".into(),
        "30".into(),
        "--no-random-sleep".into(),
    ];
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
    let state = project.join(STATE_DIR);
    let lego_dir = state.join(LEGO_DIR);
    std::fs::create_dir_all(&lego_dir)?;
    crate::fsutil::set_mode(&lego_dir, 0o700)?;
    let manual = cfg.acme.provider == "manual";
    let tty = std::io::stdin().is_terminal();
    if manual && !tty {
        bail!("provider manual needs a terminal: you create the TXT record and press Enter");
    }
    let env_file = state.join(ACME_ENV);
    if !manual && !env_file.is_file() {
        bail!(
            "{} is missing: the credentials of the DNS provider {} (netbirdbuddy init asks for them)",
            env_file.display(),
            cfg.acme.provider
        );
    }
    let lego_abs = std::fs::canonicalize(&lego_dir)?;
    let mut c = rt.command();
    // host network: lego only talks outwards (ACME, DNS resolvers, provider API). On the
    // container bridge, DNS on port 53 can be dropped by host firewalls (a VPN client such as
    // NetBird filters forwarded traffic) while HTTPS still works: lego then waits in silence.
    c.arg("run").arg("--rm").arg("--network").arg("host");
    if tty {
        c.arg("-it");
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
        rt.mount_suffix(false)
    ));
    if !manual {
        c.arg("--env-file").arg(&env_file);
    }
    let dns = lego_dns(cfg)?;
    let (resolvers, tcp_only) = (dns.resolvers.clone(), dns.tcp_only);
    if tcp_only {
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
        .args(lego_args(cfg, &resolvers, force));
    if dns.authoritative {
        // check the TXT record at the authoritative servers only: a resolver may serve an old
        // value from its cache until the TTL runs out
        c.arg("--dns.propagation.disable-rns");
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
    let (crt, key) = cert_files(project, cfg);
    if !crt.is_file() || !key.is_file() {
        bail!("lego finished, but {} is missing", crt.display());
    }
    crate::fsutil::set_mode(&key, 0o600)?;
    // rewrite the route: Traefik reloads its file provider and picks up the new files
    crate::project::write_route(project, cfg)?;
    println!("certificate: {}", crt.display());
    if cfg.acme.staging {
        println!("(Let's Encrypt staging: browsers do not trust it. Set acme.staging: false in peer.yml, then netbirdbuddy cert --force)");
    }
    Ok(())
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
        assert!(a.windows(2).any(|w| w == ["--dns", "cloudflare"]));
        assert!(a.contains(&LE_PRODUCTION.to_string()));
        assert!(!a.contains(&"--renew-force".to_string()));
        c.acme.staging = true;
        let a = lego_args(&c, &c.acme.resolvers, true);
        assert!(a.contains(&LE_STAGING.to_string()) && a.contains(&"--renew-force".to_string()));
    }
}
