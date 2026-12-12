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

pub fn lego_args(cfg: &PeerConfig, force: bool) -> Vec<String> {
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
    for r in &cfg.acme.resolvers {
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
    if debug {
        // a root flag of lego: as environment variable it works after `run` as well
        c.arg("-e").arg("LEGO_LOG_LEVEL=debug");
    }
    c.arg(&cfg.images.lego).args(lego_args(cfg, force));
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
        let a = lego_args(&c, false);
        assert!(a
            .windows(2)
            .any(|w| w == ["--domains", "wiki.nb.example.org"]));
        assert!(a.windows(2).any(|w| w == ["--dns", "cloudflare"]));
        assert!(a.contains(&LE_PRODUCTION.to_string()));
        assert!(!a.contains(&"--renew-force".to_string()));
        c.acme.staging = true;
        let a = lego_args(&c, true);
        assert!(a.contains(&LE_STAGING.to_string()) && a.contains(&"--renew-force".to_string()));
    }
}
