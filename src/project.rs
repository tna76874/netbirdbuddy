//! Applying the peer configuration to the project directory: overlay, route, private env
//! files, COMPOSE_FILE in .env. Only files of netbirdbuddy are written; the compose file of
//! the project is backed up once (init) and never changed.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use crate::compose::Project;
use crate::config::{PeerConfig, OVERLAY_FILE, STATE_DIR};
use crate::overlay::{self, ACME_ENV, NETBIRD_ENV, TRAEFIK_DIR};
use crate::{envfile, fsutil};

/// .env key that remembers the COMPOSE_FILE value before netbirdbuddy
const ORIG_KEY: &str = "compose_file.orig";

pub fn load_project(dir: &Path, cfg: &PeerConfig) -> Result<Project> {
    // later files override earlier ones; services can be spread over several files
    let mut merged: Option<serde_yaml::Value> = None;
    for f in &cfg.compose_files {
        let p = Project::load(&dir.join(f))?;
        merged = Some(match merged {
            None => p.doc,
            Some(mut base) => {
                merge(&mut base, p.doc);
                base
            }
        });
    }
    Ok(Project {
        doc: merged.context("no compose file")?,
    })
}

fn merge(base: &mut serde_yaml::Value, over: serde_yaml::Value) {
    use serde_yaml::Value;
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(slot) => merge(slot, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (slot, v) => *slot = v,
    }
}

pub fn write_route(dir: &Path, cfg: &PeerConfig) -> Result<()> {
    let route = overlay::traefik_route(cfg)?;
    let path = dir
        .join(STATE_DIR)
        .join(TRAEFIK_DIR)
        .join(format!("{}.yml", cfg.name));
    // a timestamp makes every write a change, so Traefik reloads (new certificate)
    let body = format!("# written {}\n{route}", fsutil::now_rfc3339());
    fsutil::write_atomic(&path, body.as_bytes(), None)
}

pub fn apply(dir: &Path, cfg: &PeerConfig) -> Result<Vec<String>> {
    // CrowdSec's web UI gets a host port once (saved in peer.yml)
    let chosen = crate::crowdsec::ensure_ui_port(dir, cfg)?;
    let cfg = chosen.as_ref().unwrap_or(cfg);
    let project = load_project(dir, cfg)?;
    let mut notes = vec![];
    let state = dir.join(STATE_DIR);
    fs::create_dir_all(&state)?;
    fsutil::set_mode(&state, 0o700)?;

    let overlay_text = overlay::render(cfg, &project)?;
    fsutil::write_atomic(&dir.join(OVERLAY_FILE), overlay_text.as_bytes(), None)?;
    // stale routes of an earlier name
    let tdir = state.join(TRAEFIK_DIR);
    if tdir.is_dir() {
        for e in fs::read_dir(&tdir)?.flatten() {
            if e.file_name() != std::ffi::OsString::from(format!("{}.yml", cfg.name)) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    write_route(dir, cfg)?;
    fsutil::write_atomic(
        &state.join(overlay::WATCH_SCRIPT),
        overlay::WATCH_SH.as_bytes(),
        Some(0o644),
    )?;
    // mounted by the proxy: must exist before compose up, or docker creates it as root
    let certs = state.join(crate::config::LEGO_DIR).join("certificates");
    fs::create_dir_all(&certs)?;
    fsutil::set_mode(&state.join(crate::config::LEGO_DIR), 0o700)?;

    // secrets: created empty and private; never overwritten here
    let nb_env = state.join(NETBIRD_ENV);
    if !nb_env.exists() {
        fsutil::write_atomic(
            &nb_env,
            b"# setup key from the hub admin: netbirdbuddy setup-key <KEY>\nNB_SETUP_KEY=\n",
            Some(0o600),
        )?;
    }
    if envfile::get(&nb_env, "NB_SETUP_KEY")
        .unwrap_or_default()
        .is_empty()
    {
        notes.push("no setup key yet: send the peer request (netbirdbuddy export), then netbirdbuddy import <name>.json (or netbirdbuddy setup-key <KEY>)".into());
    }
    let acme_env = state.join(ACME_ENV);
    if cfg.acme.provider != "manual" && !acme_env.exists() {
        fsutil::write_atomic(
            &acme_env,
            b"# credentials of the DNS provider (lego)\n",
            Some(0o600),
        )?;
        notes.push(format!(
            "{} is empty: netbirdbuddy dns credentials",
            acme_env.display()
        ));
    }
    if cfg.gate.on(cfg.profile) {
        // Pocket ID and oauth2-proxy read these at start; created once, never shown
        crate::gate::ensure_secrets(&state)?;
        let (crt, _) = crate::cert::cert_files(dir, cfg);
        if crt.is_file() && crate::cert::needs_new_domains(dir, cfg) {
            notes.push(format!(
                "the gate needs https://{} in the certificate: netbirdbuddy cert (gets *.{} with the same DNS-01 record)",
                crate::gate::id_fqdn(cfg),
                cfg.fqdn()
            ));
        }
    }
    crate::crowdsec::write_files(dir, cfg)?;
    if cfg.client_mode() == crate::config::ClientMode::Kernel
        && cfg.mode != crate::config::ClientMode::Kernel
    {
        notes.push(
            "the request log runs NetBird as kernel client (NET_ADMIN, /dev/net/tun): only then \
             Traefik sees the address of each device. Without /dev/net/tun on this machine: \
             logging.access: false in peer.yml"
                .into(),
        );
    }
    let gi = state.join(".gitignore");
    if !gi.exists() {
        fsutil::write_atomic(
            &gi,
            b"# secrets, certificates and data never go into git\n*.env\nlego/\nbackup/\ncrowdsec/\ndata/\n",
            None,
        )?;
    } else {
        let mut s = fs::read_to_string(&gi)?;
        let mut changed = false;
        for want in ["crowdsec/", "data/"] {
            if !s.lines().any(|l| l.trim() == want) {
                s.push_str(&format!("{want}\n"));
                changed = true;
            }
        }
        if changed {
            fsutil::write_atomic(&gi, s.as_bytes(), None)?;
        }
    }

    // COMPOSE_FILE: plain `docker compose up` uses the overlay
    let env = dir.join(".env");
    let orig_store = state.join(ORIG_KEY);
    let current = envfile::get(&env, "COMPOSE_FILE");
    let files: Vec<String> = match &current {
        Some(v) if v.split([':', ';']).any(|f| f == OVERLAY_FILE) => {
            v.split([':', ';']).map(String::from).collect()
        }
        Some(v) if !v.is_empty() => {
            if !orig_store.exists() {
                fsutil::write_atomic(&orig_store, v.as_bytes(), None)?;
            }
            let mut f: Vec<String> = v.split([':', ';']).map(String::from).collect();
            f.push(OVERLAY_FILE.into());
            f
        }
        _ => {
            let mut f = cfg.compose_files.clone();
            f.push(OVERLAY_FILE.into());
            f
        }
    };
    if env.exists() {
        fsutil::backup(&env, &state.join("backup"))?;
    }
    envfile::set(
        &env,
        &[
            ("COMPOSE_FILE", &files.join(":")),
            ("COMPOSE_PATH_SEPARATOR", ":"),
        ],
        0o600,
    )?;
    Ok(notes)
}

/// remove what netbirdbuddy added to the project (the state dir with keys and
/// certificates stays unless `purge`)
pub fn restore(dir: &Path, purge: bool) -> Result<Vec<String>> {
    let mut done = vec![];
    let overlay_file = dir.join(OVERLAY_FILE);
    if overlay_file.exists() {
        fs::remove_file(&overlay_file)?;
        done.push(format!("removed {OVERLAY_FILE}"));
    }
    let state = dir.join(STATE_DIR);
    let env = dir.join(".env");
    let orig = fs::read_to_string(state.join(ORIG_KEY)).ok();
    match orig {
        Some(v) => {
            envfile::set(&env, &[("COMPOSE_FILE", v.trim())], 0o600)?;
            envfile::remove(&env, &["COMPOSE_PATH_SEPARATOR"], 0o600)?;
            done.push("COMPOSE_FILE in .env restored".into());
        }
        None => {
            envfile::remove(&env, &["COMPOSE_FILE", "COMPOSE_PATH_SEPARATOR"], 0o600)?;
            done.push("COMPOSE_FILE removed from .env".into());
        }
    }
    if purge {
        if !state.is_dir() {
            bail!("{} does not exist", state.display());
        }
        fs::remove_dir_all(&state)?;
        done.push(format!(
            "removed {STATE_DIR}/ (peer identity in the volume stays: docker volume rm …-netbird)"
        ));
    } else {
        done.push(format!(
            "kept {STATE_DIR}/ (configuration, setup key, certificate, backups)"
        ));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    #[test]
    fn apply_and_restore() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        fs::write(
            dir.join("compose.yaml"),
            "services:\n  app:\n    image: nginx\n    ports: ['8080:8080']\n",
        )
        .unwrap();
        fs::write(dir.join(".env"), "FOO=1\n").unwrap();
        let cfg = sample();
        let notes = apply(dir, &cfg).unwrap();
        assert!(notes.iter().any(|n| n.contains("setup key")));
        assert!(dir.join(OVERLAY_FILE).is_file());
        assert!(dir.join(".netbirdbuddy/traefik/wiki.yml").is_file());
        assert_eq!(
            envfile::get(&dir.join(".env"), "COMPOSE_FILE").unwrap(),
            "compose.yaml:compose.netbird.yml"
        );
        assert_eq!(envfile::get(&dir.join(".env"), "FOO").unwrap(), "1");
        // idempotent
        apply(dir, &cfg).unwrap();
        assert_eq!(
            envfile::get(&dir.join(".env"), "COMPOSE_FILE").unwrap(),
            "compose.yaml:compose.netbird.yml"
        );
        // the user's compose file is untouched
        assert!(fs::read_to_string(dir.join("compose.yaml"))
            .unwrap()
            .contains("8080:8080"));
        restore(dir, false).unwrap();
        assert!(!dir.join(OVERLAY_FILE).exists());
        assert!(envfile::get(&dir.join(".env"), "COMPOSE_FILE").is_none());
        assert_eq!(envfile::get(&dir.join(".env"), "FOO").unwrap(), "1");
    }

    #[test]
    fn keeps_users_compose_file_list() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        fs::write(
            dir.join("compose.yaml"),
            "services:\n  app: {image: nginx}\n",
        )
        .unwrap();
        fs::write(
            dir.join("compose.prod.yaml"),
            "services:\n  app: {restart: always}\n",
        )
        .unwrap();
        fs::write(
            dir.join(".env"),
            "COMPOSE_FILE=compose.yaml:compose.prod.yaml\n",
        )
        .unwrap();
        apply(dir, &sample()).unwrap();
        assert_eq!(
            envfile::get(&dir.join(".env"), "COMPOSE_FILE").unwrap(),
            "compose.yaml:compose.prod.yaml:compose.netbird.yml"
        );
        restore(dir, false).unwrap();
        assert_eq!(
            envfile::get(&dir.join(".env"), "COMPOSE_FILE").unwrap(),
            "compose.yaml:compose.prod.yaml"
        );
    }
}
