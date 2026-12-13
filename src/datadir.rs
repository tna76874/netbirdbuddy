//! All data of the peer lives in its folder: `.netbirdbuddy/data/<part>`, bind-mounted into
//! the containers (NetBird identity, Pocket ID, request log, CrowdSec). The folder alone is
//! the whole peer: `netbirdbuddy archive`, backups, moving it.
//!
//! Before every `compose up` (control::compose) the folders are prepared:
//! - missing or empty and an old named volume of an earlier netbirdbuddy exists (`<name>-netbird`,
//!   ...): its content is copied over once, owners kept (the NetBird identity must not get lost:
//!   a one-off setup key is used up). The old volume stays until it is removed by hand.
//! - a container that does not run as root (Pocket ID: 65532) gets its folder.
//!
//! Both happen in a helper container (root inside: reads volumes and files of container users,
//! rootless podman in its user namespace, docker as root), no sudo.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::config::{PeerConfig, STATE_DIR};
use crate::runtime::Runtime;

pub const DATA_DIR: &str = "data";

/// one data folder of the overlay
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// folder name below .netbirdbuddy/data
    pub key: &'static str,
    /// the named volume of netbirdbuddy before 0.3 (migrated once)
    pub old_volume: String,
    /// uid:gid the container writes as (None: root)
    pub owner: Option<&'static str>,
}

/// the folder as compose sees it (relative to the project)
pub fn mount(key: &str) -> String {
    format!("./{STATE_DIR}/{DATA_DIR}/{key}")
}

pub fn path(dir: &Path, key: &str) -> PathBuf {
    dir.join(STATE_DIR).join(DATA_DIR).join(key)
}

/// the parts the configuration uses
pub fn parts(cfg: &PeerConfig) -> Vec<Part> {
    let n = &cfg.name;
    let mut v = vec![Part {
        key: "netbird",
        old_volume: format!("{n}-netbird"),
        owner: None,
    }];
    if cfg.gate.on(cfg.profile) {
        v.push(Part {
            key: "gate",
            old_volume: format!("{n}-gate"),
            // Pocket ID's image runs as 65532 (nonroot)
            owner: Some("65532:65532"),
        });
    }
    if cfg.logging.access {
        v.push(Part {
            key: "logs",
            old_volume: format!("{n}-logs"),
            owner: None,
        });
    }
    if cfg.crowdsec.enabled {
        for (key, vol) in [
            ("crowdsec-db", "crowdsec-db"),
            ("crowdsec-config", "crowdsec-config"),
            ("crowdsec-ui", "crowdsec-ui"),
        ] {
            v.push(Part {
                key,
                old_volume: format!("{n}-{vol}"),
                owner: None,
            });
        }
    }
    v
}

fn empty(p: &Path) -> bool {
    std::fs::read_dir(p).map_or(true, |mut d| d.next().is_none())
}

fn volume_exists(rt: Runtime, vol: &str) -> bool {
    rt.command()
        .args(["volume", "inspect", vol])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// a shell command in the helper container with the given mounts
fn helper(rt: Runtime, mounts: &[String], script: &str) -> Result<()> {
    helper_out(rt, mounts, script).map(|_| ())
}

fn helper_out(rt: Runtime, mounts: &[String], script: &str) -> Result<String> {
    let mut c = rt.command();
    c.args([
        "run",
        "--rm",
        "--network",
        "none",
        "--security-opt",
        "label=disable",
    ]);
    c.args(crate::archive::ROOT_IN_DEFAULT_USERNS);
    for m in mounts {
        c.args(["-v", m]);
    }
    c.args([crate::archive::TAR_IMAGE, "sh", "-c", script]);
    let o = c
        .stdin(Stdio::null())
        .output()
        .context("helper container")?;
    if !o.status.success() {
        bail!(
            "helper container: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&o.stdout).to_string())
}

/// what prepare did (for the output)
#[derive(Debug, Default)]
pub struct Prepared {
    pub migrated: Vec<String>,
    pub notes: Vec<String>,
}

/// keys already moved from their old volume (never twice: the old volume stays until removed)
const MIGRATED: &str = ".migrated";

/// the compose project name (docker compose and podman compose prefix volumes with it)
fn project_name(rt: Runtime, dir: &Path) -> Option<String> {
    let out = crate::control::compose(rt, dir, &["config", "--format", "json"]).ok()?;
    let start = out.find('{')?;
    let v: serde_json::Value = serde_json::Deserializer::from_str(&out[start..])
        .into_iter::<serde_json::Value>()
        .next()?
        .ok()?;
    v.get("name")?.as_str().map(String::from)
}

/// the old named volume of a part. Compose names it <project>_<key>; found by its compose
/// labels, else by those two names
pub fn find_old_volume(rt: Runtime, project: Option<&str>, key: &str) -> Option<String> {
    let mut c = rt.command();
    c.args([
        "volume",
        "ls",
        "-q",
        "--filter",
        &format!("label=com.docker.compose.volume={key}"),
    ]);
    if let Some(p) = project {
        c.args(["--filter", &format!("label=com.docker.compose.project={p}")]);
    }
    if let Ok(o) = c.stdin(Stdio::null()).output() {
        if o.status.success() {
            if let Some(v) = String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
            {
                return Some(v.to_string());
            }
        }
    }
    let mut names = vec![];
    if let Some(p) = project {
        names.push(format!("{p}_{key}"));
    }
    names.push(key.to_string());
    names.into_iter().find(|n| volume_exists(rt, n))
}

/// create the data folders, move old volumes in once, set owners (before compose up)
pub fn prepare(rt: Runtime, dir: &Path, cfg: &PeerConfig) -> Result<Prepared> {
    let dir = dir.canonicalize()?;
    let data = dir.join(STATE_DIR).join(DATA_DIR);
    std::fs::create_dir_all(&data).with_context(|| format!("{}", data.display()))?;
    let marker = data.join(MIGRATED);
    let mut moved: Vec<String> = std::fs::read_to_string(&marker)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let parts = parts(cfg);
    // old volumes still to move (only looked for while a part is not marked)
    let mut pending = vec![];
    if parts.iter().any(|p| !moved.contains(&p.old_volume)) {
        let project = project_name(rt, &dir);
        for p in &parts {
            if moved.contains(&p.old_volume) {
                continue;
            }
            match find_old_volume(rt, project.as_deref(), &p.old_volume) {
                Some(v) => pending.push((p.clone(), v)),
                // none: nothing to move, now or later (no search at every start)
                None => moved.push(p.old_volume.clone()),
            }
        }
        if pending.is_empty() {
            crate::fsutil::write_atomic(&marker, (moved.join("\n") + "\n").as_bytes(), None)?;
        }
    }
    let mut done = Prepared::default();
    if !pending.is_empty() {
        // nothing may write into the folders meanwhile
        let _ = crate::control::compose(rt, &dir, &["stop"]);
    }
    let stamp = crate::fsutil::timestamp();
    for (p, vol) in &pending {
        // what is there already (e.g. a start without the old data) goes aside, not away
        let script = format!(
            "set -e; k={key}; if [ -d /d/$k ] && [ -n \"$(ls -A /d/$k)\" ]; then \
             mv /d/$k /d/$k.before-move-{stamp}; echo aside; fi; mkdir -p /d/$k; cp -a /from/. /d/$k/",
            key = p.key
        );
        let out = helper_out(
            rt,
            &[format!("{vol}:/from:ro"), format!("{}:/d", data.display())],
            &script,
        )
        .with_context(|| format!("moving volume {vol} into {}", path(&dir, p.key).display()))?;
        if out.contains("aside") {
            done.notes.push(format!(
                "{STATE_DIR}/{DATA_DIR}/{key} had other content (a start without the old data): \
                 kept as {key}.before-move-{stamp}, can be removed",
                key = p.key
            ));
        }
        moved.push(p.old_volume.clone());
        crate::fsutil::write_atomic(&marker, (moved.join("\n") + "\n").as_bytes(), None)?;
        done.migrated.push(vol.clone());
    }
    for p in &parts {
        let host = path(&dir, p.key);
        let fresh = !host.exists() || empty(&host);
        std::fs::create_dir_all(&host).with_context(|| format!("{}", host.display()))?;
        if let (true, Some(owner)) = (fresh, p.owner) {
            helper(
                rt,
                &[format!("{}:/to", host.display())],
                &format!("chown {owner} /to && chmod 0750 /to"),
            )
            .with_context(|| format!("owner of {}", host.display()))?;
        }
    }
    if !done.migrated.is_empty() {
        done.notes.push(format!(
            "data moved into the folder ({STATE_DIR}/{DATA_DIR}/) from the volumes {}; once the \
             peer runs fine they can go: {} volume rm {}",
            done.migrated.join(", "),
            rt.bin(),
            done.migrated.join(" ")
        ));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_follow_the_config() {
        let mut cfg = crate::config::tests::sample();
        cfg.logging.access = false;
        cfg.crowdsec.enabled = false;
        cfg.gate.enabled = Some(false);
        let keys = |c: &PeerConfig| parts(c).iter().map(|p| p.key).collect::<Vec<_>>();
        assert_eq!(keys(&cfg), vec!["netbird"]);
        cfg.gate.enabled = Some(true);
        cfg.logging.access = true;
        cfg.crowdsec.enabled = true;
        assert_eq!(
            keys(&cfg),
            vec![
                "netbird",
                "gate",
                "logs",
                "crowdsec-db",
                "crowdsec-config",
                "crowdsec-ui"
            ]
        );
        let gate = parts(&cfg).into_iter().find(|p| p.key == "gate").unwrap();
        assert_eq!(gate.old_volume, "wiki-gate");
        assert_eq!(gate.owner, Some("65532:65532"));
        assert_eq!(mount("netbird"), "./.netbirdbuddy/data/netbird");
    }
}
