//! All peers of this machine (`~/.config/netbirdbuddy/registry.yml`): netbirdbuddy notes every
//! project it sets up (init, new, import, up, apply; or `netbirdbuddy register`), so that
//! `netbirdbuddy ls`, `ctl`, backups and the dashboard work on all of them.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::config::{self, PeerConfig};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    /// absolute project directory
    pub dir: PathBuf,
    /// stopped on purpose (`netbirdbuddy ctl stop`, dashboard): shown as stopped, not down
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub peers: Vec<Entry>,
}

pub fn path() -> Option<PathBuf> {
    crate::runtime::config_dir().map(|d| d.join("registry.yml"))
}

pub fn load() -> Result<Registry> {
    let Some(p) = path() else {
        return Ok(Registry::default());
    };
    match std::fs::read_to_string(&p) {
        Ok(s) => serde_yaml::from_str(&s).with_context(|| format!("{} is broken", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", p.display())),
    }
}

pub fn save(r: &Registry) -> Result<()> {
    let p = path().context("no home directory")?;
    let body = format!(
        "# peers of this machine (netbirdbuddy register / unregister)\n{}",
        serde_yaml::to_string(r)?
    );
    crate::fsutil::write_atomic(&p, body.as_bytes(), Some(0o600))
}

fn absolute(dir: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(dir).with_context(|| format!("{} does not exist", dir.display()))
}

impl Registry {
    pub fn get(&self, name: &str) -> Result<&Entry> {
        self.peers.iter().find(|e| e.name == name).with_context(|| {
            format!(
                "no peer {name:?} on this machine (netbirdbuddy ls; netbirdbuddy register -C <dir>)"
            )
        })
    }

    pub fn get_mut(&mut self, name: &str) -> Result<&mut Entry> {
        self.peers
            .iter_mut()
            .find(|e| e.name == name)
            .with_context(|| format!("no peer {name:?} on this machine (netbirdbuddy ls)"))
    }

    /// add or update; a name belongs to one directory
    pub fn add(&mut self, name: &str, dir: &Path) -> Result<bool> {
        let dir = absolute(dir)?;
        if let Some(e) = self.peers.iter_mut().find(|e| e.name == name) {
            if e.dir == dir {
                return Ok(false);
            }
            if e.dir
                .join(config::STATE_DIR)
                .join(config::CONFIG_FILE)
                .is_file()
            {
                bail!(
                    "the name {name:?} is already used by {} (netbirdbuddy unregister {name} first)",
                    e.dir.display()
                );
            }
            e.dir = dir;
            return Ok(true);
        }
        // the same directory under an old name (peer renamed)
        self.peers.retain(|e| e.dir != dir);
        self.peers.push(Entry {
            name: name.into(),
            dir,
            stopped: false,
        });
        self.peers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(true)
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let n = self.peers.len();
        self.peers.retain(|e| e.name != name);
        n != self.peers.len()
    }
}

/// note the project in the registry (quietly; a failure is only a warning)
pub fn note(dir: &Path, cfg: &PeerConfig) {
    let res = (|| -> Result<bool> {
        let mut r = load()?;
        let changed = r.add(&cfg.name, dir)?;
        if changed {
            save(&r)?;
        }
        Ok(changed)
    })();
    match res {
        Ok(true) => println!(
            "registered as {:?} on this machine (netbirdbuddy ls, netbirdbuddy dashboard)",
            cfg.name
        ),
        Ok(false) => {}
        Err(e) => eprintln!("warning: not registered: {e:#}"),
    }
}

/// mark the peer as stopped on purpose (down) or not (up); quietly
pub fn set_stopped(name: &str, stopped: bool) {
    let _ = (|| -> Result<()> {
        let mut r = load()?;
        if let Ok(e) = r.get_mut(name) {
            if e.stopped != stopped {
                e.stopped = stopped;
                save(&r)?;
            }
        }
        Ok(())
    })();
}

/// the entry and its peer.yml
pub fn open(name: &str) -> Result<(Entry, PeerConfig)> {
    let r = load()?;
    let e = r.get(name)?.clone();
    let cfg = config::load(&e.dir)?;
    Ok((e, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_rename_remove() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let mut r = Registry::default();
        assert!(r.add("wiki", a.path()).unwrap());
        assert!(!r.add("wiki", a.path()).unwrap());
        // same dir, new name: replaces the old entry
        assert!(r.add("wiki2", a.path()).unwrap());
        assert_eq!(r.peers.len(), 1);
        assert_eq!(r.peers[0].name, "wiki2");
        // name of a live project elsewhere: refused
        std::fs::create_dir_all(a.path().join(config::STATE_DIR)).unwrap();
        std::fs::write(
            a.path().join(config::STATE_DIR).join(config::CONFIG_FILE),
            "x",
        )
        .unwrap();
        assert!(r.add("wiki2", b.path()).is_err());
        assert!(r.remove("wiki2"));
        assert!(!r.remove("wiki2"));
        assert!(r.get("nope").is_err());
    }
}
