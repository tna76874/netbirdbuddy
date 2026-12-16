//! Container runtime (docker or podman) and the user's global settings
//! (`~/.config/netbirdbuddy/config.yml`, or NETBIRDBUDDY_RUNTIME).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeChoice {
    /// docker if installed, else podman
    #[default]
    Auto,
    Docker,
    Podman,
}

impl std::str::FromStr for RuntimeChoice {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "docker" => Ok(Self::Docker),
            "podman" => Ok(Self::Podman),
            _ => Err(format!("unknown runtime {s:?} (auto, docker, podman)")),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Global {
    #[serde(default)]
    pub runtime: RuntimeChoice,
    /// local web page to control the peers (netbirdbuddy dashboard / daemon)
    #[serde(default)]
    pub dashboard: crate::dashboard::DashboardCfg,
    /// restic repositories for `netbirdbuddy backup`
    #[serde(default)]
    pub backup: crate::backup::BackupCfg,
}

/// ~/.config/netbirdbuddy (XDG_CONFIG_HOME, APPDATA)
pub fn config_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .map(|d| d.join("netbirdbuddy"))
}

/// ~/.local/share/netbirdbuddy (XDG_DATA_HOME, LOCALAPPDATA): the local restic repository
pub fn data_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .map(|d| d.join("netbirdbuddy"))
}

pub fn global_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("config.yml"))
}

/// the settings; a broken file is an error (it would be overwritten by the defaults)
pub fn load_global_checked() -> Result<Global> {
    let Some(p) = global_path() else {
        return Ok(Global::default());
    };
    match std::fs::read_to_string(&p) {
        Ok(s) if s.trim().is_empty() => Ok(Global::default()),
        Ok(s) => serde_yaml::from_str(&s).with_context(|| format!("{} is broken", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Global::default()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", p.display())),
    }
}

pub fn load_global() -> Global {
    load_global_checked().unwrap_or_else(|e| {
        eprintln!("warning: {e:#} – using the defaults");
        Global::default()
    })
}

pub fn save_global(g: &Global) -> Result<PathBuf> {
    let p = global_path().context("no home directory")?;
    let body = format!(
        "# netbirdbuddy settings of this machine (netbirdbuddy config …)\n{}",
        serde_yaml::to_string(g)?
    );
    crate::fsutil::write_atomic(&p, body.as_bytes(), Some(0o600))?;
    Ok(p)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runtime {
    Docker,
    Podman,
}

impl Runtime {
    pub fn bin(&self) -> &'static str {
        match self {
            Runtime::Docker => "docker",
            Runtime::Podman => "podman",
        }
    }

    /// private bind mount label (SELinux relabel on podman)
    pub fn mount_suffix(&self, ro: bool) -> &'static str {
        match (self, ro) {
            (Runtime::Podman, true) => ":ro,Z",
            (Runtime::Podman, false) => ":Z",
            (Runtime::Docker, true) => ":ro",
            (Runtime::Docker, false) => "",
        }
    }

    /// shared bind mount label for paths used by more than one container
    pub fn shared_mount_suffix(&self, ro: bool) -> &'static str {
        match (self, ro) {
            (Runtime::Podman, true) => ":ro,z",
            (Runtime::Podman, false) => ":z",
            (Runtime::Docker, true) => ":ro",
            (Runtime::Docker, false) => "",
        }
    }

    pub fn command(&self) -> Command {
        Command::new(self.bin())
    }

    pub fn compose(&self, project: &Path) -> Command {
        let mut c = self.command();
        c.arg("compose").current_dir(project);
        c
    }
}

fn installed(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// NETBIRDBUDDY_RUNTIME, else the global setting, else docker / podman (whichever exists)
pub fn detect() -> Result<Runtime> {
    let choice = match std::env::var("NETBIRDBUDDY_RUNTIME") {
        Ok(v) if !v.is_empty() => v.parse().map_err(anyhow::Error::msg)?,
        _ => load_global().runtime,
    };
    let rt = match choice {
        RuntimeChoice::Docker => Runtime::Docker,
        RuntimeChoice::Podman => Runtime::Podman,
        RuntimeChoice::Auto if installed("docker") => Runtime::Docker,
        RuntimeChoice::Auto if installed("podman") => Runtime::Podman,
        RuntimeChoice::Auto => bail!("neither docker nor podman found"),
    };
    if !installed(rt.bin()) {
        bail!("{} is configured but not installed", rt.bin());
    }
    Ok(rt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_mount_suffixes() {
        assert_eq!(Runtime::Podman.mount_suffix(false), ":Z");
        assert_eq!(Runtime::Podman.mount_suffix(true), ":ro,Z");
        assert_eq!(Runtime::Podman.shared_mount_suffix(false), ":z");
        assert_eq!(Runtime::Podman.shared_mount_suffix(true), ":ro,z");
        assert_eq!(Runtime::Docker.shared_mount_suffix(false), "");
        assert_eq!(Runtime::Docker.shared_mount_suffix(true), ":ro");
    }
}
