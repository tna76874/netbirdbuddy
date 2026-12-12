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
}

pub fn global_path() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .map(|d| d.join("netbirdbuddy").join("config.yml"))
}

pub fn load_global() -> Global {
    global_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_yaml::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_global(g: &Global) -> Result<PathBuf> {
    let p = global_path().context("no home directory")?;
    crate::fsutil::write_atomic(&p, serde_yaml::to_string(g)?.as_bytes(), None)?;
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

    /// bind mount option suffix (SELinux relabel on podman)
    pub fn mount_suffix(&self, ro: bool) -> &'static str {
        match (self, ro) {
            (Runtime::Podman, true) => ":ro,Z",
            (Runtime::Podman, false) => ":Z",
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
