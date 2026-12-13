//! `netbirdbuddy service install|uninstall|status [--system]`: the dashboard as a systemd
//! service, optional.
//!
//!   default    user service (~/.config/systemd/user/netbirdbuddy-dashboard.service), linger on,
//!              so it runs at boot without a login
//!   --system   system service (/etc/systemd/system/…, run with sudo) for a device that only
//!              runs these peers: starts at boot after docker, runs as the calling user
//!              (SUDO_USER), who owns the registry and the projects
//!
//! The peers themselves need no service: compose starts them (restart: unless-stopped) and
//! their watch service reconnects them after an outage of the hub.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::Command;

pub const UNIT: &str = "netbirdbuddy-dashboard.service";
const SYSTEM_DIR: &str = "/etc/systemd/system";

fn user_unit_path() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("no home directory")?;
    Ok(base.join("systemd/user").join(UNIT))
}

/// the account a system service runs as, with its home directory
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub home: String,
}

pub fn unit_text(exe: &str, system: Option<&Account>) -> String {
    let (after, user, install) = match system {
        None => (
            "After=network-online.target docker.service podman.socket",
            String::new(),
            "default.target",
        ),
        Some(a) => (
            "After=network-online.target docker.service\nWants=docker.service",
            format!(
                // XDG_RUNTIME_DIR: rootless podman finds its socket and state there (docker
                // ignores it); the user manager keeps /run/user/<uid> while linger is on
                "User={}\nEnvironment=HOME={} XDG_RUNTIME_DIR=/run/user/{}\nWorkingDirectory={}\n",
                a.name, a.home, a.uid, a.home
            ),
            "multi-user.target",
        ),
    };
    format!(
        "# written by netbirdbuddy service install{}\n\
         [Unit]\n\
         Description=netbirdbuddy dashboard (local control of the NetBird peers)\n\
         {after}\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         {user}\
         ExecStart={exe} dashboard\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=true\n\
         \n\
         [Install]\n\
         WantedBy={install}\n",
        if system.is_some() { " --system" } else { "" }
    )
}

fn systemctl(system: bool, args: &[&str]) -> Result<bool> {
    let mut c = Command::new("systemctl");
    if !system {
        c.arg("--user");
    }
    let st = c
        .args(args)
        .status()
        .context("systemctl not found (no systemd: start `netbirdbuddy dashboard` yourself)")?;
    Ok(st.success())
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

/// SUDO_USER and its home directory (getent passwd)
fn sudo_account() -> Result<Account> {
    let name = std::env::var("SUDO_USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")
        .context("--system: run it with sudo as the user who owns the peers (sudo netbirdbuddy service install --system)")?;
    let o = Command::new("getent").args(["passwd", &name]).output()?;
    let line = String::from_utf8_lossy(&o.stdout);
    let f: Vec<&str> = line.trim().split(':').collect();
    let uid = f
        .get(2)
        .and_then(|u| u.parse().ok())
        .with_context(|| format!("no account {name}"))?;
    let home = f
        .get(5)
        .filter(|h| !h.is_empty())
        .with_context(|| format!("no home directory of {name}"))?
        .to_string();
    Ok(Account { name, uid, home })
}

pub fn run(action: &str, system: bool) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("only on Linux with systemd; elsewhere start `netbirdbuddy dashboard` yourself");
    }
    if system && !is_root() {
        bail!("--system writes {SYSTEM_DIR}: run it with sudo");
    }
    let path = if system {
        PathBuf::from(SYSTEM_DIR).join(UNIT)
    } else {
        user_unit_path()?
    };
    match action {
        "install" => {
            let exe = std::env::current_exe()?.canonicalize()?;
            let exe = exe.display().to_string();
            if exe.contains(char::is_whitespace) {
                bail!("the path of netbirdbuddy contains a space: {exe}");
            }
            let account = if system { Some(sudo_account()?) } else { None };
            crate::fsutil::write_atomic(
                &path,
                unit_text(&exe, account.as_ref()).as_bytes(),
                Some(0o644),
            )?;
            systemctl(system, &["daemon-reload"])?;
            if !systemctl(system, &["enable", "--now", UNIT])? {
                bail!("systemctl enable --now {UNIT} failed");
            }
            println!("{} written and started", path.display());
            if !system {
                // without linger the user's services stop at logout and start only at login
                let user = std::env::var("USER").unwrap_or_default();
                let linger = Command::new("loginctl")
                    .args(["enable-linger", &user])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !linger {
                    println!(
                        "note: run `sudo loginctl enable-linger {user}` so it also runs without a login"
                    );
                }
            } else if let Some(a) = &account {
                // podman needs the account's user manager (/run/user/<uid>) at boot
                let _ = Command::new("loginctl")
                    .args(["enable-linger", &a.name])
                    .status();
                println!(
                    "runs as {} (registry and settings in {}/.config/netbirdbuddy)",
                    a.name, a.home
                );
            }
            let c = crate::runtime::load_global().dashboard;
            println!("dashboard: http://{}", c.bind);
            Ok(())
        }
        "uninstall" => {
            let _ = systemctl(system, &["disable", "--now", UNIT]);
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            systemctl(system, &["daemon-reload"])?;
            println!("{UNIT} removed");
            Ok(())
        }
        _ => {
            systemctl(system, &["status", "--no-pager", UNIT])?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        let t = unit_text("/usr/local/bin/netbirdbuddy", None);
        assert!(t.contains("ExecStart=/usr/local/bin/netbirdbuddy dashboard"));
        assert!(t.contains("WantedBy=default.target"));
        assert!(!t.contains("User="));
        let a = Account {
            name: "anna".into(),
            uid: 1000,
            home: "/home/anna".into(),
        };
        let s = unit_text("/usr/local/bin/netbirdbuddy", Some(&a));
        assert!(s.contains("User=anna\nEnvironment=HOME=/home/anna XDG_RUNTIME_DIR=/run/user/1000"));
        assert!(s.contains("WantedBy=multi-user.target"));
        assert!(s.contains("After=network-online.target docker.service"));
    }
}
