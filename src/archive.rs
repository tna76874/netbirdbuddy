//! Archive EVERYTHING of a peer in one file and unpack it elsewhere:
//! `netbirdbuddy archive` / `netbirdbuddy unarchive`.
//!
//! The file (`<name>-<time>.nbb.tar.gz`, GNU tar, gzip) holds
//!   <name>/                    the project folder
//!   <name>.volumes/<volume>/   every volume of the compose project (NetBird identity, Pocket
//!                              ID users, CrowdSec, logs, the app's own volumes)
//!   <name>.volumes/volumes.json  their labels (compose knows them again)
//! with numeric owners, modes, ACLs and user xattrs (zip keeps neither owners nor ACLs).
//!
//! tar runs in a helper container (GNU tar of Debian): it reads files of container users
//! without sudo (rootless podman: in the user namespace; docker: as root), and reaches the
//! volumes. The archive is streamed to the host (no bind mount of the target folder, no
//! SELinux relabel: label=disable). Owners are stored as the runtime sees them: unpack with
//! the same runtime (podman -> podman, docker -> docker).

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::PeerConfig;
use crate::runtime::Runtime;

pub const SUFFIX: &str = ".nbb.tar.gz";
/// GNU tar with ACL/xattr support, gzip
pub const TAR_IMAGE: &str = "docker.io/library/debian:trixie-slim";
const VOLS_SUFFIX: &str = ".volumes";
/// the helpers run as root of the runtime's default user namespace (rootless podman: root =
/// the user, container users = subuids; docker: real root), also where podman is set to
/// userns=keep-id (then containers run as the user and could not chown or read others' files)
pub const ROOT_IN_DEFAULT_USERNS: [&str; 4] = ["--user", "0:0", "--userns", "host"];
const META: &str = "volumes.json";

/// arguments of tar (create) inside the helper container: everything below /a
pub fn create_args(name: &str) -> Vec<String> {
    vec![
        "tar".into(),
        "--create".into(),
        "--gzip".into(),
        "--file".into(),
        "-".into(),
        "--numeric-owner".into(),
        "--preserve-permissions".into(),
        "--acls".into(),
        "--xattrs".into(),
        "--directory".into(),
        "/a".into(),
        name.into(),
        format!("{name}{VOLS_SUFFIX}"),
    ]
}

/// arguments of tar (extract) inside the helper container: into /t
pub fn extract_args() -> Vec<String> {
    [
        "tar",
        "--extract",
        "--gzip",
        "--file",
        "-",
        "--numeric-owner",
        "--same-owner",
        "--preserve-permissions",
        "--acls",
        "--xattrs",
        "--directory",
        "/t",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// the helper container; `work` is a tmpfs (writable for root in the container, also
/// rootless), the folder and the volumes are mounted below it
fn helper(rt: Runtime, work: &str, mounts: &[String], env: &[(String, String)]) -> Command {
    let mut c = rt.command();
    c.args([
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--security-opt",
        "label=disable",
        "--tmpfs",
        work,
    ]);
    c.args(ROOT_IN_DEFAULT_USERNS);
    for m in mounts {
        c.args(["-v", m]);
    }
    for (k, v) in env {
        c.args(["-e", &format!("{k}={v}")]);
    }
    c.arg(TAR_IMAGE);
    c
}

/// labels of a volume (compose: project, volume key)
fn volume_labels(rt: Runtime, vol: &str) -> Result<Value> {
    let o = rt
        .command()
        .args(["volume", "inspect", "--format", "{{json .Labels}}", vol])
        .stdin(Stdio::null())
        .output()?;
    if !o.status.success() {
        bail!(
            "volume {vol}: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    let t = String::from_utf8_lossy(&o.stdout);
    let v: Value = serde_json::from_str(t.trim()).unwrap_or(Value::Null);
    Ok(if v.is_object() { v } else { json!({}) })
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

fn safe_volume_name(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !v.starts_with('.')
}

/// the named volumes the compose project uses now (not old ones that were moved into the folder)
pub fn used_volumes(rt: Runtime, dir: &Path) -> Result<Vec<String>> {
    let out = crate::control::compose(rt, dir, &["config", "--format", "json"])?;
    let start = out.find('{').context("compose config: no JSON")?;
    let v: Value = serde_json::Deserializer::from_str(&out[start..])
        .into_iter::<Value>()
        .next()
        .context("compose config: no JSON")??;
    let mut vols: Vec<String> = v
        .get("volumes")
        .and_then(|m| m.as_object())
        .map(|m| {
            m.iter()
                .filter(|(_, d)| !d.get("external").and_then(|e| e.as_bool()).unwrap_or(false))
                .filter_map(|(k, d)| {
                    d.get("name")
                        .and_then(|n| n.as_str())
                        .map(String::from)
                        .or_else(|| Some(k.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    vols.sort();
    Ok(vols)
}

/// pack the project folder and all its volumes into out (default: next to the folder).
/// The peer is stopped meanwhile (consistent databases) and started again; live: not.
pub fn archive(
    rt: Runtime,
    dir: &Path,
    cfg: &PeerConfig,
    out: Option<PathBuf>,
    live: bool,
    say: &mut dyn FnMut(&str),
) -> Result<PathBuf> {
    let dir = dir
        .canonicalize()
        .with_context(|| format!("{}", dir.display()))?;
    let parent = dir
        .parent()
        .context("the folder has no parent")?
        .to_path_buf();
    let name = dir
        .file_name()
        .context("folder without a name")?
        .to_string_lossy()
        .to_string();
    let out = match out {
        Some(o) if o.is_absolute() => o,
        Some(o) => std::env::current_dir()?.join(o),
        None => parent.join(format!("{name}-{}{SUFFIX}", crate::fsutil::timestamp())),
    };
    let out_parent = out
        .parent()
        .context("archive path")?
        .canonicalize()
        .with_context(|| format!("the folder of {} does not exist", out.display()))?;
    if out_parent.starts_with(&dir) {
        bail!("the archive must not be inside the folder it packs");
    }
    let out = out_parent.join(out.file_name().context("archive name")?);
    if out.exists() {
        bail!("{} exists", out.display());
    }

    // the data of netbirdbuddy is in the folder (datadir); named volumes only if the app's
    // own compose file still uses some
    let vols = used_volumes(rt, &dir)?;
    let mut meta = serde_json::Map::new();
    for v in &vols {
        if !safe_volume_name(v) {
            bail!("volume name {v:?}: unexpected characters");
        }
        meta.insert(v.clone(), volume_labels(rt, v)?);
    }

    let was_running = crate::control::is_running(rt, &dir, cfg);
    let stop = was_running && !live;
    if stop {
        say(&format!("stopping {} for a consistent archive", cfg.name));
        crate::control::compose(rt, &dir, &["stop"])?;
    }
    let result = (|| -> Result<u64> {
        let mut mounts = vec![format!("{}:/a/{name}:ro", dir.display())];
        for v in &vols {
            mounts.push(format!("{v}:/a/{name}{VOLS_SUFFIX}/{v}:ro"));
        }
        let env = vec![(
            "NBB_META".to_string(),
            Value::Object(meta.clone()).to_string(),
        )];
        let mut c = helper(rt, "/a", &mounts, &env);
        // the labels go in as a file next to the volumes (in the container's own layer)
        let script = format!(
            "mkdir -p /a/{name}{VOLS_SUFFIX} && printf '%s' \"$NBB_META\" > /a/{name}{VOLS_SUFFIX}/{META} && exec \"$@\""
        );
        c.args(["sh", "-c", &script, "sh"]);
        c.args(create_args(&name));
        say(&format!(
            "packing the folder and {} volume(s): {}",
            vols.len(),
            vols.join(", ")
        ));
        // the archive holds secrets: 0600 from the start
        let file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&out)
                .with_context(|| format!("{}", out.display()))?
        };
        let st = c
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .status()
            .context("helper container")?;
        if !st.success() {
            let _ = std::fs::remove_file(&out);
            bail!("archive failed ({st})");
        }
        Ok(std::fs::metadata(&out)?.len())
    })();
    if stop {
        say(&format!("starting {} again", cfg.name));
        match crate::control::up(rt, &dir) {
            Ok(t) => {
                for l in t
                    .lines()
                    .filter(|l| l.starts_with("warning") || l.starts_with("login"))
                {
                    say(l);
                }
            }
            Err(e) => say(&format!("warning: start failed: {e:#} (netbirdbuddy up)")),
        }
    }
    let size = result?;
    say(&format!("{} KiB", size / 1024));
    Ok(out)
}

/// what the archive holds: the folder name and the volumes; refuses anything else
pub fn contents(entries: &str) -> Result<(String, Vec<String>)> {
    let mut top: Option<String> = None;
    let mut vols: Vec<String> = vec![];
    for e in entries.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if e.starts_with('/') || e.split('/').any(|p| p == "..") {
            bail!("the archive holds an unsafe path: {e}");
        }
        let mut parts = e.trim_start_matches("./").split('/');
        let first = parts.next().unwrap_or("");
        if first.is_empty() || first == "." {
            bail!("the archive holds an entry without a folder: {e}");
        }
        let base = first.strip_suffix(VOLS_SUFFIX).unwrap_or(first);
        match &top {
            None => top = Some(base.to_string()),
            Some(t) if t == base => {}
            Some(t) => bail!("the archive holds more than one peer ({t}, {base})"),
        }
        if first.ends_with(VOLS_SUFFIX) {
            if let Some(v) = parts.next().filter(|v| !v.is_empty() && *v != META) {
                if !safe_volume_name(v) {
                    bail!("volume name {v:?} in the archive: unexpected characters");
                }
                if !vols.iter().any(|x| x == v) {
                    vols.push(v.to_string());
                }
            }
        }
    }
    let top = top.context("the archive is empty")?;
    if top.ends_with(VOLS_SUFFIX) || !safe_volume_name(&top) {
        bail!("the archive has no project folder");
    }
    vols.sort();
    Ok((top, vols))
}

/// unpack an archive into `to` (as <to>/<name>) and its volumes (same names). Refuses an
/// existing folder and existing volumes (the peer still exists on this machine).
pub fn unarchive(
    rt: Runtime,
    file: &Path,
    to: &Path,
    say: &mut dyn FnMut(&str),
) -> Result<PathBuf> {
    let file = file
        .canonicalize()
        .with_context(|| format!("{}", file.display()))?;
    let list = Command::new("tar")
        .args(["--list", "--gzip", "--file"])
        .arg(&file)
        .output()
        .context("tar --list")?;
    if !list.status.success() {
        bail!(
            "{} is no archive of netbirdbuddy: {}",
            file.display(),
            String::from_utf8_lossy(&list.stderr).trim()
        );
    }
    let (name, vols) = contents(&String::from_utf8_lossy(&list.stdout))?;
    std::fs::create_dir_all(to).with_context(|| format!("{}", to.display()))?;
    let to = to.canonicalize()?;
    let target = to.join(&name);
    if target.exists() {
        bail!(
            "{} exists: unpack elsewhere (--to) or move it away first",
            target.display()
        );
    }
    let taken: Vec<&String> = vols.iter().filter(|v| volume_exists(rt, v)).collect();
    if !taken.is_empty() {
        bail!(
            "these volumes exist on this machine: {} – the peer is still here. Unpack on another \
             machine, or remove the old peer first (netbirdbuddy down; {} volume rm …)",
            taken
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            rt.bin()
        );
    }
    // the volumes with their labels (compose takes them as its own again)
    let meta: BTreeMap<String, BTreeMap<String, String>> = Command::new("tar")
        .args(["--extract", "--gzip", "--to-stdout", "--file"])
        .arg(&file)
        .arg(format!("{name}{VOLS_SUFFIX}/{META}"))
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|v| v.as_object().cloned())
        .map(|m| {
            m.into_iter()
                .map(|(k, v)| {
                    let labels = v
                        .as_object()
                        .map(|o| {
                            o.iter()
                                .filter_map(|(a, b)| b.as_str().map(|b| (a.clone(), b.to_string())))
                                .collect()
                        })
                        .unwrap_or_default();
                    (k, labels)
                })
                .collect()
        })
        .unwrap_or_default();
    for v in &vols {
        let mut c = rt.command();
        c.args(["volume", "create"]);
        for (k, val) in meta.get(v).into_iter().flatten() {
            c.args(["--label", &format!("{k}={val}")]);
        }
        c.arg(v);
        let o = c.stdin(Stdio::null()).output()?;
        if !o.status.success() {
            bail!(
                "volume create {v}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
    }
    std::fs::create_dir(&target)?;
    let mut mounts = vec![format!("{}:/t/{name}", target.display())];
    for v in &vols {
        mounts.push(format!("{v}:/t/{name}{VOLS_SUFFIX}/{v}"));
    }
    say(&format!(
        "unpacking the folder and {} volume(s): {}",
        vols.len(),
        vols.join(", ")
    ));
    let mut c = helper(rt, "/t", &mounts, &[]);
    c.args(extract_args());
    let mut child = c
        .stdin(Stdio::piped())
        .spawn()
        .context("helper container")?;
    {
        let mut stdin = child.stdin.take().context("stdin")?;
        let mut f = std::fs::File::open(&file)?;
        std::io::copy(&mut f, &mut stdin)?;
        stdin.flush()?;
    }
    let st = child.wait()?;
    if !st.success() {
        bail!(
            "unpack failed ({st}); the half done folder {} and the volumes {} can be removed",
            target.display(),
            vols.join(", ")
        );
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contents_of_archives() {
        let (n, v) = contents(
            "adsum/\nadsum/compose.yaml\nadsum/.netbirdbuddy/peer.yml\nadsum.volumes/\n\
             adsum.volumes/volumes.json\nadsum.volumes/adsum-netbird/\nadsum.volumes/adsum-netbird/config.json\n\
             adsum.volumes/adsum-gate/\n",
        )
        .unwrap();
        assert_eq!(n, "adsum");
        assert_eq!(v, vec!["adsum-gate", "adsum-netbird"]);
        assert_eq!(
            contents("adsum/\nadsum/x\n").unwrap().1,
            Vec::<String>::new()
        );
        assert!(contents("adsum/\nother/x\n").is_err());
        assert!(contents("adsum/\nother.volumes/x/\n").is_err());
        assert!(contents("/etc/passwd\n").is_err());
        assert!(contents("adsum/../../x\n").is_err());
        assert!(contents("adsum.volumes/bad name/\n").is_err());
        assert!(contents("").is_err());
    }

    #[test]
    fn tar_arguments() {
        let c = create_args("adsum");
        assert!(c.contains(&"--numeric-owner".to_string()) && c.contains(&"--acls".to_string()));
        assert_eq!(&c[c.len() - 2..], ["adsum", "adsum.volumes"]);
        assert!(extract_args().contains(&"--same-owner".to_string()));
    }
}
