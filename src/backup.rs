//! Backups of the peers with restic, in a container (nothing to install):
//!
//!   what     the project directory (compose files, .env, .netbirdbuddy with NetBird key and
//!            certificate, bind-mounted data) and every named volume of the compose project
//!   where    restic repositories in ~/.config/netbirdbuddy/config.yml (backup.repos). Without
//!            any: the local repository ~/.local/share/netbirdbuddy/restic (created on first
//!            use, password in ~/.config/netbirdbuddy/restic/local.pass). More repositories:
//!            `netbirdbuddy backup repo add <name> <restic URL>` – any number, any restic
//!            backend (rest:, s3:, sftp:, b2:, a path, …); a restic REST server peer of the hub
//!            is reached through NetBird with `--via <kernel peer>`
//!   how      the project is stopped for the backup (consistent databases) and started again
//!            (`--live`: without stopping). Tags: netbirdbuddy, peer:<name>; host: this machine
//!   restore  stops the project, restores directory and volumes exactly (files that are not in
//!            the snapshot are deleted) and starts it again

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::{ClientMode, PeerConfig, STATE_DIR};
use crate::runtime::Runtime;

pub const DEFAULT_RESTIC_IMAGE: &str = "docker.io/restic/restic:0.20.0";
pub const LOCAL_REPO: &str = "local";
/// inside the restic container
const DATA: &str = "/data";
const PASSWORD: &str = "/run/netbirdbuddy/restic-password";
const LOCAL_MOUNT: &str = "/repo";
/// written while a backup or restore runs: no second one at the same time
pub const MAINTENANCE_FILE: &str = "maintenance";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repo {
    pub name: String,
    /// restic repository: a local path, rest:https://…, s3:…, sftp:…, …
    pub url: String,
    /// file with the repository password (default ~/.config/netbirdbuddy/restic/<name>.pass)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// env file for the backend (RESTIC_REST_USERNAME/PASSWORD, AWS_ACCESS_KEY_ID, …)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
    /// run restic in the network namespace of this registered kernel peer (reaches NetBird)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// CA certificate (PEM) of a server with its own CA (restic --cacert)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cacert: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keep {
    #[serde(default = "d7")]
    pub daily: u32,
    #[serde(default = "d4")]
    pub weekly: u32,
    #[serde(default = "d6")]
    pub monthly: u32,
}

fn d7() -> u32 {
    7
}
fn d4() -> u32 {
    4
}
fn d6() -> u32 {
    6
}

impl Default for Keep {
    fn default() -> Self {
        Keep {
            daily: 7,
            weekly: 4,
            monthly: 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCfg {
    #[serde(default)]
    pub repos: Vec<Repo>,
    /// repositories of `backup run` without --repo (empty: the local one; a repository added
    /// later becomes a target only with --default)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_repos: Vec<String>,
    #[serde(default)]
    pub keep: Keep,
    #[serde(default = "default_image")]
    pub image: String,
}

fn default_image() -> String {
    DEFAULT_RESTIC_IMAGE.into()
}

impl Default for BackupCfg {
    fn default() -> Self {
        BackupCfg {
            repos: vec![],
            default_repos: vec![],
            keep: Keep::default(),
            image: default_image(),
        }
    }
}

pub fn check_repo_name(n: &str) -> Result<()> {
    if n.is_empty()
        || n.len() > 40
        || !n
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        bail!("repository name {n:?}: a-z, 0-9, - (max. 40)");
    }
    Ok(())
}

fn secrets_dir() -> Result<PathBuf> {
    Ok(crate::runtime::config_dir()
        .context("no home directory")?
        .join("restic"))
}

fn default_password_file(name: &str) -> Result<PathBuf> {
    Ok(secrets_dir()?.join(format!("{name}.pass")))
}

/// a new random password file (0600), unless it exists
pub fn ensure_password(path: &Path) -> Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
    crate::fsutil::write_atomic(path, hex::encode(b).as_bytes(), Some(0o600))?;
    Ok(true)
}

impl BackupCfg {
    /// the repositories, with the local one when none is configured
    pub fn effective(&self) -> Result<Vec<Repo>> {
        if !self.repos.is_empty() {
            return Ok(self.repos.clone());
        }
        Ok(vec![local_repo()?])
    }

    pub fn find(&self, name: &str) -> Result<Repo> {
        self.effective()?
            .into_iter()
            .find(|r| r.name == name)
            .with_context(|| format!("no repository {name:?} (netbirdbuddy backup repo list)"))
    }

    /// repositories of a run: the ones asked for, else default_repos, else the local one
    pub fn selected(&self, asked: &[String]) -> Result<Vec<Repo>> {
        let names = if !asked.is_empty() {
            asked.to_vec()
        } else {
            self.defaults()
        };
        names.iter().map(|n| self.find(n)).collect()
    }

    /// names of the repositories a run without --repo uses
    pub fn defaults(&self) -> Vec<String> {
        if self.default_repos.is_empty() {
            vec![LOCAL_REPO.to_string()]
        } else {
            self.default_repos.clone()
        }
    }

    pub fn add(&mut self, repo: Repo) -> Result<()> {
        check_repo_name(&repo.name)?;
        if repo.url.trim().is_empty() {
            bail!("repository URL is empty");
        }
        // the implicit local repository becomes explicit, so it is kept
        if self.repos.is_empty() && repo.name != LOCAL_REPO {
            self.repos.push(local_repo()?);
        }
        if self.repos.iter().any(|r| r.name == repo.name) {
            bail!(
                "repository {:?} exists (backup repo remove first)",
                repo.name
            );
        }
        self.repos.push(repo);
        Ok(())
    }
}

pub fn local_repo() -> Result<Repo> {
    let dir = crate::runtime::data_dir()
        .context("no home directory")?
        .join("restic");
    Ok(Repo {
        name: LOCAL_REPO.into(),
        url: dir.display().to_string(),
        password_file: None,
        env_file: None,
        cacert: None,
        via: None,
    })
}

impl Repo {
    pub fn password_path(&self) -> Result<PathBuf> {
        match &self.password_file {
            Some(p) => Ok(p.clone()),
            None => default_password_file(&self.name),
        }
    }

    pub fn is_local_path(&self) -> bool {
        self.url.starts_with('/') || self.url.starts_with("~/")
    }

    fn local_path(&self) -> PathBuf {
        match self.url.strip_prefix("~/") {
            Some(rest) => std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(rest))
                .unwrap_or_else(|| PathBuf::from(&self.url)),
            None => PathBuf::from(&self.url),
        }
    }

    /// URL for display (no password of a rest:https://user:pass@ URL)
    pub fn display_url(&self) -> String {
        redact(&self.url)
    }
}

pub fn redact(url: &str) -> String {
    if let Some(at) = url.find('@') {
        if let Some(scheme_end) = url.find("://") {
            if scheme_end < at {
                let creds = &url[scheme_end + 3..at];
                if let Some((user, _)) = creds.split_once(':') {
                    return format!("{}{user}:***{}", &url[..scheme_end + 3], &url[at..]);
                }
            }
        }
    }
    url.to_string()
}

pub fn machine() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "netbirdbuddy".into())
}

/// a restic invocation in a container
pub struct Restic {
    rt: Runtime,
    image: String,
    repo: Repo,
    mounts: Vec<String>,
    network: Option<String>,
}

impl Restic {
    pub fn new(rt: Runtime, cfg: &BackupCfg, repo: &Repo) -> Result<Restic> {
        let network = match &repo.via {
            None => None,
            Some(peer) => {
                let (e, pc) = crate::registry::open(peer)?;
                if pc.client_mode() != ClientMode::Kernel {
                    bail!(
                        "repository {}: via {peer} needs a kernel peer (netstack peers cannot reach out)",
                        repo.name
                    );
                }
                let id = crate::control::compose(rt, &e.dir, &["ps", "-q", &pc.ns_service()])?;
                let id = id.lines().next().unwrap_or("").trim().to_string();
                if id.is_empty() {
                    bail!("repository {}: the peer {peer} is not running", repo.name);
                }
                Some(format!("container:{id}"))
            }
        };
        Ok(Restic {
            rt,
            image: cfg.image.clone(),
            repo: repo.clone(),
            mounts: vec![],
            network,
        })
    }

    pub fn mount(mut self, src: &str, dst: &str, ro: bool) -> Self {
        self.mounts
            .push(format!("{src}:{dst}{}", self.rt.shared_mount_suffix(ro)));
        self
    }

    pub fn command(&self, args: &[&str]) -> Result<Command> {
        let pw = self.repo.password_path()?;
        if !pw.is_file() {
            bail!(
                "repository {}: no password file {} (netbirdbuddy backup repo init {})",
                self.repo.name,
                pw.display(),
                self.repo.name
            );
        }
        let mut c = self.rt.command();
        c.args(["run", "--rm", "-i"]);
        if let Some(n) = &self.network {
            c.args(["--network", n]);
        }
        c.args([
            "-v",
            &format!("{}:{PASSWORD}{}", pw.display(), self.rt.mount_suffix(true)),
        ]);
        c.args(["-e", &format!("RESTIC_PASSWORD_FILE={PASSWORD}")]);
        c.args([
            "-e",
            "RESTIC_CACHE_DIR=/cache",
            "-v",
            "netbirdbuddy-restic-cache:/cache",
        ]);
        if self.repo.is_local_path() {
            let p = self.repo.local_path();
            std::fs::create_dir_all(&p)
                .with_context(|| format!("cannot create {}", p.display()))?;
            c.args([
                "-v",
                &format!(
                    "{}:{LOCAL_MOUNT}{}",
                    p.display(),
                    self.rt.mount_suffix(false)
                ),
            ]);
            c.args(["-e", &format!("RESTIC_REPOSITORY={LOCAL_MOUNT}")]);
        } else {
            c.args(["-e", &format!("RESTIC_REPOSITORY={}", self.repo.url)]);
        }
        if let Some(f) = &self.repo.env_file {
            if !f.is_file() {
                bail!(
                    "repository {}: env file {} is missing",
                    self.repo.name,
                    f.display()
                );
            }
            c.args(["--env-file", &f.display().to_string()]);
        }
        if let Some(f) = &self.repo.cacert {
            if !f.is_file() {
                bail!(
                    "repository {}: CA certificate {} is missing",
                    self.repo.name,
                    f.display()
                );
            }
            c.args([
                "-v",
                &format!(
                    "{}:/run/cacert.pem{}",
                    f.display(),
                    self.rt.mount_suffix(true)
                ),
            ]);
            c.args(["-e", "RESTIC_CACERT=/run/cacert.pem"]);
        }
        for m in &self.mounts {
            c.args(["-v", m]);
        }
        c.arg(&self.image);
        c.args(args);
        Ok(c)
    }

    /// run, every output line to `out`
    pub fn run(&self, args: &[&str], out: &mut dyn FnMut(&str)) -> Result<()> {
        let c = self.command(args)?;
        if stream(c, out)? {
            Ok(())
        } else {
            bail!(
                "restic {} failed (repository {})",
                args.first().unwrap_or(&""),
                self.repo.name
            )
        }
    }

    pub fn capture(&self, args: &[&str]) -> Result<String> {
        let o = self
            .command(args)?
            .stdin(Stdio::null())
            .output()
            .context("cannot run restic")?;
        if !o.status.success() {
            bail!(
                "restic {} failed (repository {}): {}",
                args.first().unwrap_or(&""),
                self.repo.name,
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).to_string())
    }
}

/// run a command, stdout and stderr line by line to `out`; true = success
pub fn stream(mut c: Command, out: &mut dyn FnMut(&str)) -> Result<bool> {
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {:?}", c.get_program()))?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let mut handles = vec![];
    if let Some(s) = child.stdout.take() {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for l in BufReader::new(s).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        }));
    }
    if let Some(s) = child.stderr.take() {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for l in BufReader::new(s).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        }));
    }
    drop(tx);
    for l in rx {
        out(&l);
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(child.wait()?.success())
}

/// create the repository when it does not exist yet (password file first)
pub fn init(rt: Runtime, cfg: &BackupCfg, repo: &Repo, out: &mut dyn FnMut(&str)) -> Result<()> {
    if ensure_password(&repo.password_path()?)? {
        out(&format!(
            "new password for {}: {} – keep a copy elsewhere, without it the backups are lost",
            repo.name,
            repo.password_path()?.display()
        ));
    }
    let r = Restic::new(rt, cfg, repo)?;
    if r.capture(&["cat", "config"]).is_ok() {
        out(&format!("repository {} is ready", repo.name));
        return Ok(());
    }
    r.run(&["init"], out)
}

/// the compose project's name and its named volumes
/// the first JSON object of a command's output: podman compose adds notes of its own
/// (">>>> Executing external compose provider …") before or after it
pub fn first_json(out: &str) -> Result<serde_json::Value> {
    let start = out
        .find("\n{")
        .map(|i| i + 1)
        .or_else(|| out.starts_with('{').then_some(0))
        .context("no JSON in the output")?;
    serde_json::Deserializer::from_str(&out[start..])
        .into_iter::<serde_json::Value>()
        .next()
        .context("no JSON in the output")?
        .map_err(Into::into)
}

pub fn volumes(rt: Runtime, dir: &Path) -> Result<Vec<String>> {
    let cfg = crate::control::compose(rt, dir, &["config", "--format", "json"])?;
    let v = first_json(&cfg).context("compose config --format json")?;
    let project = v
        .get("name")
        .and_then(|n| n.as_str())
        .context("compose config: no project name")?
        .to_string();
    let mut c = rt.command();
    c.args([
        "volume",
        "ls",
        "-q",
        "--filter",
        &format!("label=com.docker.compose.project={project}"),
    ]);
    let o = c.stdin(Stdio::null()).output()?;
    if !o.status.success() {
        bail!("{} volume ls failed", rt.bin());
    }
    let mut vols: Vec<String> = String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    vols.sort();
    Ok(vols)
}

pub fn peer_tag(name: &str) -> String {
    format!("peer:{name}")
}

/// marks the peer as "in maintenance" while it lives; removed on drop
pub struct Maintenance(PathBuf);

impl Maintenance {
    pub fn start(dir: &Path, what: &str) -> Result<Maintenance> {
        if in_maintenance(dir) {
            bail!(
                "a backup or restore of this peer is running ({}; delete it if not)",
                dir.join(STATE_DIR).join(MAINTENANCE_FILE).display()
            );
        }
        let p = dir.join(STATE_DIR).join(MAINTENANCE_FILE);
        crate::fsutil::write_atomic(
            &p,
            format!(
                "{what} {} pid {}\n",
                crate::fsutil::now_rfc3339(),
                std::process::id()
            )
            .as_bytes(),
            None,
        )?;
        Ok(Maintenance(p))
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// is someone backing up / restoring this peer right now (younger than a day)?
pub fn in_maintenance(dir: &Path) -> bool {
    let p = dir.join(STATE_DIR).join(MAINTENANCE_FILE);
    p.metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age.as_secs() < 86_400)
}

/// the project's own services that run (the overlay does not count)
fn running_services(rt: Runtime, dir: &Path, pc: &PeerConfig) -> Result<Vec<String>> {
    Ok(crate::control::containers(rt, dir)?
        .into_iter()
        .filter(|c| c.state == "running" && !crate::control::is_overlay_service(pc, &c.service))
        .map(|c| c.service)
        .collect())
}

fn data_mounts(rt: Runtime, dir: &Path, r: Restic, ro: bool) -> Result<(Restic, Vec<String>)> {
    let project = std::fs::canonicalize(dir)?;
    let mut r = r.mount(
        &project.display().to_string(),
        &format!("{DATA}/project"),
        ro,
    );
    let vols = volumes(rt, dir)?;
    for v in &vols {
        r = r.mount(v, &format!("{DATA}/volumes/{v}"), ro);
    }
    Ok((r, vols))
}

/// back up one peer into one repository
pub fn backup_peer(
    rt: Runtime,
    cfg: &BackupCfg,
    repo: &Repo,
    dir: &Path,
    pc: &PeerConfig,
    live: bool,
    out: &mut dyn FnMut(&str),
) -> Result<()> {
    init(rt, cfg, repo, out)?;
    let _m = Maintenance::start(dir, "backup")?;
    let was_running = running_services(rt, dir, pc)?;
    let stop = !live && !was_running.is_empty();
    if stop {
        out(&format!(
            "stopping {} for a consistent backup (NetBird stays up)",
            pc.name
        ));
        crate::control::app_compose(rt, dir, pc, &["stop"])?;
    }
    let result = (|| -> Result<()> {
        let (r, vols) = data_mounts(rt, dir, Restic::new(rt, cfg, repo)?, true)?;
        out(&format!(
            "backing up {} (project directory{}) to {} ({})",
            pc.name,
            if vols.is_empty() {
                String::new()
            } else {
                format!(", volumes {}", vols.join(", "))
            },
            repo.name,
            repo.display_url()
        ));
        let host = machine();
        let tag = peer_tag(&pc.name);
        r.run(
            &[
                "backup",
                "--host",
                &host,
                "--tag",
                "netbirdbuddy",
                "--tag",
                &tag,
                DATA,
            ],
            out,
        )
    })();
    if stop {
        out(&format!("starting {} again", pc.name));
        if let Err(e) = crate::control::app_compose(rt, dir, pc, &["start"]) {
            out(&format!("warning: {e:#}"));
        }
    }
    result
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    #[serde(default)]
    pub short_id: String,
    pub time: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

pub fn snapshots(
    rt: Runtime,
    cfg: &BackupCfg,
    repo: &Repo,
    peer: Option<&str>,
) -> Result<Vec<Snapshot>> {
    let r = Restic::new(rt, cfg, repo)?;
    let mut args = vec!["snapshots", "--json", "--tag", "netbirdbuddy"];
    let tag;
    if let Some(p) = peer {
        tag = peer_tag(p);
        args = vec!["snapshots", "--json", "--tag", &tag];
    }
    let raw = r.capture(&args)?;
    let mut s: Vec<Snapshot> =
        serde_json::from_str(raw.trim()).context("restic snapshots --json")?;
    s.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(s)
}

pub fn peer_of(s: &Snapshot) -> Option<&str> {
    s.tags.iter().find_map(|t| t.strip_prefix("peer:"))
}

/// restore a peer from a snapshot (latest: the newest of this peer)
pub fn restore_peer(
    rt: Runtime,
    cfg: &BackupCfg,
    repo: &Repo,
    dir: &Path,
    pc: &PeerConfig,
    snapshot: &str,
    out: &mut dyn FnMut(&str),
) -> Result<()> {
    let snaps = snapshots(rt, cfg, repo, Some(&pc.name))?;
    let snap = if snapshot == "latest" {
        snaps.first()
    } else {
        snaps
            .iter()
            .find(|s| s.id.starts_with(snapshot) || s.short_id == snapshot)
    }
    .with_context(|| format!("no snapshot {snapshot:?} of {} in {}", pc.name, repo.name))?
    .clone();
    let _m = Maintenance::start(dir, "restore")?;
    out(&format!(
        "restoring {} from {} ({}, {}) – stopping it",
        pc.name, snap.short_id, snap.time, repo.name
    ));
    crate::control::app_compose(rt, dir, pc, &["stop"])?;
    // the project's volumes must exist to be mounted; --no-recreate: the namespace container
    // (podman cannot recreate it under its dependents) stays as it is
    crate::control::app_compose(
        rt,
        dir,
        pc,
        &["up", "--no-start", "--no-recreate", "--no-deps"],
    )?;
    let (r, _) = data_mounts(rt, dir, Restic::new(rt, cfg, repo)?, false)?;
    let src = format!("{}:{DATA}", snap.id);
    r.run(&["restore", &src, "--target", DATA, "--delete"], out)?;
    out(&format!("starting {} again", pc.name));
    crate::control::up(rt, dir)?;
    Ok(())
}

pub fn forget(
    rt: Runtime,
    cfg: &BackupCfg,
    repo: &Repo,
    prune: bool,
    out: &mut dyn FnMut(&str),
) -> Result<()> {
    let r = Restic::new(rt, cfg, repo)?;
    let d = cfg.keep.daily.to_string();
    let w = cfg.keep.weekly.to_string();
    let m = cfg.keep.monthly.to_string();
    let mut args = vec![
        "forget",
        "--tag",
        "netbirdbuddy",
        "--group-by",
        "host,tags",
        "--keep-daily",
        &d,
        "--keep-weekly",
        &w,
        "--keep-monthly",
        &m,
    ];
    if prune {
        args.push("--prune");
    }
    r.run(&args, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repos() {
        let mut c = BackupCfg::default();
        // without configuration: only the local repository
        let e = c.effective().unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].name, LOCAL_REPO);
        assert!(e[0].is_local_path());
        c.add(Repo {
            name: "nas".into(),
            url: "rest:https://anna:geheim@backup.nb.example.org/anna/".into(),
            password_file: None,
            env_file: None,
            cacert: None,
            via: Some("chat".into()),
        })
        .unwrap();
        // the local one stays, now explicit
        assert_eq!(
            c.repos.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["local", "nas"]
        );
        assert!(c
            .add(Repo {
                name: "nas".into(),
                url: "/x".into(),
                password_file: None,
                env_file: None,
                cacert: None,
                via: None
            })
            .is_err());
        assert!(check_repo_name("Bad Name").is_err());
        // a repository added without --default is no target of a plain run
        let d = c.selected(&[]).unwrap();
        assert_eq!((d.len(), d[0].name.as_str()), (1, LOCAL_REPO));
        c.default_repos = vec!["nas".into()];
        assert_eq!(c.selected(&[]).unwrap()[0].name, "nas");
        assert_eq!(c.selected(&["local".into()]).unwrap()[0].name, "local");
        assert!(c.selected(&["nope".into()]).is_err());
        assert_eq!(
            c.find("nas").unwrap().display_url(),
            "rest:https://anna:***@backup.nb.example.org/anna/"
        );
        assert_eq!(
            redact("s3:https://s3.example.org/b"),
            "s3:https://s3.example.org/b"
        );
        let parsed: BackupCfg = serde_yaml::from_str("{}").unwrap();
        assert_eq!(parsed, BackupCfg::default());
    }

    #[test]
    fn json_between_notes() {
        let out =
            ">>>> Executing external compose provider\n{\n  \"name\": \"app\"\n}\n>>>> done\n";
        assert_eq!(first_json(out).unwrap()["name"], "app");
        assert_eq!(first_json("{\"name\":\"x\"}").unwrap()["name"], "x");
        assert!(first_json("nothing").is_err());
    }

    #[test]
    fn password_file_once() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r.pass");
        assert!(ensure_password(&p).unwrap());
        let first = std::fs::read_to_string(&p).unwrap();
        assert_eq!(first.len(), 64);
        assert!(!ensure_password(&p).unwrap());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), first);
    }

    #[test]
    fn maintenance_marker() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join(STATE_DIR)).unwrap();
        assert!(!in_maintenance(d.path()));
        {
            let _m = Maintenance::start(d.path(), "backup").unwrap();
            assert!(in_maintenance(d.path()));
        }
        assert!(!in_maintenance(d.path()));
    }

    #[test]
    fn snapshot_json() {
        let raw = r#"[{"time":"2026-12-13T08:00:00Z","id":"abcdef12","short_id":"abcdef12",
            "hostname":"h","tags":["netbirdbuddy","peer:wiki"],"paths":["/data"]}]"#;
        let s: Vec<Snapshot> = serde_json::from_str(raw).unwrap();
        assert_eq!(peer_of(&s[0]), Some("wiki"));
    }
}
