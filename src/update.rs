//! Self-update from GitHub releases: asset `netbirdbuddy-<target>[.exe]`, verified against
//! `SHA256SUMS` of the same release, then the running binary is replaced atomically.
//! A daily check prints a hint (NETBIRDBUDDY_NO_UPDATE_CHECK=1 turns it off;
//! NETBIRDBUDDY_AUTO_UPDATE=1 installs a new version right away).

use anyhow::{bail, Context, Result};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

pub const REPO: &str = "tna76874/netbirdbuddy";
pub const TARGET: &str = env!("NBB_TARGET");
const MAX_BINARY: u64 = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

pub fn asset_name() -> String {
    if TARGET.contains("windows") {
        format!("netbirdbuddy-{TARGET}.exe")
    } else {
        format!("netbirdbuddy-{TARGET}")
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(60))
        .user_agent(&format!("netbirdbuddy/{}", env!("CARGO_PKG_VERSION")))
        .build()
}

fn latest() -> Result<Release> {
    agent()
        .get(&format!(
            "https://api.github.com/repos/{REPO}/releases/latest"
        ))
        .set("accept", "application/vnd.github+json")
        .call()
        .context("GitHub releases not reachable")?
        .into_json()
        .context("unexpected answer from GitHub")
}

fn parse_version(tag: &str) -> Result<Version> {
    Version::parse(tag.trim_start_matches('v')).with_context(|| format!("release tag {tag:?}"))
}

pub fn current() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("package version")
}

/// the newer release, if any
pub fn available() -> Result<Option<Version>> {
    let r = latest()?;
    let v = parse_version(&r.tag_name)?;
    Ok((v > current()).then_some(v))
}

fn download(url: &str, limit: u64) -> Result<Vec<u8>> {
    let resp = agent()
        .get(url)
        .call()
        .with_context(|| format!("download {url}"))?;
    let mut buf = vec![];
    resp.into_reader().take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        bail!("{url} is larger than expected");
    }
    Ok(buf)
}

/// sha256 of `name` from a SHA256SUMS file ("<hex>  <name>" or "<hex> *<name>")
pub fn sum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let hash = it.next()?;
        let file = it.next()?.trim_start_matches('*');
        (file == name && hash.len() == 64).then(|| hash.to_lowercase())
    })
}

pub fn self_update(force: bool) -> Result<()> {
    let r = latest()?;
    let v = parse_version(&r.tag_name)?;
    if v <= current() && !force {
        println!("netbirdbuddy {} is the newest version", current());
        return Ok(());
    }
    let name = asset_name();
    let find = |n: &str| {
        r.assets
            .iter()
            .find(|a| a.name == n)
            .map(|a| a.browser_download_url.clone())
    };
    let bin_url = find(&name)
        .with_context(|| format!("release {} has no build for {TARGET} ({name})", r.tag_name))?;
    let sums_url = find("SHA256SUMS").context("release has no SHA256SUMS")?;
    let sums = String::from_utf8(download(&sums_url, 1 << 20)?)?;
    let want =
        sum_for(&sums, &name).with_context(|| format!("SHA256SUMS has no entry for {name}"))?;
    println!("downloading {name} ({})", r.tag_name);
    let bin = download(&bin_url, MAX_BINARY)?;
    let got = hex::encode(Sha256::digest(&bin));
    if got != want {
        bail!("checksum mismatch for {name}: expected {want}, got {got} – nothing replaced");
    }
    let tmp = std::env::temp_dir().join(format!("netbirdbuddy-update-{}", std::process::id()));
    crate::fsutil::write_atomic(&tmp, &bin, Some(0o755))?;
    let res = self_replace::self_replace(&tmp);
    let _ = std::fs::remove_file(&tmp);
    res.context("cannot replace the running binary (permissions? try with sudo)")?;
    println!("netbirdbuddy {} -> {v}", current());
    Ok(())
}

fn stamp() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))?;
    Some(base.join("netbirdbuddy").join("update-check"))
}

/// once a day: tell about a new version (or install it with NETBIRDBUDDY_AUTO_UPDATE=1).
/// Never fails the command that is running.
pub fn daily_check() {
    if std::env::var_os("NETBIRDBUDDY_NO_UPDATE_CHECK").is_some() {
        return;
    }
    let Some(stamp) = stamp() else { return };
    let fresh = std::fs::metadata(&stamp)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < Duration::from_secs(24 * 3600));
    if fresh {
        return;
    }
    let _ = std::fs::create_dir_all(stamp.parent().unwrap_or(&stamp));
    let _ = std::fs::write(&stamp, b"");
    if let Ok(Some(v)) = available() {
        if std::env::var_os("NETBIRDBUDDY_AUTO_UPDATE").is_some() {
            if let Err(e) = self_update(false) {
                eprintln!("netbirdbuddy: update to {v} failed: {e:#}");
            }
        } else {
            eprintln!(
                "netbirdbuddy {v} is available (now {}): netbirdbuddy self-update",
                current()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums() {
        let s = format!(
            "{}  netbirdbuddy-x86_64-unknown-linux-musl\n{} *netbirdbuddy-x86_64-pc-windows-msvc.exe\n",
            "a".repeat(64),
            "B".repeat(64)
        );
        assert_eq!(
            sum_for(&s, "netbirdbuddy-x86_64-unknown-linux-musl").unwrap(),
            "a".repeat(64)
        );
        assert_eq!(
            sum_for(&s, "netbirdbuddy-x86_64-pc-windows-msvc.exe").unwrap(),
            "b".repeat(64)
        );
        assert!(sum_for(&s, "other").is_none());
    }

    #[test]
    fn versions() {
        assert!(parse_version("v1.2.3").unwrap() > parse_version("1.2.2").unwrap());
        assert!(asset_name().starts_with("netbirdbuddy-"));
    }
}
