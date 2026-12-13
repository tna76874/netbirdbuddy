//! Minimal .env handling: set keys without touching other lines or comments.

use anyhow::Result;
use std::fs;
use std::path::Path;

use crate::fsutil;

pub fn get(path: &Path, key: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    raw.lines().find_map(|l| {
        let l = l.trim_start();
        let rest = l.strip_prefix(key)?.strip_prefix('=')?;
        Some(unquote(rest.trim()))
    })
}

/// the keys set in a file (comments and blank lines skipped)
pub fn keys(path: &Path) -> Option<Vec<String>> {
    let raw = fs::read_to_string(path).ok()?;
    Some(
        raw.lines()
            .map(str::trim_start)
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim().to_string()))
            .filter(|k| !k.is_empty())
            .collect(),
    )
}

fn unquote(v: &str) -> String {
    let b = v.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

/// set (or add) `key=value`; `mode` for new or rewritten files (secrets: 0o600)
pub fn set(path: &Path, pairs: &[(&str, &str)], mode: u32) -> Result<()> {
    let raw = fs::read_to_string(path).unwrap_or_default();
    let mut lines: Vec<String> = raw.lines().map(String::from).collect();
    for (key, value) in pairs {
        let line = format!("{key}={}", quote(value));
        match lines.iter().position(|l| {
            l.trim_start()
                .strip_prefix(key)
                .is_some_and(|r| r.starts_with('='))
        }) {
            Some(i) => lines[i] = line,
            None => lines.push(line),
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    fsutil::write_atomic(path, body.as_bytes(), Some(mode))
}

/// remove keys (other lines stay)
pub fn remove(path: &Path, keys: &[&str], mode: u32) -> Result<()> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Ok(());
    };
    let lines: Vec<&str> = raw
        .lines()
        .filter(|l| {
            !keys.iter().any(|k| {
                l.trim_start()
                    .strip_prefix(k)
                    .is_some_and(|r| r.starts_with('='))
            })
        })
        .collect();
    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    fsutil::write_atomic(path, body.as_bytes(), Some(mode))
}

fn quote(v: &str) -> String {
    if v.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.:/@,+%".contains(c))
    {
        v.to_string()
    } else {
        format!("'{}'", v.replace('\'', ""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_keeps_other_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(".env");
        fs::write(&p, "# comment\nA=1\nB='x y'\n").unwrap();
        set(&p, &[("A", "2"), ("C", "a b")], 0o600).unwrap();
        let raw = fs::read_to_string(&p).unwrap();
        assert_eq!(raw, "# comment\nA=2\nB='x y'\nC='a b'\n");
        assert_eq!(get(&p, "B").unwrap(), "x y");
        assert_eq!(get(&p, "C").unwrap(), "a b");
        assert!(get(&p, "D").is_none());
        // AB must not match A
        set(&p, &[("AB", "9")], 0o600).unwrap();
        assert_eq!(get(&p, "A").unwrap(), "2");
    }
}
