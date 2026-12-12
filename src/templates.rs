//! Ready-made projects (`netbirdbuddy new <template>`): a compose project that is a
//! NetBird peer from the start. Files are embedded in the binary; `{{KEY}}` placeholders
//! are filled from the answers.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

use crate::fsutil;
use crate::profile::Profile;

pub struct File {
    pub path: &'static str,
    pub content: &'static str,
    pub mode: u32,
}

pub struct Question {
    pub key: &'static str,
    pub prompt: &'static str,
    pub default: Option<&'static str>,
    pub secret: bool,
}

pub struct Template {
    pub name: &'static str,
    pub description: &'static str,
    pub url: &'static str,
    pub files: &'static [File],
    /// directories to create (bind mounts), owned by the user running netbirdbuddy
    pub dirs: &'static [&'static str],
    pub questions: &'static [Question],
    /// .env keys with a random value (hex, 48 characters)
    pub random_env: &'static [&'static str],
    /// .env keys from answers: (env key, question key)
    pub answer_env: &'static [(&'static str, &'static str)],
    /// .env keys with the uid / gid of the created directories
    pub uid_env: Option<(&'static str, &'static str)>,
    pub service: &'static str,
    pub port: u16,
    pub profile: Profile,
    pub hostname: &'static str,
    pub next_steps: &'static [&'static str],
}

pub const TEMPLATES: &[Template] = &[Template {
    name: "adsum",
    description: "adsum with PostgreSQL, login by OIDC at an external identity provider",
    url: "https://github.com/tna76874/adsum",
    files: &[
        File { path: "compose.yaml", content: include_str!("../templates/adsum/compose.yaml"), mode: 0o644 },
        File { path: "data/config.json", content: include_str!("../templates/adsum/config.json"), mode: 0o600 },
    ],
    dirs: &["data", "postgres"],
    questions: &[
        Question { key: "OIDC_ISSUER", prompt: "OIDC issuer of the identity provider (https://…/realms/schule)", default: None, secret: false },
        Question { key: "OIDC_CLIENT_ID", prompt: "OIDC client ID", default: Some("adsum"), secret: false },
        Question { key: "OIDC_CLIENT_SECRET", prompt: "OIDC client secret", default: None, secret: true },
        Question { key: "ADMINS", prompt: "e-mail addresses of the first admins (comma separated)", default: None, secret: false },
    ],
    random_env: &["ADSUM_PG_PASSWORD"],
    answer_env: &[("ADSUM_OIDC_CLIENT_SECRET", "OIDC_CLIENT_SECRET")],
    uid_env: Some(("ADSUM_UID", "ADSUM_GID")),
    service: "adsum",
    port: 8080,
    profile: Profile::Web,
    hostname: "adsum",
    next_steps: &[
        "identity provider: client with redirect URI https://{{FQDN}}/api/auth/callback (the users' browsers reach it, adsum reaches the issuer over the internet)",
    ],
}];

pub fn find(name: &str) -> Result<&'static Template> {
    TEMPLATES.iter().find(|t| t.name == name).with_context(|| {
        format!(
            "unknown template {name:?} (available: {})",
            TEMPLATES
                .iter()
                .map(|t| t.name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

pub fn fill(text: &str, vars: &BTreeMap<String, String>) -> Result<String> {
    let mut out = text.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    if let Some(i) = out.find("{{") {
        let rest = &out[i..];
        let end = rest.find("}}").map(|e| e + 2).unwrap_or(rest.len().min(40));
        bail!("template placeholder without a value: {}", &rest[..end]);
    }
    Ok(out)
}

pub fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(hex::encode(buf))
}

/// derived values: ADMINS -> ADMINS_JSON
pub fn derive(vars: &mut BTreeMap<String, String>) {
    if let Some(a) = vars.get("ADMINS").cloned() {
        let list: Vec<String> = a
            .split([',', ' ', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        vars.insert(
            "ADMINS_JSON".into(),
            serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
        );
    }
}

/// write the template's files into `dir` (which must not contain a compose file yet)
pub fn write(t: &Template, dir: &Path, vars: &BTreeMap<String, String>) -> Result<Vec<String>> {
    if crate::compose::find(dir).is_some() {
        bail!(
            "{} already has a compose file: use `netbirdbuddy init` there",
            dir.display()
        );
    }
    let mut written = vec![];
    for d in t.dirs {
        std::fs::create_dir_all(dir.join(d))?;
    }
    for f in t.files {
        let path = dir.join(f.path);
        if path.exists() {
            bail!("{} exists already – nothing overwritten", path.display());
        }
        fsutil::write_atomic(&path, fill(f.content, vars)?.as_bytes(), Some(f.mode))?;
        written.push(f.path.to_string());
    }
    Ok(written)
}

/// uid/gid of a directory (unix), as strings
pub fn owner(dir: &Path) -> Option<(String, String)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(dir).ok()?;
        Some((m.uid().to_string(), m.gid().to_string()))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> BTreeMap<String, String> {
        let mut v = BTreeMap::new();
        v.insert("FQDN".into(), "adsum.nb.example.org".into());
        v.insert(
            "OIDC_ISSUER".into(),
            "https://idp.example.org/realms/s".into(),
        );
        v.insert("OIDC_CLIENT_ID".into(), "adsum".into());
        v.insert("ADMINS".into(), "a@example.org, b@example.org".into());
        derive(&mut v);
        v
    }

    #[test]
    fn adsum_renders() {
        let t = find("adsum").unwrap();
        let d = tempfile::tempdir().unwrap();
        write(t, d.path(), &vars()).unwrap();
        let cfg: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(d.path().join("data/config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg["auth"]["redirectUrl"],
            "https://adsum.nb.example.org/api/auth/callback"
        );
        assert_eq!(cfg["auth"]["admins"][1], "b@example.org");
        let p = crate::compose::Project::load(&d.path().join("compose.yaml")).unwrap();
        let svc = p.service("adsum").unwrap();
        assert!(!svc.published && svc.ports == vec![8080]);
        // a second run must not overwrite anything
        assert!(write(t, d.path(), &vars()).is_err());
    }

    #[test]
    fn missing_placeholder_fails() {
        assert!(fill("x {{NOPE}} y", &BTreeMap::new()).is_err());
        assert_eq!(random_hex(24).unwrap().len(), 48);
    }
}
