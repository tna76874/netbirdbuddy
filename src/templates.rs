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
    /// .env keys written empty, to be filled later (e.g. an API key that comes afterwards)
    pub empty_env: &'static [&'static str],
    /// .env keys with the uid / gid of the created directories
    pub uid_env: Option<(&'static str, &'static str)>,
    pub service: &'static str,
    pub port: u16,
    pub profile: Profile,
    pub hostname: &'static str,
    pub next_steps: &'static [&'static str],
    /// what the peer request asks the hub for (peer.yml `credentials`)
    pub credentials: Option<TemplateCredentials>,
    /// model server: peer.yml `backend` (kind, models from the answer MODELS)
    pub backend: Option<crate::config::BackendKind>,
}

/// credentials the hub creates for a template's project (handover file)
pub struct TemplateCredentials {
    /// an API key of the hub's AI gateway
    pub ai_gateway: bool,
    /// an OIDC client with this callback path below https://<fqdn>
    pub oidc_redirect: Option<&'static str>,
    /// name of the application in the identity provider
    pub oidc_name: Option<&'static str>,
    /// question whose answer names the application (wins over oidc_name)
    pub oidc_name_from: Option<&'static str>,
    /// (value of the handover file, .env key), see config::CREDENTIAL_VALUES
    pub env: &'static [(&'static str, &'static str)],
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
    empty_env: &[],
    uid_env: Some(("ADSUM_UID", "ADSUM_GID")),
    service: "adsum",
    port: 8080,
    profile: Profile::Web,
    hostname: "adsum",
    next_steps: &[
        "identity provider: client with redirect URI https://{{FQDN}}/api/auth/callback (the users' browsers reach it, adsum reaches the issuer over the internet)",
        "rootless Podman on Silverblue: the data mounts use :Z for SELinux; if ./postgres has wrong ownership, run `podman unshare chown -R 999:999 ./postgres`",
    ],
    credentials: None,
    backend: None,
},
Template {
    name: "openwebui",
    description: "Open WebUI chat for the hub's users, models from the hub's AI gateway, login at the hub's authentik",
    url: "https://github.com/open-webui/open-webui",
    files: &[
        File { path: "compose.yaml", content: include_str!("../templates/openwebui/compose.yaml"), mode: 0o644 },
    ],
    dirs: &["data"],
    questions: &[
        Question { key: "OIDC_NAME", prompt: "name of the login button", default: Some("Schul-Login"), secret: false },
        Question { key: "DEFAULT_ROLE", prompt: "new accounts: user (chat right away) or pending (an admin approves each)", default: Some("user"), secret: false },
    ],
    random_env: &["OPENWEBUI_SECRET_KEY"],
    answer_env: &[],
    // filled by `netbirdbuddy import <name>.json` (credentials of the hub)
    empty_env: &[
        "OPENWEBUI_OPENAI_API_KEY",
        "OPENWEBUI_OIDC_DISCOVERY_URL",
        "OPENWEBUI_OIDC_CLIENT_ID",
        "OPENWEBUI_OIDC_CLIENT_SECRET",
    ],
    uid_env: None,
    service: "open-webui",
    port: 8080,
    profile: Profile::AiFrontend,
    hostname: "chat",
    next_steps: &[
        "the hub creates the API key of the AI gateway ({{AI_GATEWAY_URL}}) and an OIDC client \
         (redirect URI https://{{FQDN}}/oauth/oidc/callback); netbirdbuddy import <name>.json puts them into .env",
        "the first account that logs in becomes the Open WebUI admin: log in yourself first",
        "the peer runs the kernel NetBird client (NET_ADMIN, /dev/net/tun) so the chat can reach the gateway; Open WebUI needs about 1 GB RAM",
    ],
    credentials: Some(TemplateCredentials {
        ai_gateway: true,
        oidc_redirect: Some("/oauth/oidc/callback"),
        oidc_name: Some("Open WebUI"),
        oidc_name_from: None,
        env: &[
            ("ai_gateway_api_key", "OPENWEBUI_OPENAI_API_KEY"),
            ("oidc_discovery_url", "OPENWEBUI_OIDC_DISCOVERY_URL"),
            ("oidc_client_id", "OPENWEBUI_OIDC_CLIENT_ID"),
            ("oidc_client_secret", "OPENWEBUI_OIDC_CLIENT_SECRET"),
        ],
    }),
    backend: None,
},
Template {
    name: "ollama",
    description: "Ollama model server for the hub's AI gateway (the hub offers its models to the users)",
    url: "https://ollama.com",
    files: &[
        File { path: "compose.yaml", content: include_str!("../templates/ollama/compose.yaml"), mode: 0o644 },
    ],
    dirs: &["models"],
    questions: &[
        Question { key: "MODELS", prompt: "models (comma separated, names as in https://ollama.com/library)", default: Some("llama3.2:3b"), secret: false },
    ],
    random_env: &[],
    answer_env: &[("OLLAMA_MODELS", "MODELS_LIST")],
    empty_env: &[],
    uid_env: None,
    service: "ollama",
    port: 11434,
    profile: Profile::AiBackend,
    hostname: "ollama",
    next_steps: &[
        "the request lists the models {{MODELS_LIST}}: the hub's AI gateway offers them by these names (no moderator work)",
        "only the hub's AI gateway reaches this peer (NetBird policy); the models download on the first start (several GB)",
        "a GPU: see the comment in compose.yaml; without one, small models (1-4 B parameters) are usable",
    ],
    credentials: None,
    backend: Some(crate::config::BackendKind::Ollama),
},
Template {
    name: "restic-rest",
    description: "restic REST server: backups of other peers and hosts inside the hub's NetBird network",
    url: "https://github.com/restic/rest-server",
    files: &[
        File { path: "compose.yaml", content: include_str!("../templates/restic-rest/compose.yaml"), mode: 0o644 },
    ],
    dirs: &["data"],
    questions: &[
        Question { key: "APPEND_ONLY", prompt: "append-only: clients may add backups, never delete them (yes/no)", default: Some("yes"), secret: false },
    ],
    random_env: &[],
    answer_env: &[("REST_OPTIONS", "REST_OPTIONS")],
    empty_env: &[],
    uid_env: None,
    service: "rest-server",
    port: 8000,
    profile: Profile::Backup,
    hostname: "backup",
    next_steps: &[
        "a user per client: docker compose exec rest-server create_user <client> <password>",
        "clients: peers in the NetBird group backup-clients, single services by name (hub: scripts/peer-import … --backup-client <peer>)",
        "on a client: netbirdbuddy backup repo add <name> rest:https://{{FQDN}}/<client>/ --env-file <file> (RESTIC_REST_USERNAME / RESTIC_REST_PASSWORD), then netbirdbuddy backup repo init <name>",
    ],
    credentials: None,
    backend: None,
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

/// the answer MODELS as a list (comma or space separated), each checked like the hub does
pub fn models(answer: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = vec![];
    for m in answer
        .split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !crate::config::valid_model(m) {
            bail!("model {m:?}: letters, digits and ._:/@+- only");
        }
        if !out.iter().any(|o| o == m) {
            out.push(m.to_string());
        }
    }
    if out.is_empty() || out.len() > crate::config::MAX_MODELS {
        bail!("models: 1 to {} names", crate::config::MAX_MODELS);
    }
    Ok(out)
}

pub fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(hex::encode(buf))
}

/// derived and checked values: ADMINS -> ADMINS_JSON, OIDC_ISSUER without a trailing /,
/// DEFAULT_ROLE user|pending, MODELS -> MODELS_LIST (space separated, checked)
pub fn derive(vars: &mut BTreeMap<String, String>) -> Result<()> {
    if let Some(m) = vars.get("MODELS").cloned() {
        let list = models(&m)?;
        vars.insert("MODELS_LIST".into(), list.join(" "));
    }
    if let Some(i) = vars.get_mut("OIDC_ISSUER") {
        *i = i.trim().trim_end_matches('/').to_string();
        if !i.starts_with("https://") {
            bail!("OIDC issuer {i:?}: must start with https://");
        }
    }
    if let Some(a) = vars.get("APPEND_ONLY").cloned() {
        let on = match a.trim().to_lowercase().as_str() {
            "yes" | "y" | "ja" | "j" | "true" => true,
            "no" | "n" | "nein" | "false" => false,
            _ => bail!("append-only: {a:?}? answer yes or no"),
        };
        vars.insert("APPEND_ONLY".into(), if on { "on" } else { "off" }.into());
        vars.insert(
            "REST_OPTIONS".into(),
            if on {
                "--private-repos --append-only"
            } else {
                "--private-repos"
            }
            .into(),
        );
    }
    if let Some(r) = vars.get("DEFAULT_ROLE") {
        if r != "user" && r != "pending" {
            bail!("new accounts: {r:?}? answer user or pending");
        }
    }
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
    Ok(())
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
        derive(&mut v).unwrap();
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
        let compose: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(d.path().join("compose.yaml")).unwrap())
                .unwrap();
        assert_eq!(
            compose["services"]["adsum"]["volumes"][0].as_str(),
            Some("./data:/data:Z")
        );
        assert_eq!(
            compose["services"]["postgres"]["volumes"][0].as_str(),
            Some("./postgres:/var/lib/postgresql/data:Z")
        );
        // a second run must not overwrite anything
        assert!(write(t, d.path(), &vars()).is_err());
    }

    #[test]
    fn openwebui_renders() {
        let t = find("openwebui").unwrap();
        assert_eq!(t.profile, Profile::AiFrontend);
        let mut v = BTreeMap::new();
        v.insert("FQDN".into(), "chat.nb.example.org".into());
        v.insert("DNS_DOMAIN".into(), "nb.example.org".into());
        v.insert(
            "AI_GATEWAY_URL".into(),
            "https://ai.nb.example.org:8443/v1".into(),
        );
        v.insert("OIDC_NAME".into(), "Schul-Login".into());
        v.insert("DEFAULT_ROLE".into(), "user".into());
        derive(&mut v).unwrap();
        let d = tempfile::tempdir().unwrap();
        write(t, d.path(), &v).unwrap();
        let text = std::fs::read_to_string(d.path().join("compose.yaml")).unwrap();
        let doc: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        let env = &doc["services"]["open-webui"]["environment"];
        assert_eq!(
            env["OPENAI_API_BASE_URL"].as_str(),
            Some("https://ai.nb.example.org:8443/v1")
        );
        // the OIDC client comes from the hub (netbirdbuddy import), through .env
        assert_eq!(
            env["OPENID_PROVIDER_URL"].as_str(),
            Some("${OPENWEBUI_OIDC_DISCOVERY_URL:?netbirdbuddy import <name>.json}")
        );
        // every .env value the template maps exists and is a known handover value
        let tc = t.credentials.as_ref().unwrap();
        for (val, key) in tc.env {
            assert!(crate::config::CREDENTIAL_VALUES.contains(val), "{val}");
            assert!(
                t.empty_env.contains(key) && text.contains(&format!("${{{key}")),
                "{key}"
            );
        }
        assert_eq!(
            env["OPENID_REDIRECT_URI"].as_str(),
            Some("https://chat.nb.example.org/oauth/oidc/callback")
        );
        assert_eq!(env["ENABLE_LOGIN_FORM"].as_str(), Some("false"));
        let p = crate::compose::Project::load(&d.path().join("compose.yaml")).unwrap();
        let svc = p.service("open-webui").unwrap();
        assert!(!svc.published && svc.ports == vec![8080]);
        // wrong answers are refused
        let mut bad = v.clone();
        bad.insert("DEFAULT_ROLE".into(), "admin".into());
        assert!(derive(&mut bad).is_err());
        bad.insert("DEFAULT_ROLE".into(), "user".into());
        bad.insert("OIDC_ISSUER".into(), "http://idp".into());
        assert!(derive(&mut bad).is_err());
    }

    #[test]
    fn ollama_renders() {
        let t = find("ollama").unwrap();
        assert_eq!(t.profile, Profile::AiBackend);
        let mut v = BTreeMap::new();
        v.insert("FQDN".into(), "ollama.nb.example.org".into());
        v.insert(
            "MODELS".into(),
            "llama3.2:3b, qwen2.5:1.5b llama3.2:3b".into(),
        );
        derive(&mut v).unwrap();
        assert_eq!(v["MODELS_LIST"], "llama3.2:3b qwen2.5:1.5b");
        let d = tempfile::tempdir().unwrap();
        write(t, d.path(), &v).unwrap();
        let p = crate::compose::Project::load(&d.path().join("compose.yaml")).unwrap();
        let svc = p.service("ollama").unwrap();
        assert!(!svc.published && svc.ports == vec![11434]);
        let mut bad = BTreeMap::new();
        bad.insert("MODELS".into(), "a b*".into());
        assert!(derive(&mut bad).is_err());
        bad.insert("MODELS".into(), " , ".into());
        assert!(derive(&mut bad).is_err());
    }

    #[test]
    fn restic_rest_renders() {
        let t = find("restic-rest").unwrap();
        assert_eq!(t.profile, Profile::Backup);
        let mut v = BTreeMap::new();
        v.insert("FQDN".to_string(), "backup.nb.example.org".to_string());
        v.insert("APPEND_ONLY".to_string(), "yes".to_string());
        derive(&mut v).unwrap();
        assert_eq!(v["REST_OPTIONS"], "--private-repos --append-only");
        let d = tempfile::tempdir().unwrap();
        write(t, d.path(), &v).unwrap();
        let p = crate::compose::Project::load(&d.path().join("compose.yaml")).unwrap();
        let svc = p.service("rest-server").unwrap();
        assert!(!svc.published && svc.ports == vec![8000]);
        v.insert("APPEND_ONLY".into(), "no".into());
        derive(&mut v).unwrap();
        assert_eq!(v["REST_OPTIONS"], "--private-repos");
        v.insert("APPEND_ONLY".into(), "maybe".into());
        assert!(derive(&mut v).is_err());
    }

    #[test]
    fn missing_placeholder_fails() {
        assert!(fill("x {{NOPE}} y", &BTreeMap::new()).is_err());
        assert_eq!(random_hex(24).unwrap().len(), 48);
    }
}
