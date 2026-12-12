//! Reading the existing compose project. The tool never rewrites the user's compose
//! file: it only reads it (after a backup) and writes its own overlay next to it.

use anyhow::{bail, Context, Result};
use serde_yaml::{Mapping, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// file names docker compose looks for, in its order
pub const CANDIDATES: [&str; 4] = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

pub fn find(project: &Path) -> Option<PathBuf> {
    CANDIDATES
        .iter()
        .map(|c| project.join(c))
        .find(|p| p.is_file())
}

#[derive(Debug, Clone)]
pub struct Project {
    pub doc: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub image: Option<String>,
    /// container ports (from ports: and expose:)
    pub ports: Vec<u16>,
    /// ports published on the host (short or long syntax present)
    pub published: bool,
    /// networks the service is in ("default" when none are listed)
    pub networks: Vec<String>,
    /// network_mode, if set (host, service:x, container:x, none)
    pub network_mode: Option<String>,
}

impl Project {
    pub fn load(path: &Path) -> Result<Project> {
        let raw =
            fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("{} is not a compose file", path.display()))
    }

    pub fn parse(raw: &str) -> Result<Project> {
        let doc: Value = serde_yaml::from_str(raw)?;
        if !doc.is_mapping() {
            bail!("top level is not a mapping");
        }
        let p = Project { doc };
        if p.services().is_empty() {
            bail!("no services");
        }
        Ok(p)
    }

    fn services_map(&self) -> Option<&Mapping> {
        self.doc.get("services").and_then(Value::as_mapping)
    }

    pub fn services(&self) -> Vec<ServiceInfo> {
        let Some(m) = self.services_map() else {
            return vec![];
        };
        m.iter()
            .filter_map(|(k, v)| Some(service_info(k.as_str()?, v)))
            .collect()
    }

    pub fn service(&self, name: &str) -> Option<ServiceInfo> {
        self.services().into_iter().find(|s| s.name == name)
    }

    pub fn has_service(&self, name: &str) -> bool {
        self.services_map()
            .map(|m| m.contains_key(Value::from(name)))
            .unwrap_or(false)
    }

    /// networks declared at the top level
    #[cfg(test)]
    pub fn networks(&self) -> Vec<String> {
        self.doc
            .get("networks")
            .and_then(Value::as_mapping)
            .map(|m| {
                m.keys()
                    .filter_map(|k| k.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn service_info(name: &str, v: &Value) -> ServiceInfo {
    let mut ports = vec![];
    let mut published = false;
    if let Some(seq) = v.get("ports").and_then(Value::as_sequence) {
        for p in seq {
            match p {
                Value::Mapping(m) => {
                    if let Some(t) = m.get("target").and_then(as_port) {
                        ports.push(t);
                    }
                    if m.get("published").is_some() {
                        published = true;
                    }
                }
                other => {
                    if let Some(s) = scalar(other) {
                        let (container, host) = parse_short_port(&s);
                        if let Some(c) = container {
                            ports.push(c);
                        }
                        published |= host;
                    }
                }
            }
        }
    }
    if let Some(seq) = v.get("expose").and_then(Value::as_sequence) {
        for p in seq {
            if let Some(s) = scalar(p) {
                if let Some(c) = s.split('/').next().and_then(|x| x.split('-').next()) {
                    if let Ok(n) = c.trim().parse() {
                        ports.push(n);
                    }
                }
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    let networks = match v.get("networks") {
        Some(Value::Sequence(s)) => s
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        Some(Value::Mapping(m)) => m
            .keys()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => vec![],
    };
    let network_mode = v
        .get("network_mode")
        .and_then(Value::as_str)
        .map(String::from);
    let networks = if networks.is_empty() && network_mode.is_none() {
        vec!["default".into()]
    } else {
        networks
    };
    ServiceInfo {
        name: name.into(),
        image: v.get("image").and_then(Value::as_str).map(String::from),
        ports,
        published,
        networks,
        network_mode,
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn as_port(v: &Value) -> Option<u16> {
    scalar(v).and_then(|s| s.parse().ok())
}

/// short port syntax: "80", "8080:80", "127.0.0.1:8080:80/tcp", "[::1]:8080:80",
/// "8000-8001:80-81". Returns (first container port, published on the host?)
pub fn parse_short_port(s: &str) -> (Option<u16>, bool) {
    let s = s.split('/').next().unwrap_or(s);
    // strip an IPv6 host address in brackets
    let s = match s.rfind(']') {
        Some(i) => s[i + 1..].trim_start_matches(':'),
        None => s,
    };
    let parts: Vec<&str> = s.split(':').collect();
    let container = parts
        .last()
        .and_then(|c| c.split('-').next()?.trim().parse().ok());
    // "80" alone publishes a random host port as well
    (container, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
services:
  app:
    image: ghcr.io/example/app:1
    ports: ["127.0.0.1:8080:80/tcp", {target: 9000, published: 9000}]
    expose: ["3000"]
    networks: [front, back]
  db:
    image: postgres:17
    networks:
      back: {}
  worker:
    image: busybox
    network_mode: "service:app"
  plain:
    build: .
networks:
  front: {}
  back: {}
"#;

    #[test]
    fn reads_services() {
        let p = Project::parse(SAMPLE).unwrap();
        let app = p.service("app").unwrap();
        assert_eq!(app.ports, vec![80, 3000, 9000]);
        assert!(app.published);
        assert_eq!(app.networks, vec!["front", "back"]);
        let db = p.service("db").unwrap();
        assert!(!db.published && db.ports.is_empty());
        assert_eq!(db.networks, vec!["back"]);
        let w = p.service("worker").unwrap();
        assert_eq!(w.network_mode.as_deref(), Some("service:app"));
        assert!(w.networks.is_empty());
        assert_eq!(p.service("plain").unwrap().networks, vec!["default"]);
        assert_eq!(p.networks(), vec!["front", "back"]);
    }

    #[test]
    fn short_ports() {
        assert_eq!(parse_short_port("80"), (Some(80), true));
        assert_eq!(parse_short_port("8080:80"), (Some(80), true));
        assert_eq!(parse_short_port("127.0.0.1:8080:80/udp"), (Some(80), true));
        assert_eq!(parse_short_port("[::1]:8080:80"), (Some(80), true));
        assert_eq!(parse_short_port("8000-8001:80-81"), (Some(80), true));
    }

    #[test]
    fn rejects_non_compose() {
        assert!(Project::parse("- a\n- b\n").is_err());
        assert!(Project::parse("version: '3'\n").is_err());
    }
}
