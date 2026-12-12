//! The hub's handover file (`./deploy <hub> peer <request>` writes
//! .state/peers/<hub>/<name>.json): the setup key plus what the hub thinks the peer is.
//! Checked against peer.yml before the key is taken, so a file for another peer or hub
//! cannot slip in.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::Path;

use crate::config::PeerConfig;

#[derive(Debug, Deserialize)]
pub struct Handover {
    pub format: u32,
    #[serde(default)]
    pub hub: String,
    pub peer: String,
    pub management_url: String,
    pub dns_domain: String,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub access_groups: Vec<String>,
    pub setup_key: String,
    #[serde(default)]
    pub setup_key_expires: String,
}

pub fn parse(text: &str) -> Result<Handover> {
    let h: Handover = serde_json::from_str(text)
        .context("not a handover file of the hub (JSON with peer, setup_key, …)")?;
    if h.format != 1 {
        bail!(
            "handover format {} – this netbirdbuddy knows 1 (netbirdbuddy self-update)",
            h.format
        );
    }
    Ok(h)
}

/// problems of a handover file for this peer (empty = fits)
pub fn mismatches(h: &Handover, cfg: &PeerConfig) -> Vec<String> {
    let mut out = vec![];
    if h.peer != cfg.name {
        out.push(format!(
            "the file is for peer {:?}, this project is {:?}",
            h.peer, cfg.name
        ));
    }
    let norm = |u: &str| u.trim_end_matches('/').to_ascii_lowercase();
    if norm(&h.management_url) != norm(&cfg.hub.management_url) {
        out.push(format!(
            "hub {} in the file, {} in peer.yml",
            h.management_url, cfg.hub.management_url
        ));
    }
    if h.dns_domain.trim_end_matches('.') != cfg.hub.dns_domain.trim_end_matches('.') {
        out.push(format!(
            "NetBird domain {} in the file, {} in peer.yml",
            h.dns_domain, cfg.hub.dns_domain
        ));
    }
    if !h.services.is_empty() && !h.services.contains(&cfg.hostname) {
        out.push(format!(
            "the hub registered the name(s) {}, this peer uses {}",
            h.services.join(", "),
            cfg.hostname
        ));
    }
    out
}

/// read, check and return the key
pub fn read(path: &Path, cfg: &PeerConfig) -> Result<String> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let h = parse(&text).with_context(|| path.display().to_string())?;
    let bad = mismatches(&h, cfg);
    if !bad.is_empty() {
        bail!(
            "{} does not fit this project:\n  {}\nAsk the hub admin for the file of this peer (./deploy <hub> peer <request>).",
            path.display(),
            bad.join("\n  ")
        );
    }
    println!(
        "handover file of hub {}: peer {}, groups {}{}",
        if h.hub.is_empty() { "?" } else { &h.hub },
        h.peer,
        if h.access_groups.is_empty() {
            "–".to_string()
        } else {
            h.access_groups.join(", ")
        },
        if h.setup_key_expires.is_empty() {
            String::new()
        } else {
            format!(", key valid until {}", h.setup_key_expires)
        }
    );
    Ok(h.setup_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::sample;

    fn file(peer: &str, url: &str, dns: &str) -> String {
        format!(
            r#"{{"format": 1, "hub": "hub-1", "hub_units": [], "peer": "{peer}",
               "management_url": "{url}", "dns_domain": "{dns}", "services": ["wiki"],
               "access_groups": ["dienste-alle"], "setup_key": "ABCDEFGH-1234-5678-9ABC-DEF012345678",
               "setup_key_expires": "2026-12-26"}}"#
        )
    }

    #[test]
    fn fits_and_mismatches() {
        let c = sample();
        let ok = parse(&file(&c.name, &c.hub.management_url, &c.hub.dns_domain)).unwrap();
        assert!(mismatches(&ok, &c).is_empty(), "{:?}", mismatches(&ok, &c));
        let other = parse(&file("other", "https://nb.other.org/", "nb.other.org")).unwrap();
        assert_eq!(mismatches(&other, &c).len(), 3);
        assert!(parse("{\"format\": 2, \"peer\": \"x\", \"management_url\": \"\", \"dns_domain\": \"\", \"setup_key\": \"\"}").is_err());
        assert!(parse("not json").is_err());
    }
}
