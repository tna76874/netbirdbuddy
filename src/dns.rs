//! DNS-01: which credentials a provider needs, and a check of the public DNS before the
//! first certificate is requested (Traefik / lego does the actual challenge).

use anyhow::{Context, Result};
use serde::Deserialize;
use std::time::Duration;

pub struct Provider {
    pub name: &'static str,
    pub title: &'static str,
    pub env: &'static [&'static str],
}

/// common lego providers (Traefik uses lego). Any other lego provider works as well:
/// https://go-acme.github.io/lego/dns/ lists them with their variables.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        name: "cloudflare",
        title: "Cloudflare (API token, Zone:DNS:Edit)",
        env: &["CF_DNS_API_TOKEN"],
    },
    Provider {
        name: "hetzner",
        title: "Hetzner DNS",
        env: &["HETZNER_API_KEY"],
    },
    Provider {
        name: "ionos",
        title: "IONOS",
        env: &["IONOS_API_KEY"],
    },
    Provider {
        name: "inwx",
        title: "INWX",
        env: &["INWX_USERNAME", "INWX_PASSWORD"],
    },
    Provider {
        name: "netcup",
        title: "netcup",
        env: &[
            "NETCUP_CUSTOMER_NUMBER",
            "NETCUP_API_KEY",
            "NETCUP_API_PASSWORD",
        ],
    },
    Provider {
        name: "allinkl",
        title: "ALL-INKL",
        env: &["ALL_INKL_LOGIN", "ALL_INKL_PASSWORD"],
    },
    Provider {
        name: "desec",
        title: "deSEC",
        env: &["DESEC_TOKEN"],
    },
    Provider {
        name: "ovh",
        title: "OVH",
        env: &[
            "OVH_ENDPOINT",
            "OVH_APPLICATION_KEY",
            "OVH_APPLICATION_SECRET",
            "OVH_CONSUMER_KEY",
        ],
    },
    Provider {
        name: "route53",
        title: "AWS Route 53",
        env: &["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"],
    },
    Provider {
        name: "digitalocean",
        title: "DigitalOcean",
        env: &["DO_AUTH_TOKEN"],
    },
    Provider {
        name: "gandiv5",
        title: "Gandi",
        env: &["GANDIV5_PERSONAL_ACCESS_TOKEN"],
    },
    Provider {
        name: "acme-dns",
        title: "acme-dns (zone WITHOUT API: one CNAME _acme-challenge.<name> -> acme-dns)",
        env: &["ACME_DNS_API_BASE", "ACME_DNS_STORAGE_PATH"],
    },
];

pub fn provider(name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.name == name)
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohRecord>,
}

#[derive(Debug, Deserialize)]
struct DohRecord {
    #[serde(rename = "type")]
    rtype: u32,
    data: String,
}

/// DNS over HTTPS (works behind firewalls that block port 53)
fn query(name: &str, rtype: &str) -> Result<(u32, Vec<(u32, String)>)> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .build();
    let r: DohAnswer = agent
        .get("https://cloudflare-dns.com/dns-query")
        .query("name", name)
        .query("type", rtype)
        .set("accept", "application/dns-json")
        .call()
        .with_context(|| format!("DNS query {name} {rtype}"))?
        .into_json()?;
    Ok((
        r.status,
        r.answer.into_iter().map(|a| (a.rtype, a.data)).collect(),
    ))
}

pub struct Finding {
    pub ok: bool,
    pub text: String,
}

/// check the public DNS for the DNS-01 challenge of `fqdn` (zone `dns_domain`)
pub fn check(fqdn: &str, dns_domain: &str, provider: &str) -> Vec<Finding> {
    let mut out = vec![];
    let mut push = |ok: bool, text: String| out.push(Finding { ok, text });
    // the zone (or a parent) must be publicly delegated
    let mut zone = dns_domain.to_string();
    let mut found = None;
    loop {
        match query(&zone, "NS") {
            Ok((0, a)) if a.iter().any(|(t, _)| *t == 2) => {
                found = Some((
                    zone.clone(),
                    a.into_iter()
                        .filter(|(t, _)| *t == 2)
                        .map(|x| x.1)
                        .collect::<Vec<_>>(),
                ));
                break;
            }
            Ok(_) => {}
            Err(e) => {
                push(false, format!("DNS over HTTPS not reachable: {e:#}"));
                return out;
            }
        }
        match zone.split_once('.') {
            Some((_, rest)) if rest.contains('.') => zone = rest.to_string(),
            _ => break,
        }
    }
    match found {
        Some((z, ns)) => push(true, format!("zone {z}: name servers {}", ns.join(", "))),
        None => push(false, format!("no public zone found for {dns_domain}: Let's Encrypt cannot check a TXT record there")),
    }
    let challenge = format!("_acme-challenge.{fqdn}");
    match query(&challenge, "CNAME") {
        Ok((0, a)) if a.iter().any(|(t, _)| *t == 5) => {
            let target: Vec<_> = a.into_iter().filter(|(t, _)| *t == 5).map(|x| x.1).collect();
            push(true, format!("{challenge} is delegated (CNAME {})", target.join(", ")));
        }
        Ok(_) if provider == "acme-dns" => push(
            false,
            format!("acme-dns needs a CNAME {challenge} -> <subdomain>.<acme-dns domain> (shown after the first registration)"),
        ),
        Ok(_) => push(true, format!("{challenge}: no delegation, the provider {provider} writes the TXT record directly")),
        Err(e) => push(false, format!("{challenge}: {e:#}")),
    }
    match query(fqdn, "A") {
        Ok((0, a)) if !a.is_empty() => push(
            true,
            format!("{fqdn} has a public A record ({}): not needed, NetBird DNS answers inside the network", a.into_iter().map(|x| x.1).collect::<Vec<_>>().join(", ")),
        ),
        _ => push(true, format!("{fqdn}: no public record (fine, the name resolves only inside NetBird)")),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn providers_unique() {
        let mut names: Vec<_> = PROVIDERS.iter().map(|p| p.name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), PROVIDERS.len());
        assert!(provider("cloudflare").is_some());
        assert!(provider("nope").is_none());
    }
}
