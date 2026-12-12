//! DNS-01: which credentials a provider needs, and a check of the public DNS (with CNAME
//! delegation to another zone) before the certificate is requested (lego does the challenge).

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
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
        name: "dode",
        title: "Domain Offensive (do.de, API token)",
        env: &["DODE_TOKEN"],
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

// ---------------------------------------------------------------------------------------
// The check: what Let's Encrypt will see for _acme-challenge.<fqdn>, hop by hop.
//
//   _acme-challenge.wiki.nb.example.org   (zone of the hub's NetBird domain)
//        CNAME -> wiki.acme.other.net     (zone other.net: your DNS provider writes here)
//        TXT   "<token>"                  (only while lego runs)
//
// For every name of the chain: the recursive view of two public resolvers (DNS over HTTPS,
// works behind firewalls) and the answer of every authoritative name server of its zone
// (port 53; skipped when blocked). Errors anywhere in the chain show up at their hop.
// ---------------------------------------------------------------------------------------

use crate::dnswire::{self, norm, CNAME, DNAME, NOERROR, NXDOMAIN, SERVFAIL, TXT};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Fail,
}

pub struct Finding {
    pub level: Level,
    pub text: String,
}

/// the result of `check`
pub struct Report {
    pub findings: Vec<Finding>,
    /// the CNAME target found in DNS when peer.yml (acme.delegate) is missing it or differs
    pub suggest_delegate: Option<String>,
}

impl Finding {
    pub fn tag(&self) -> &'static str {
        match self.level {
            Level::Ok => "ok  ",
            Level::Info => "info",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        }
    }
}

// by IP address: the local resolver may be NetBird's (or any VPN's) and must not be asked,
// not even for the resolvers' own names. Both certificates cover the IP address.
const RESOLVERS: [(&str, &str); 2] = [
    ("Cloudflare", "https://1.1.1.1/dns-query"),
    ("Google", "https://8.8.8.8/resolve"),
];

/// the same resolvers on port 53, used when DNS over HTTPS does not get through
fn resolver_ips(url: &str) -> [IpAddr; 2] {
    if url.contains("8.8.8.8") {
        [IpAddr::from([8, 8, 8, 8]), IpAddr::from([8, 8, 4, 4])]
    } else {
        [IpAddr::from([1, 1, 1, 1]), IpAddr::from([1, 0, 0, 1])]
    }
}

/// set once DNS over HTTPS failed: from then on port 53 only
static NO_DOH: AtomicBool = AtomicBool::new(false);
const MAX_HOPS: usize = 8;

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "Status")]
    status: u8,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohRecord>,
    #[serde(rename = "Authority", default)]
    authority: Vec<DohRecord>,
}

#[derive(Debug, Deserialize)]
struct DohRecord {
    name: String,
    #[serde(rename = "type")]
    rtype: u16,
    data: String,
}

/// ask a public resolver: DNS over HTTPS, or port 53 if HTTPS does not get through.
/// `cd`: DNSSEC checking disabled
fn doh(url: &str, name: &str, rtype: &str, cd: bool) -> Result<DohAnswer> {
    if !NO_DOH.load(Ordering::Relaxed) {
        match doh_https(url, name, rtype, cd) {
            Ok(a) => return Ok(a),
            Err(e) => {
                NO_DOH.store(true, Ordering::Relaxed);
                eprintln!("note: DNS over HTTPS failed ({e:#}), asking the resolvers on port 53");
            }
        }
    }
    doh_udp(url, name, rtype, cd)
}

fn doh_udp(url: &str, name: &str, rtype: &str, cd: bool) -> Result<DohAnswer> {
    let qtype = match rtype {
        "A" => dnswire::A,
        "AAAA" => dnswire::AAAA,
        "NS" => dnswire::NS,
        "CNAME" => CNAME,
        "SOA" => dnswire::SOA,
        "TXT" => TXT,
        other => bail!("record type {other}"),
    };
    let conv = |v: Vec<dnswire::Rr>| -> Vec<DohRecord> {
        v.into_iter()
            .map(|rr| DohRecord {
                name: norm(&rr.name),
                rtype: rr.rtype,
                data: rr.data,
            })
            .collect()
    };
    let mut last = None;
    for ip in resolver_ips(url) {
        match dnswire::query_recursive(ip, name, qtype, cd) {
            Ok(r) => {
                return Ok(DohAnswer {
                    status: r.rcode,
                    answer: conv(r.answers),
                    authority: conv(r.authority),
                })
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no resolver")))
        .with_context(|| format!("DNS on port 53 ({url}): {name} {rtype}"))
}

fn doh_https(url: &str, name: &str, rtype: &str, cd: bool) -> Result<DohAnswer> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .build();
    let mut r: DohAnswer = agent
        .get(url)
        .query("name", name)
        .query("type", rtype)
        .query("cd", if cd { "1" } else { "0" })
        .set("accept", "application/dns-json")
        .call()
        .with_context(|| format!("DNS over HTTPS {url}: {name} {rtype}"))?
        .into_json()?;
    for rec in r.answer.iter_mut().chain(r.authority.iter_mut()) {
        rec.name = norm(&rec.name);
        if matches!(rec.rtype, CNAME | DNAME | 2 | 6) {
            // NS, CNAME, DNAME: a name; SOA: the first field is the primary name server
            rec.data = norm(rec.data.split_whitespace().next().unwrap_or(""));
        } else if rec.rtype == TXT {
            rec.data = rec.data.trim_matches('"').replace("\" \"", "");
        }
    }
    Ok(r)
}

/// the chain as one resolver sees it
#[derive(Debug, Clone, PartialEq)]
struct Chain {
    status: u8,
    /// CNAME targets in order (DNAME-synthesised ones included)
    hops: Vec<String>,
    dnames: Vec<(String, String)>,
    txt: Vec<String>,
}

fn chain_from(start: &str, a: &DohAnswer) -> Chain {
    let mut hops = vec![];
    let mut cur = norm(start);
    // follow in order, the answer section is not guaranteed to be sorted
    for _ in 0..=MAX_HOPS {
        match a.answer.iter().find(|r| r.rtype == CNAME && r.name == cur) {
            Some(r) if !hops.contains(&r.data) && r.data != norm(start) => {
                hops.push(r.data.clone());
                cur = r.data.clone();
            }
            Some(r) => {
                hops.push(r.data.clone()); // loop: shown as such
                break;
            }
            None => break,
        }
    }
    Chain {
        status: a.status,
        hops,
        dnames: a
            .answer
            .iter()
            .filter(|r| r.rtype == DNAME)
            .map(|r| (r.name.clone(), r.data.clone()))
            .collect(),
        txt: a
            .answer
            .iter()
            .filter(|r| r.rtype == TXT && r.name == cur)
            .map(|r| r.data.clone())
            .collect(),
    }
}

/// the zone a name lives in (from the SOA in the answer or the authority section)
/// the zone `name` belongs to. A resolver follows a CNAME on `name` and returns the SOA of the
/// target's zone, so an SOA counts only if it is `name` or one of its parents and `name` has no
/// CNAME; otherwise the parent is asked (a CNAME is never at a zone apex).
fn zone_of(url: &str, name: &str, cd: bool) -> Result<Option<String>> {
    let mut q = norm(name);
    loop {
        let a = doh(url, &q, "SOA", cd)?;
        if let Some(z) = soa_owner(&q, &a) {
            return Ok(Some(z));
        }
        match q.split_once('.') {
            Some((_, parent)) if !parent.is_empty() => q = parent.to_string(),
            _ => return Ok(None),
        }
    }
}

fn soa_owner(q: &str, a: &DohAnswer) -> Option<String> {
    if a.answer.iter().any(|r| r.rtype == CNAME && r.name == q) {
        return None;
    }
    a.answer
        .iter()
        .chain(a.authority.iter())
        .filter(|r| r.rtype == 6)
        .map(|r| r.name.clone())
        .find(|z| q == z || q.ends_with(&format!(".{z}")))
}

fn name_servers(url: &str, zone: &str, cd: bool) -> Result<Vec<String>> {
    let a = doh(url, zone, "NS", cd)?;
    let mut ns: Vec<String> = a
        .answer
        .iter()
        .filter(|r| r.rtype == 2 && r.name == norm(zone))
        .map(|r| r.data.clone())
        .collect();
    ns.sort();
    Ok(ns)
}

fn addresses(url: &str, host: &str) -> Vec<IpAddr> {
    let mut out = vec![];
    for t in ["A", "AAAA"] {
        if let Ok(a) = doh(url, host, t, false) {
            out.extend(
                a.answer
                    .iter()
                    .filter(|r| r.rtype == 1 || r.rtype == 28)
                    .filter_map(|r| r.data.parse::<IpAddr>().ok()),
            );
        }
    }
    out
}

/// what one authoritative server says about `name`: Ok(description) or Err(problem)
fn ask_authoritative(ip: IpAddr, name: &str, expect_cname: Option<&str>) -> (Level, String) {
    let qtype = if expect_cname.is_some() { CNAME } else { TXT };
    match dnswire::query(ip, name, qtype) {
        Err(e) => (Level::Info, format!("no answer ({e:#})")),
        Ok(r) if r.rcode != NOERROR && r.rcode != NXDOMAIN => (
            Level::Fail,
            format!(
                "{} – the server does not serve this zone",
                dnswire::rcode_name(r.rcode)
            ),
        ),
        Ok(r) if !r.aa => match r.authority.iter().find(|x| x.rtype == dnswire::NS) {
            // the name is in a sub-zone this server delegates
            Some(ns) => (
                Level::Warn,
                format!("referral to {} (zone {}): the name lives in a delegated sub-zone", ns.data, ns.name),
            ),
            None => (
                Level::Fail,
                "not authoritative (lame delegation: listed as name server, does not have the zone)"
                    .into(),
            ),
        },
        Ok(r) => {
            let cname = r
                .answers
                .iter()
                .find(|x| x.rtype == CNAME && x.name == norm(name))
                .map(|x| x.data.clone());
            let txt: Vec<String> = r
                .answers
                .iter()
                .filter(|x| x.rtype == TXT && x.name == norm(name))
                .map(|x| x.data.clone())
                .collect();
            match (expect_cname, cname) {
                (Some(want), Some(got)) if got == want => (Level::Ok, format!("CNAME {got}")),
                (Some(want), Some(got)) => (
                    Level::Warn,
                    format!("CNAME {got}, the resolvers see {want} (changed recently? TTL)"),
                ),
                (Some(want), None) => (
                    Level::Warn,
                    format!(
                        "{} without CNAME, the resolvers see {want} (changed recently? TTL)",
                        dnswire::rcode_name(r.rcode)
                    ),
                ),
                (None, Some(got)) => (Level::Warn, format!("CNAME {got}: the chain goes on here")),
                (None, None) if txt.is_empty() => (
                    Level::Ok,
                    format!("{}, no TXT record", dnswire::rcode_name(r.rcode)),
                ),
                (None, None) => (Level::Ok, format!("TXT {}", txt.join(" | "))),
            }
        }
    }
}

pub struct CheckInput<'a> {
    pub fqdn: &'a str,
    pub dns_domain: &'a str,
    pub provider: &'a str,
    /// expected CNAME target of _acme-challenge.<fqdn> (acme.delegate)
    pub delegate: Option<&'a str>,
    /// a TXT value that must be visible now (during a manual challenge)
    pub txt: Option<&'a str>,
    /// ask the authoritative servers on port 53
    pub authoritative: bool,
}

pub fn check(input: &CheckInput) -> Report {
    let mut suggest_delegate = None;
    let findings = check_inner(input, &mut suggest_delegate);
    Report {
        findings,
        suggest_delegate,
    }
}

fn check_inner(input: &CheckInput, suggest_delegate: &mut Option<String>) -> Vec<Finding> {
    let mut out = vec![];
    let mut push = |level: Level, text: String| out.push(Finding { level, text });
    let url = RESOLVERS[0].1;
    let fqdn = norm(input.fqdn);
    let dns_domain = norm(input.dns_domain);
    let start = format!("_acme-challenge.{fqdn}");

    // 1. the NetBird domain: a public zone, and no CNAME on the domain itself
    let nb_zone = match zone_of(url, &dns_domain, true) {
        Err(e) => {
            push(Level::Fail, format!("DNS over HTTPS not reachable: {e:#}"));
            return out;
        }
        Ok(None) => {
            push(
                Level::Fail,
                format!("{dns_domain}: no public zone found – Let's Encrypt cannot look up a TXT record below it"),
            );
            None
        }
        Ok(Some(z)) if !z.contains('.') => {
            push(
                Level::Fail,
                format!("{dns_domain}: only the top-level zone {z} answers – the domain is not registered or not delegated"),
            );
            None
        }
        Ok(Some(z)) => {
            let ns = name_servers(url, &z, true).unwrap_or_default();
            push(
                Level::Ok,
                format!(
                    "NetBird domain {dns_domain}: public zone {z} (name servers {})",
                    ns.join(", ")
                ),
            );
            Some(z)
        }
    };
    if let Ok(a) = doh(url, &dns_domain, "CNAME", true) {
        if let Some(r) = a
            .answer
            .iter()
            .find(|r| r.rtype == CNAME && r.name == dns_domain)
        {
            push(
                Level::Fail,
                format!(
                    "{dns_domain} itself is a CNAME to {}: a CNAME covers only that one name, names below it \
                     ({start}) cannot be looked up through it. Put the CNAME on {start} instead (see docs/dns-01.md)",
                    r.data
                ),
            );
        }
    }

    // 2. the chain, as two public resolvers see it (with DNSSEC validation)
    let mut views = vec![];
    for (rname, rurl) in RESOLVERS {
        match doh(rurl, &start, "TXT", false) {
            Ok(a) => views.push((rname, chain_from(&start, &a))),
            Err(e) => push(Level::Warn, format!("resolver {rname}: {e:#}")),
        }
    }
    let Some((_, mut chain)) = views.first().cloned() else {
        return out;
    };
    let mut cd = false;
    if views.iter().any(|(_, c)| c.status == SERVFAIL) {
        match doh(url, &start, "TXT", true) {
            Ok(a) if a.status != SERVFAIL => {
                push(
                    Level::Fail,
                    "SERVFAIL, but an answer with DNSSEC checking disabled: DNSSEC is broken in the chain \
                     (DS record without matching DNSKEY, expired signatures). Let's Encrypt validates and fails. \
                     The hop below marked DNSSEC shows where."
                        .into(),
                );
                chain = chain_from(&start, &a);
                cd = true;
            }
            _ => push(
                Level::Fail,
                format!("{start}: SERVFAIL – a name server in the chain does not answer correctly (see the hops)"),
            ),
        }
    }
    if views.len() == 2 && views[0].1 != views[1].1 {
        push(
            Level::Warn,
            format!(
                "the resolvers disagree: {} sees {}, {} sees {} – a recent change still cached (TTL), or a name server \
                 of the chain gives different answers",
                views[0].0,
                describe(&views[0].1),
                views[1].0,
                describe(&views[1].1)
            ),
        );
    }
    for (from, to) in &chain.dnames {
        push(
            Level::Info,
            format!("DNAME {from} -> {to}: rewrites every name below {from}"),
        );
    }

    // 3. hop by hop
    let names: Vec<String> = std::iter::once(start.clone())
        .chain(chain.hops.iter().cloned())
        .collect();
    let looped = {
        let mut seen = std::collections::HashSet::new();
        names.iter().any(|n| !seen.insert(n.clone()))
    };
    if looped {
        push(Level::Fail, format!("CNAME loop: {}", names.join(" -> ")));
    } else if chain.hops.len() > MAX_HOPS {
        push(
            Level::Fail,
            format!("CNAME chain longer than {MAX_HOPS} hops"),
        );
    }
    let mut final_zone = None;
    for (i, name) in names.iter().enumerate() {
        if looped && i > 0 && names[..i].contains(name) {
            break;
        }
        let next = names.get(i + 1).map(String::as_str);
        let last = next.is_none();
        let label = if i == 0 {
            "start".to_string()
        } else {
            format!("hop {i}")
        };
        let zone = zone_of(url, name, cd).ok().flatten();
        let what = match next {
            Some(n) => format!("CNAME -> {n}"),
            None if chain.status == NXDOMAIN => {
                "does not exist (fine: lego creates the TXT record here during the challenge)"
                    .into()
            }
            None if chain.txt.is_empty() => "no TXT record now (fine outside a challenge)".into(),
            None => format!("TXT {}", chain.txt.join(" | ")),
        };
        let zone_text = match &zone {
            Some(z) if !z.contains('.') => {
                push(
                    Level::Fail,
                    format!(
                        "{label}: {name} – only the top-level zone {z} answers: the domain of this CNAME target \
                         is not registered or not delegated (typo in the CNAME?)"
                    ),
                );
                continue;
            }
            Some(z) => z.clone(),
            None => {
                push(
                    Level::Fail,
                    format!("{label}: {name} – no zone found for this name"),
                );
                continue;
            }
        };
        if last {
            final_zone = Some(zone_text.clone());
        }
        // DNSSEC per hop: SERVFAIL with validation, an answer without
        if cd {
            if let (Ok(v), Ok(nv)) = (doh(url, name, "SOA", false), doh(url, name, "SOA", true)) {
                if v.status == SERVFAIL && nv.status != SERVFAIL {
                    push(
                        Level::Fail,
                        format!("{label}: {name} – DNSSEC validation fails in zone {zone_text}"),
                    );
                }
            }
        }
        push(
            Level::Ok,
            format!("{label}: {name}  [zone {zone_text}]  {what}"),
        );
        if i == 0 {
            if let Some(z) = &nb_zone {
                if &zone_text != z {
                    push(
                        Level::Info,
                        format!(
                            "        {name} is in the delegated sub-zone {zone_text} (not {z})"
                        ),
                    );
                }
            }
        }
        if !input.authoritative {
            continue;
        }
        let ns = name_servers(url, &zone_text, cd).unwrap_or_default();
        if ns.is_empty() {
            push(
                Level::Fail,
                format!("        zone {zone_text}: no name servers (NS) found"),
            );
            continue;
        }
        let mut reached = 0;
        for host in &ns {
            let ips = addresses(url, host);
            let Some(ip) = ips.first() else {
                push(
                    Level::Fail,
                    format!("        {host}: name server without address (A/AAAA)"),
                );
                continue;
            };
            let (lvl, text) = ask_authoritative(*ip, name, next);
            if lvl != Level::Info {
                reached += 1;
            }
            push(lvl, format!("        {host} ({ip}): {text}"));
        }
        if reached == 0 {
            push(
                Level::Info,
                "        no name server reachable on port 53 from here (firewall?) – only the resolvers were asked".into(),
            );
        }
    }

    // 4. the expectation of peer.yml
    let final_name = names.last().cloned().unwrap_or_default();
    match input.delegate.map(norm) {
        Some(want) if chain.hops.is_empty() => push(
            Level::Fail,
            format!(
                "acme.delegate is {want}, but {start} has no CNAME. Set in the zone {}: \
                 {start}. CNAME {want}.",
                nb_zone.clone().unwrap_or_else(|| dns_domain.clone())
            ),
        ),
        Some(want) if !chain.hops.contains(&want) => {
            *suggest_delegate = Some(chain.hops[0].clone());
            push(
                Level::Fail,
                format!(
                    "acme.delegate is {want}, but {start} points to {}. Fix the CNAME of {start} \
                     or acme.delegate in .netbirdbuddy/peer.yml (dns check --fix)",
                    chain.hops[0]
                ),
            )
        }
        Some(want) => push(
            Level::Ok,
            format!("delegation as configured: {start} -> {want}"),
        ),
        None if !chain.hops.is_empty() => {
            *suggest_delegate = Some(chain.hops[0].clone());
            push(
                Level::Warn,
                format!(
                    "{start} is delegated to {}, but peer.yml does not say so: set acme.delegate \
                     (dns check --fix), the peer request then tells the hub admin",
                    chain.hops[0]
                ),
            )
        }
        None => {}
    }
    if let Some(z) = &final_zone {
        if input.provider == "manual" {
            push(
                Level::Info,
                format!("manual: create the TXT record at {final_name} (zone {z}) when lego asks"),
            );
        } else if input.delegate.is_some() || !chain.hops.is_empty() {
            push(
                Level::Info,
                format!(
                    "lego writes the TXT record at {final_name}: the credentials of {} must be for zone {z}",
                    input.provider
                ),
            );
        } else {
            push(
                Level::Info,
                format!(
                    "lego writes {start} directly: the credentials of {} must be for zone {z}",
                    input.provider
                ),
            );
        }
    }

    // 5. a TXT value that should be visible right now
    if let Some(want) = input.txt {
        for (rname, c) in &views {
            if c.txt.iter().any(|t| t == want) {
                push(
                    Level::Ok,
                    format!("{rname} sees the TXT value at {final_name}"),
                );
            } else {
                push(
                    Level::Fail,
                    format!("{rname} does not see the TXT value at {final_name} (yet: wait for the TTL, or wrong name)"),
                );
            }
        }
    }

    // 6. the name itself needs no public record
    match doh(url, &fqdn, "A", false) {
        Ok(a) if a.status == NOERROR && a.answer.iter().any(|r| r.rtype == 1) => push(
            Level::Info,
            format!(
                "{fqdn} has a public A record: not needed, NetBird DNS answers inside the network"
            ),
        ),
        _ => push(
            Level::Ok,
            format!("{fqdn}: no public A record (fine, it resolves inside NetBird)"),
        ),
    }
    out
}

fn describe(c: &Chain) -> String {
    let mut s = dnswire::rcode_name(c.status);
    if !c.hops.is_empty() {
        s.push_str(&format!(" via {}", c.hops.join(" -> ")));
    }
    if !c.txt.is_empty() {
        s.push_str(&format!(", TXT {}", c.txt.join(" | ")));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u8, recs: &[(&str, u16, &str)]) -> DohAnswer {
        DohAnswer {
            status,
            answer: recs
                .iter()
                .map(|(n, t, d)| DohRecord {
                    name: n.to_string(),
                    rtype: *t,
                    data: d.to_string(),
                })
                .collect(),
            authority: vec![],
        }
    }

    #[test]
    fn chain_follows_cnames_in_any_order() {
        let a = answer(
            NOERROR,
            &[
                ("b.other.net", CNAME, "c.third.org"),
                ("_acme-challenge.wiki.nb.example.org", CNAME, "b.other.net"),
                ("c.third.org", TXT, "token"),
            ],
        );
        let c = chain_from("_acme-challenge.wiki.nb.example.org.", &a);
        assert_eq!(c.hops, vec!["b.other.net", "c.third.org"]);
        assert_eq!(c.txt, vec!["token"]);
        assert_eq!(
            describe(&c),
            "NOERROR via b.other.net -> c.third.org, TXT token"
        );
    }

    #[test]
    fn chain_loop_stops() {
        let a = answer(
            SERVFAIL,
            &[
                ("_acme-challenge.x.org", CNAME, "a.org"),
                ("a.org", CNAME, "_acme-challenge.x.org"),
            ],
        );
        let c = chain_from("_acme-challenge.x.org", &a);
        assert_eq!(c.hops, vec!["a.org", "_acme-challenge.x.org"]);
    }

    #[test]
    fn zone_of_cname_name() {
        let rec = |name: &str, rtype: u16, data: &str| DohRecord {
            name: name.into(),
            rtype,
            data: data.into(),
        };
        // _acme-challenge.a.nb.x.de CNAME _acme-challenge.a.x.eu: the SOA is the one of x.eu
        let a = DohAnswer {
            status: 0,
            answer: vec![rec(
                "_acme-challenge.a.nb.x.de",
                CNAME,
                "_acme-challenge.a.x.eu",
            )],
            authority: vec![rec("x.eu", 6, "ns1.x.eu")],
        };
        assert_eq!(soa_owner("_acme-challenge.a.nb.x.de", &a), None);
        // the parent (no CNAME): NXDOMAIN/NODATA with the SOA of x.de
        let p = DohAnswer {
            status: 3,
            answer: vec![],
            authority: vec![rec("x.de", 6, "ns1.x.de")],
        };
        assert_eq!(soa_owner("a.nb.x.de", &p).as_deref(), Some("x.de"));
        assert_eq!(soa_owner("x.de", &p).as_deref(), Some("x.de"));
        // a foreign SOA never counts
        let f = DohAnswer {
            status: 0,
            answer: vec![],
            authority: vec![rec("x.eu", 6, "ns1.x.eu")],
        };
        assert_eq!(soa_owner("a.nb.x.de", &f), None);
    }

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
