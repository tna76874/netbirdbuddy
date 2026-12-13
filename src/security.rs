//! Security of the peer's Traefik (`security:` in peer.yml): what NetBird lets through still
//! passes these middlewares before it reaches the service. Changed with
//! `netbirdbuddy security …`; Traefik reloads the route file at once (no restart).
//!
//!   ip_allow     only these NetBird addresses / networks (empty: everyone NetBird lets in)
//!   rate_limit   requests per second and burst, per client address
//!   in_flight    concurrent requests per client address
//!   basic_auth   an extra login in front of the service (bcrypt hashes, never the password)
//!   max_body_mb  largest request body
//!   headers      HSTS, nosniff, frame and referrer policy, no Server header
//!   tls_min      oldest TLS version (1.2 or 1.3)

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Security {
    #[serde(default = "yes")]
    pub headers: bool,
    /// written also when off (null), so that a missing key means the default
    #[serde(default = "default_rate")]
    pub rate_limit: Option<RateLimit>,
    /// concurrent requests per client address (0 = no limit)
    #[serde(default)]
    pub in_flight: u32,
    /// largest request body in MB (0 = no limit)
    #[serde(default)]
    pub max_body_mb: u32,
    /// client addresses or networks (CIDR); empty = all that NetBird lets through
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub basic_auth: Vec<User>,
    #[serde(default = "default_tls")]
    pub tls_min: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimit {
    /// requests per second (average)
    pub average: u32,
    pub burst: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    /// bcrypt hash
    pub hash: String,
}

fn yes() -> bool {
    true
}

fn default_rate() -> Option<RateLimit> {
    Some(RateLimit {
        average: 100,
        burst: 200,
    })
}

fn default_tls() -> String {
    "1.2".into()
}

impl Default for Security {
    fn default() -> Self {
        Security {
            headers: true,
            rate_limit: default_rate(),
            in_flight: 0,
            max_body_mb: 0,
            ip_allow: vec![],
            basic_auth: vec![],
            tls_min: default_tls(),
        }
    }
}

/// a.b.c.d, a.b.c.d/n or an IPv6 address / network
pub fn check_cidr(s: &str) -> Result<()> {
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: std::net::IpAddr = addr
        .parse()
        .with_context(|| format!("{s:?} is not an address or network (CIDR)"))?;
    if let Some(b) = bits {
        let n: u8 = b.parse().with_context(|| format!("{s:?}: prefix length"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if n > max {
            bail!("{s:?}: prefix length over {max}");
        }
    }
    Ok(())
}

fn check_user_name(n: &str) -> Result<()> {
    if n.is_empty()
        || n.len() > 64
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
    {
        bail!("user name {n:?}: letters, digits and . _ - @ (max. 64)");
    }
    Ok(())
}

impl Security {
    pub fn validate(&self) -> Result<()> {
        if let Some(r) = self.rate_limit {
            if r.average == 0 || r.burst == 0 {
                bail!("security.rate_limit: average and burst must be above 0 (or no rate_limit)");
            }
        }
        for c in &self.ip_allow {
            check_cidr(c).context("security.ip_allow")?;
        }
        for u in &self.basic_auth {
            check_user_name(&u.name)?;
            if !u.hash.starts_with("$2") {
                bail!("security.basic_auth {}: not a bcrypt hash", u.name);
            }
        }
        let mut names: Vec<&str> = self.basic_auth.iter().map(|u| u.name.as_str()).collect();
        names.sort();
        names.dedup();
        if names.len() != self.basic_auth.len() {
            bail!("security.basic_auth: a user name twice");
        }
        if !matches!(self.tls_min.as_str(), "1.2" | "1.3") {
            bail!("security.tls_min must be 1.2 or 1.3");
        }
        Ok(())
    }

    pub fn add_user(&mut self, name: &str, password: &str) -> Result<()> {
        check_user_name(name)?;
        if password.chars().count() < 12 {
            bail!("password: at least 12 characters");
        }
        let hash = bcrypt::hash(password, 12)?;
        self.basic_auth.retain(|u| u.name != name);
        self.basic_auth.push(User {
            name: name.into(),
            hash,
        });
        Ok(())
    }

    /// Traefik middlewares (name, definition) in the order they run
    pub fn middlewares(&self, peer: &str) -> Vec<(String, Value)> {
        let mut out = vec![];
        let m = |entries: Vec<(&str, Value)>| {
            let mut map = Mapping::new();
            for (k, v) in entries {
                map.insert(Value::String(k.into()), v);
            }
            Value::Mapping(map)
        };
        let n = |x: u64| Value::Number(x.into());
        let s = |x: &str| Value::String(x.into());
        if !self.ip_allow.is_empty() {
            out.push((
                format!("{peer}-ipallow"),
                m(vec![(
                    "ipAllowList",
                    m(vec![(
                        "sourceRange",
                        Value::Sequence(self.ip_allow.iter().map(|c| s(c)).collect()),
                    )]),
                )]),
            ));
        }
        if let Some(r) = self.rate_limit {
            out.push((
                format!("{peer}-ratelimit"),
                m(vec![(
                    "rateLimit",
                    m(vec![
                        ("average", n(r.average.into())),
                        ("burst", n(r.burst.into())),
                        ("period", s("1s")),
                    ]),
                )]),
            ));
        }
        if self.in_flight > 0 {
            out.push((
                format!("{peer}-inflight"),
                m(vec![(
                    "inFlightReq",
                    m(vec![("amount", n(self.in_flight.into()))]),
                )]),
            ));
        }
        if !self.basic_auth.is_empty() {
            out.push((
                format!("{peer}-auth"),
                m(vec![(
                    "basicAuth",
                    m(vec![
                        (
                            "users",
                            Value::Sequence(
                                self.basic_auth
                                    .iter()
                                    .map(|u| s(&format!("{}:{}", u.name, u.hash)))
                                    .collect(),
                            ),
                        ),
                        ("realm", s(peer)),
                        // the service must not see the extra login
                        ("removeHeader", Value::Bool(true)),
                    ]),
                )]),
            ));
        }
        if self.max_body_mb > 0 {
            out.push((
                format!("{peer}-body"),
                m(vec![(
                    "buffering",
                    m(vec![(
                        "maxRequestBodyBytes",
                        n(u64::from(self.max_body_mb) * 1024 * 1024),
                    )]),
                )]),
            ));
        }
        if self.headers {
            out.push((
                format!("{peer}-headers"),
                m(vec![(
                    "headers",
                    m(vec![
                        ("stsSeconds", n(31_536_000)),
                        ("stsIncludeSubdomains", Value::Bool(false)),
                        ("contentTypeNosniff", Value::Bool(true)),
                        ("customFrameOptionsValue", s("SAMEORIGIN")),
                        ("referrerPolicy", s("strict-origin-when-cross-origin")),
                        (
                            "permissionsPolicy",
                            s("camera=(), microphone=(), geolocation=()"),
                        ),
                        (
                            "customResponseHeaders",
                            m(vec![("Server", s("")), ("X-Powered-By", s(""))]),
                        ),
                    ]),
                )]),
            ));
        }
        out
    }

    /// Traefik TLS options (minimum version)
    pub fn tls_options(&self) -> Value {
        let v = if self.tls_min == "1.3" {
            "VersionTLS13"
        } else {
            "VersionTLS12"
        };
        let mut o = Mapping::new();
        o.insert(Value::String("minVersion".into()), Value::String(v.into()));
        o.insert(Value::String("sniStrict".into()), Value::Bool(true));
        Value::Mapping(o)
    }

    /// one line per setting, for `netbirdbuddy security`
    pub fn describe(&self) -> Vec<String> {
        let onoff = |b: bool| if b { "on" } else { "off" };
        vec![
            format!(
                "ip-allow    {}",
                if self.ip_allow.is_empty() {
                    "off (everyone NetBird lets through)".into()
                } else {
                    self.ip_allow.join(", ")
                }
            ),
            format!(
                "rate-limit  {}",
                self.rate_limit
                    .map(|r| format!("{}/s, burst {} (per client address)", r.average, r.burst))
                    .unwrap_or_else(|| "off".into())
            ),
            format!(
                "in-flight   {}",
                if self.in_flight == 0 {
                    "off".into()
                } else {
                    format!("{} concurrent requests per client address", self.in_flight)
                }
            ),
            format!(
                "basic-auth  {}",
                if self.basic_auth.is_empty() {
                    "off".into()
                } else {
                    self.basic_auth
                        .iter()
                        .map(|u| u.name.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ),
            format!(
                "max-body    {}",
                if self.max_body_mb == 0 {
                    "off".into()
                } else {
                    format!("{} MB", self.max_body_mb)
                }
            ),
            format!(
                "headers     {} (HSTS, nosniff, frame SAMEORIGIN, referrer policy)",
                onoff(self.headers)
            ),
            format!("tls-min     {}", self.tls_min),
        ]
    }

    /// `netbirdbuddy security set <key> <value>`; unchanged when the value is refused
    pub fn set(&mut self, key: &str, value: &str) -> Result<()> {
        let mut next = self.clone();
        next.apply(key, value)?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    fn apply(&mut self, key: &str, value: &str) -> Result<()> {
        let off = matches!(value, "off" | "0" | "none" | "");
        match key {
            "headers" => {
                self.headers = match value {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    _ => bail!("headers: on or off"),
                }
            }
            "rate-limit" => {
                self.rate_limit = if off {
                    None
                } else {
                    let (a, b) = value.split_once('/').unwrap_or((value, ""));
                    let average: u32 = a.parse().context("rate-limit: <per second>[/<burst>]")?;
                    let burst: u32 = if b.is_empty() {
                        average * 2
                    } else {
                        b.parse().context("rate-limit burst")?
                    };
                    Some(RateLimit { average, burst })
                }
            }
            "in-flight" => {
                self.in_flight = if off {
                    0
                } else {
                    value.parse().context("in-flight: a number")?
                }
            }
            "max-body" => {
                self.max_body_mb = if off {
                    0
                } else {
                    value
                        .trim_end_matches("MB")
                        .trim()
                        .parse()
                        .context("max-body: MB")?
                }
            }
            "ip-allow" => {
                self.ip_allow = if off {
                    vec![]
                } else {
                    value
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                }
            }
            "tls-min" => self.tls_min = value.into(),
            _ => bail!(
                "unknown setting {key:?} (ip-allow, rate-limit, in-flight, max-body, headers, tls-min; \
                 users: netbirdbuddy security user add <name>)"
            ),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_middlewares() {
        let s = Security::default();
        s.validate().unwrap();
        let names: Vec<String> = s.middlewares("wiki").into_iter().map(|m| m.0).collect();
        assert_eq!(names, ["wiki-ratelimit", "wiki-headers"]);
        // old peer.yml without security: the defaults
        let parsed: Security = serde_yaml::from_str("{}").unwrap();
        assert_eq!(parsed, s);
    }

    #[test]
    fn settings() {
        let mut s = Security::default();
        s.set("ip-allow", "100.64.0.0/10, 100.77.2.239").unwrap();
        s.set("rate-limit", "20").unwrap();
        assert_eq!(
            s.rate_limit,
            Some(RateLimit {
                average: 20,
                burst: 40
            })
        );
        s.set("in-flight", "10").unwrap();
        s.set("max-body", "50").unwrap();
        s.set("tls-min", "1.3").unwrap();
        s.add_user("anna", "correct horse battery").unwrap();
        let mw = s.middlewares("wiki");
        let names: Vec<&str> = mw.iter().map(|m| m.0.as_str()).collect();
        assert_eq!(
            names,
            [
                "wiki-ipallow",
                "wiki-ratelimit",
                "wiki-inflight",
                "wiki-auth",
                "wiki-body",
                "wiki-headers"
            ]
        );
        let auth = serde_yaml::to_string(&mw[3].1).unwrap();
        assert!(auth.contains("anna:$2"), "{auth}");
        assert!(!auth.contains("horse"));
        assert!(bcrypt::verify("correct horse battery", &s.basic_auth[0].hash).unwrap());
        assert_eq!(s.tls_options()["minVersion"].as_str(), Some("VersionTLS13"));
        assert!(s.set("ip-allow", "100.64.0.0/40").is_err());
        assert!(s.set("ip-allow", "nonsense").is_err());
        assert!(s.set("tls-min", "1.0").is_err());
        assert!(s.set("bogus", "1").is_err());
        assert!(s.add_user("bad name", "correct horse battery").is_err());
        assert!(s.add_user("bob", "short").is_err());
        s.set("rate-limit", "off").unwrap();
        assert!(s.rate_limit.is_none());
        // off stays off after a save (no default again)
        let back: Security = serde_yaml::from_str(&serde_yaml::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.rate_limit, None);
    }
}
