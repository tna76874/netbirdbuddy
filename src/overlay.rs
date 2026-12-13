//! The compose overlay (`compose.netbird.yml`) and the Traefik route, both generated from
//! the peer configuration. The user's compose file stays as it is; docker compose merges
//! the overlay (COMPOSE_FILE in .env, or `-f compose.yaml -f compose.netbird.yml`).
//!
//!   nb-<name>      NetBird client, owns the network namespace, joins the project networks
//!   <name>-proxy   Traefik :443 in that namespace, Host(<fqdn>) -> http://<service>:<port>
//!                  over the project network. The certificate is a file: `netbirdbuddy cert`
//!                  gets it with DNS-01 in a separate lego container (docker or podman), so
//!                  the proxy never sees DNS credentials.
//!   <name>-egress-N  (kernel mode only) socat in that namespace: the project calls
//!                  https://<fqdn>:<listen> (network alias of nb-<name>) and reaches the
//!                  other peer through NetBird
//!   <service>      ports: !reset []  (no published ports, unless keep_ports)

use anyhow::{bail, Result};
use serde_yaml::value::{Tag, TaggedValue};
use serde_yaml::{Mapping, Value};

use crate::compose::Project;
use crate::config::{ClientMode, PeerConfig, LEGO_DIR, STATE_DIR};

pub const NETBIRD_ENV: &str = "netbird.env";
pub const ACME_ENV: &str = "acme.env";
/// where the proxy sees lego's directory
pub const CERT_MOUNT: &str = "/certs";
pub const TRAEFIK_DIR: &str = "traefik";

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    let mut m = Mapping::new();
    for (k, v) in entries {
        m.insert(s(k), v);
    }
    Value::Mapping(m)
}

fn seq<I: IntoIterator<Item = String>>(items: I) -> Value {
    Value::Sequence(items.into_iter().map(Value::String).collect())
}

/// networks the NetBird container joins: the configured ones, or those of the service
pub fn target_networks(cfg: &PeerConfig, project: &Project) -> Result<Vec<String>> {
    if !cfg.target.networks.is_empty() {
        return Ok(cfg.target.networks.clone());
    }
    let Some(svc) = project.service(&cfg.target.service) else {
        bail!(
            "service {:?} is not in the compose project (services: {})",
            cfg.target.service,
            project
                .services()
                .iter()
                .map(|s| s.name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        );
    };
    if let Some(mode) = &svc.network_mode {
        bail!(
            "service {:?} has network_mode: {mode}; netbirdbuddy reaches it over a compose network. \
             Point target.service at the service that owns the network, or set target.networks",
            svc.name
        );
    }
    Ok(svc.networks)
}

pub fn render(cfg: &PeerConfig, project: &Project) -> Result<String> {
    let nets = target_networks(cfg, project)?;
    for name in [cfg.nb_service(), cfg.proxy_service()] {
        if project.has_service(&name) {
            bail!("the compose project already has a service {name:?}: choose another name");
        }
    }
    let nb = cfg.nb_service();
    let state_vol = format!("{}-netbird", cfg.name);

    // --- NetBird client --------------------------------------------------------------
    let mut env = vec![
        ("NB_MANAGEMENT_URL", s(&cfg.hub.management_url)),
        ("NB_HOSTNAME", s(&cfg.hostname)),
        ("NB_LOG_FILE", s("console")),
    ];
    let image = match cfg.mode {
        ClientMode::Netstack => {
            env.push(("NB_USE_NETSTACK_MODE", s("true")));
            env.push(("NB_ENABLE_NETSTACK_LOCAL_FORWARDING", s("true")));
            env.push(("NB_DISABLE_DNS", s("true")));
            format!(
                "docker.io/netbirdio/netbird:{}-rootless",
                cfg.images.netbird_version
            )
        }
        ClientMode::Kernel => format!("docker.io/netbirdio/netbird:{}", cfg.images.netbird_version),
    };
    let aliases: Vec<String> = cfg.egress.iter().map(|e| e.fqdn.clone()).collect();
    let mut net_map = Mapping::new();
    for n in &nets {
        let v = if aliases.is_empty() {
            Value::Mapping(Mapping::new())
        } else {
            map(vec![("aliases", seq(aliases.clone()))])
        };
        net_map.insert(s(n), v);
    }
    let mut nb_svc = vec![
        ("image", s(&image)),
        // never the peer's host name: the proxy shares this container's network and its
        // /etc/hosts, and the host name usually equals the app's service name (adsum, wiki):
        // `adsum` would then resolve to this container and the proxy answer 502 Bad Gateway.
        // NetBird takes its name from NB_HOSTNAME.
        ("hostname", s(&nb)),
        ("restart", s("unless-stopped")),
        ("env_file", seq([format!("{STATE_DIR}/{NETBIRD_ENV}")])),
        ("environment", map(env)),
        ("volumes", seq([format!("{state_vol}:/var/lib/netbird")])),
        ("networks", Value::Mapping(net_map)),
    ];
    if cfg.mode == ClientMode::Kernel {
        nb_svc.push(("cap_add", seq(["NET_ADMIN".into(), "SYS_RESOURCE".into()])));
        nb_svc.push(("devices", seq(["/dev/net/tun:/dev/net/tun".into()])));
    }

    // --- Traefik (TLS from the lego certificate) ------------------------------------------
    let cmd = vec![
        "--log.level=INFO".to_string(),
        "--entrypoints.websecure.address=:443".into(),
        "--providers.file.directory=/etc/traefik/dynamic".into(),
        "--providers.file.watch=true".into(),
    ];
    let proxy_svc = map(vec![
        ("image", s(&cfg.images.traefik)),
        ("network_mode", s(&format!("service:{nb}"))),
        ("restart", s("unless-stopped")),
        ("depends_on", seq([nb.clone()])),
        ("command", seq(cmd)),
        (
            "volumes",
            seq([
                format!("./{STATE_DIR}/{TRAEFIK_DIR}:/etc/traefik/dynamic:ro"),
                format!("./{STATE_DIR}/{LEGO_DIR}/certificates:{CERT_MOUNT}:ro"),
            ]),
        ),
    ]);

    let mut services = Mapping::new();
    services.insert(s(&nb), map(nb_svc));
    services.insert(s(&cfg.proxy_service()), proxy_svc);

    // --- egress (kernel mode) -------------------------------------------------------------
    for (i, e) in cfg.egress.iter().enumerate() {
        let name = format!("{}-{}", cfg.egress_service(), i + 1);
        if project.has_service(&name) {
            bail!("the compose project already has a service {name:?}");
        }
        services.insert(
            s(&name),
            map(vec![
                ("image", s(&cfg.images.socat)),
                ("network_mode", s(&format!("service:{nb}"))),
                ("restart", s("unless-stopped")),
                ("depends_on", seq([nb.clone()])),
                (
                    "command",
                    seq([
                        format!("TCP-LISTEN:{},fork,reuseaddr", e.listen),
                        format!("TCP:{}:{}", e.fqdn, e.port),
                    ]),
                ),
            ]),
        );
    }

    // --- the service: no published ports -------------------------------------------------
    if !cfg.target.keep_ports {
        let published = project
            .service(&cfg.target.service)
            .map(|s| s.published)
            .unwrap_or(false);
        if published {
            let reset = Value::Tagged(Box::new(TaggedValue {
                tag: Tag::new("reset"),
                value: Value::Sequence(vec![]),
            }));
            services.insert(s(&cfg.target.service), map(vec![("ports", reset)]));
        }
    }

    let mut volumes = Mapping::new();
    volumes.insert(s(&state_vol), Value::Mapping(Mapping::new()));

    let doc = map(vec![
        ("services", Value::Mapping(services)),
        ("volumes", Value::Mapping(volumes)),
    ]);
    Ok(format!(
        "# Generated by netbirdbuddy {} from {STATE_DIR}/peer.yml. Do not edit: change peer.yml,\n\
         # then run `netbirdbuddy apply`. https://{} is reachable only inside NetBird.\n{}",
        env!("CARGO_PKG_VERSION"),
        cfg.fqdn(),
        serde_yaml::to_string(&doc)?
    ))
}

/// Traefik's dynamic configuration: the route to the service
pub fn traefik_route(cfg: &PeerConfig) -> Result<String> {
    let upstream = format!(
        "{}://{}:{}",
        cfg.target.scheme, cfg.target.service, cfg.target.port
    );
    let mut lb = vec![(
        "servers",
        Value::Sequence(vec![map(vec![("url", s(&upstream))])]),
    )];
    let mut http = vec![];
    if cfg.target.scheme == "https" {
        // the upstream inside the project network often has a self-signed certificate
        lb.push(("serversTransport", s("upstream")));
        http.push((
            "serversTransports",
            map(vec![(
                "upstream",
                map(vec![("insecureSkipVerify", Value::Bool(true))]),
            )]),
        ));
    }
    let mws = cfg.security.middlewares(&cfg.name);
    let mut router = vec![
        ("rule", s(&format!("Host(`{}`)", cfg.fqdn()))),
        ("entryPoints", seq(["websecure".into()])),
        ("service", s(&cfg.name)),
        ("tls", map(vec![("options", s(&cfg.name))])),
    ];
    if !mws.is_empty() {
        router.push(("middlewares", seq(mws.iter().map(|m| m.0.clone()))));
    }
    http.insert(0, ("routers", map(vec![(cfg.name.as_str(), map(router))])));
    if !mws.is_empty() {
        let mut mm = Mapping::new();
        for (k, v) in mws {
            mm.insert(s(&k), v);
        }
        http.push(("middlewares", Value::Mapping(mm)));
    }
    http.insert(
        1,
        (
            "services",
            map(vec![(
                cfg.name.as_str(),
                map(vec![("loadBalancer", map(lb))]),
            )]),
        ),
    );
    let fqdn = cfg.fqdn();
    let tls = map(vec![
        (
            "certificates",
            Value::Sequence(vec![map(vec![
                ("certFile", s(&format!("{CERT_MOUNT}/{fqdn}.crt"))),
                ("keyFile", s(&format!("{CERT_MOUNT}/{fqdn}.key"))),
            ])]),
        ),
        (
            "options",
            map(vec![(cfg.name.as_str(), cfg.security.tls_options())]),
        ),
    ]);
    let doc = map(vec![("http", map(http)), ("tls", tls)]);
    Ok(format!(
        "# Generated by netbirdbuddy from {STATE_DIR}/peer.yml (netbirdbuddy apply).\n\
         # Certificate: netbirdbuddy cert (rewrites this file afterwards, Traefik reloads)\n{}",
        serde_yaml::to_string(&doc)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{tests::sample, Egress};
    use crate::profile::Profile;

    const PROJECT: &str = r#"
services:
  app:
    image: nginx
    ports: ["8080:80"]
    networks: [front]
  db:
    image: postgres
networks:
  front: {}
"#;

    #[test]
    fn netstack_overlay() {
        let p = Project::parse(PROJECT).unwrap();
        let out = render(&sample(), &p).unwrap();
        assert!(out.contains("netbird:0.84.0-rootless"), "{out}");
        assert!(out.contains("NB_USE_NETSTACK_MODE"));
        assert!(!out.contains("NET_ADMIN"));
        assert!(out.contains("ports: !reset []"), "{out}");
        assert!(out.contains("network_mode: service:nb-wiki"));
        // joins the network of the service
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        let nets = &doc["services"]["nb-wiki"]["networks"];
        assert!(nets.get("front").is_some(), "{out}");
        // the proxy shares this container's /etc/hosts: its host name must not be the app's
        // service name, or http://wiki:… points back at itself (502)
        assert_eq!(
            doc["services"]["nb-wiki"]["hostname"].as_str(),
            Some("nb-wiki")
        );
        assert_eq!(
            doc["services"]["nb-wiki"]["environment"]["NB_HOSTNAME"].as_str(),
            Some("wiki")
        );
    }

    #[test]
    fn keep_ports_and_kernel_egress() {
        let p = Project::parse(PROJECT).unwrap();
        let mut c = sample();
        c.target.keep_ports = true;
        c.profile = Profile::AiFrontend;
        c.mode = ClientMode::Kernel;
        c.egress.push(Egress {
            fqdn: "ai.nb.example.org".into(),
            port: 443,
            listen: 8443,
            group: None,
        });
        let out = render(&c, &p).unwrap();
        assert!(!out.contains("!reset"));
        assert!(out.contains("NET_ADMIN") && out.contains("/dev/net/tun"));
        assert!(out.contains("TCP-LISTEN:8443,fork,reuseaddr"));
        assert!(out.contains("TCP:ai.nb.example.org:443"));
        assert!(out.contains("- ai.nb.example.org"), "alias: {out}");
    }

    #[test]
    fn refuses_name_clash_and_network_mode() {
        let p = Project::parse("services:\n  nb-wiki: {image: x}\n  app: {image: y}\n").unwrap();
        assert!(render(&sample(), &p).is_err());
        let p = Project::parse("services:\n  app: {image: y, network_mode: host}\n").unwrap();
        assert!(render(&sample(), &p).is_err());
    }

    #[test]
    fn route() {
        let out = traefik_route(&sample()).unwrap();
        assert!(out.contains("Host(`wiki.nb.example.org`)"));
        assert!(out.contains("http://app:8080"));
        assert!(out.contains("/certs/wiki.nb.example.org.crt"));
        // default security: rate limit + headers, TLS 1.2 minimum
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        let mws = &doc["http"]["routers"]["wiki"]["middlewares"];
        assert_eq!(mws.as_sequence().unwrap().len(), 2, "{out}");
        assert!(doc["http"]["middlewares"]["wiki-ratelimit"]["rateLimit"]["average"].is_number());
        assert_eq!(
            doc["tls"]["options"]["wiki"]["minVersion"].as_str(),
            Some("VersionTLS12")
        );
        assert_eq!(
            doc["http"]["routers"]["wiki"]["tls"]["options"].as_str(),
            Some("wiki")
        );
        let mut c = sample();
        c.target.scheme = "https".into();
        assert!(traefik_route(&c)
            .unwrap()
            .contains("insecureSkipVerify: true"));
    }
}
