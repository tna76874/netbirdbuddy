//! The compose overlay (`compose.netbird.yml`) and the Traefik route, both generated from
//! the peer configuration. The user's compose file stays as it is; docker compose merges
//! the overlay (COMPOSE_FILE in .env, or `-f compose.yaml -f compose.netbird.yml`).
//!
//!   <name>-ns      owns the network namespace (pause image, never restarts), joins the project
//!                  networks; everything below lives in it. So a restart of NetBird never leaves
//!                  the proxy in a dead namespace (docker binds a joined container to the
//!                  namespace it found at its start)
//!   nb-<name>      NetBird client; its daemon socket lies in the state volume
//!   <name>-watch   reconnects NetBird after an outage of the hub (watch.sh, NetBird image,
//!                  shares the state volume and the pid namespace of nb-<name>)
//!   <name>-proxy   Traefik :443 in that namespace, Host(<fqdn>) -> http://<service>:<port>
//!                  over the project network. The certificate is a file: `netbirdbuddy cert`
//!                  gets it with DNS-01 in a separate lego container (docker or podman), so
//!                  the proxy never sees DNS credentials.
//!   <name>-egress-N  (kernel mode only) socat in that namespace: the project calls
//!                  https://<fqdn>:<listen> (network alias of nb-<name>) and reaches the
//!                  other peer through NetBird
//!   <name>-id, <name>-gate  the gate (gate.rs): Pocket ID at https://id.<fqdn> and
//!                  oauth2-proxy, asked by Traefik for every request (forwardAuth)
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
/// the watch script below the state dir, mounted into <name>-watch
pub const WATCH_SCRIPT: &str = "watch.sh";
pub const WATCH_SH: &str = include_str!("assets/watch.sh");
/// NetBird's daemon socket in its state volume (shared with <name>-watch)
pub const NB_SOCKET: &str = "unix:///var/lib/netbird/netbird.sock";
/// where both NetBird images keep the peer's identity (the state volume)
pub const NB_CONFIG: &str = "/var/lib/netbird/config.json";
pub const NB_STATE: &str = "/var/lib/netbird";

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
    for name in [
        cfg.nb_service(),
        cfg.proxy_service(),
        cfg.ns_service(),
        cfg.watch_service(),
        crate::gate::id_service(cfg),
        crate::gate::proxy_service(cfg),
        crate::crowdsec::service(cfg),
        crate::crowdsec::ui_service(cfg),
    ] {
        if project.has_service(&name) {
            bail!("the compose project already has a service {name:?}: choose another name");
        }
    }
    let nb = cfg.nb_service();
    let ns = cfg.ns_service();
    let in_ns = format!("service:{ns}");
    // all data in the folder (datadir): .netbirdbuddy/data/<part>
    let state_vol = crate::datadir::mount("netbird");

    // --- NetBird client --------------------------------------------------------------
    let mut env = vec![
        ("NB_MANAGEMENT_URL", s(&cfg.hub.management_url)),
        ("NB_HOSTNAME", s(&cfg.hostname)),
        ("NB_LOG_FILE", s("console")),
        ("NB_DAEMON_ADDR", s(NB_SOCKET)),
        // the peer's identity (WireGuard key, peer ID) in the volume, for both images: the
        // rootless image sets these itself, the kernel image would use /etc/netbird/ inside the
        // container. Without them a switch netstack -> kernel (request log, CrowdSec) loses the
        // identity and registers anew: "setup key is invalid" once the one-off key is used.
        ("NB_CONFIG", s(NB_CONFIG)),
        ("NB_STATE_DIR", s(NB_STATE)),
    ];
    let gate_on = cfg.gate.on(cfg.profile);
    // id.<hostname>.<domain> for the gate's Pocket ID (the hub's setup keys allow extra labels);
    // "" removes a label of an earlier gate
    let labels = if gate_on {
        crate::gate::dns_label(cfg)
    } else {
        String::new()
    };
    env.push(("NB_EXTRA_DNS_LABELS", s(&labels)));
    let image = match cfg.client_mode() {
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
    let mut ns_entries = vec![
        ("image", s(&cfg.images.pause)),
        // never the peer's host name: all containers here share this namespace and its
        // /etc/hosts, and the host name usually equals the app's service name (adsum, wiki):
        // `adsum` would then resolve to this container and the proxy answer 502 Bad Gateway.
        // NetBird takes its name from NB_HOSTNAME.
        ("hostname", s(&nb)),
        ("restart", s("unless-stopped")),
        // the image's user 65535 is not mapped where a rootless user has fewer than 65536
        // sub-uids ("setgroups: Invalid argument"); it only sleeps: root without any capability
        ("user", s("0:0")),
        ("cap_drop", seq(["ALL".into()])),
        ("read_only", Value::Bool(true)),
        ("security_opt", seq(["no-new-privileges:true".into()])),
        ("networks", Value::Mapping(net_map)),
    ];
    // the CrowdSec web UI, on the host's loopback only
    let ports = crate::crowdsec::ns_ports(cfg);
    if !ports.is_empty() {
        ns_entries.push(("ports", seq(ports)));
    }
    let ns_svc = map(ns_entries);
    let mut nb_svc = vec![
        ("image", s(&image)),
        ("network_mode", s(&in_ns)),
        ("depends_on", seq([ns.clone()])),
        ("restart", s("unless-stopped")),
        ("env_file", seq([format!("{STATE_DIR}/{NETBIRD_ENV}")])),
        ("environment", map(env)),
        ("volumes", seq([format!("{state_vol}:/var/lib/netbird:z")])),
        (
            "healthcheck",
            map(vec![
                (
                    "test",
                    seq([
                        "CMD".into(),
                        "netbird".into(),
                        "status".into(),
                        "--check".into(),
                        "ready".into(),
                    ]),
                ),
                ("interval", s("30s")),
                ("timeout", s("10s")),
                ("start_period", s("60s")),
                ("retries", Value::Number(3.into())),
            ]),
        ),
    ];
    if cfg.client_mode() == ClientMode::Kernel {
        // NET_RAW: docker grants it by default, podman not (raw socket of the WireGuard interface)
        nb_svc.push((
            "cap_add",
            seq(["NET_ADMIN".into(), "NET_RAW".into(), "SYS_RESOURCE".into()]),
        ));
        nb_svc.push(("devices", seq(["/dev/net/tun:/dev/net/tun".into()])));
    }

    // --- Traefik (TLS from the lego certificate) ------------------------------------------
    let mut cmd = vec![
        "--log.level=INFO".to_string(),
        "--entrypoints.websecure.address=:443".into(),
        "--providers.file.directory=/etc/traefik/dynamic".into(),
        "--providers.file.watch=true".into(),
    ];
    cmd.extend(crate::crowdsec::traefik_args(cfg));
    let mut proxy_vols = vec![
        format!("./{STATE_DIR}/{TRAEFIK_DIR}:/etc/traefik/dynamic:ro,Z"),
        format!("./{STATE_DIR}/{LEGO_DIR}/certificates:{CERT_MOUNT}:ro,z"),
    ];
    proxy_vols.extend(crate::crowdsec::traefik_volumes(cfg));
    let proxy_svc = map(vec![
        ("image", s(&cfg.images.traefik)),
        ("network_mode", s(&in_ns)),
        ("restart", s("unless-stopped")),
        ("depends_on", seq([nb.clone()])),
        ("command", seq(cmd)),
        ("volumes", seq(proxy_vols)),
    ]);

    let mut services = Mapping::new();
    services.insert(s(&ns), ns_svc);
    services.insert(s(&nb), map(nb_svc));
    services.insert(s(&cfg.proxy_service()), proxy_svc);
    if cfg.watch.enabled {
        let w = &cfg.watch;
        let mut watch_vols = vec![
            format!("{state_vol}:/var/lib/netbird:z"),
            format!("./{STATE_DIR}/{WATCH_SCRIPT}:/watch/watch.sh:ro,Z"),
        ];
        if cfg.logging.access {
            watch_vols.push(format!(
                "{}:{}:z",
                crate::crowdsec::logs_volume(cfg),
                crate::crowdsec::LOG_DIR
            ));
        }
        services.insert(
            s(&cfg.watch_service()),
            map(vec![
                ("image", s(&image)),
                ("network_mode", s(&in_ns)),
                // kill -TERM 1 ends NetBird (compose restarts it); with NetBird the watch ends
                // too and restarts in its new pid namespace
                ("pid", s(&format!("service:{nb}"))),
                ("restart", s("unless-stopped")),
                ("depends_on", seq([nb.clone()])),
                (
                    "entrypoint",
                    seq(["/bin/sh".into(), "/watch/watch.sh".into()]),
                ),
                (
                    "environment",
                    map(vec![
                        ("NB_DAEMON_ADDR", s(NB_SOCKET)),
                        ("NB_EXTRA_DNS_LABELS", s(&labels)),
                        ("WATCH_HUB", s(&cfg.hub.management_url)),
                        ("WATCH_INTERVAL", s(&w.interval_s.to_string())),
                        ("WATCH_RECONNECT_AFTER", s(&w.reconnect_after_s.to_string())),
                        ("WATCH_RESTART_AFTER", s(&w.restart_after_s.to_string())),
                        (
                            "WATCH_DEVICES_LOG",
                            s(&if cfg.logging.access {
                                format!("{}/devices.log", crate::crowdsec::LOG_DIR)
                            } else {
                                String::new()
                            }),
                        ),
                    ]),
                ),
                ("volumes", seq(watch_vols)),
            ]),
        );
    }

    if gate_on {
        for (name, svc) in crate::gate::services(cfg) {
            services.insert(s(&name), svc);
        }
    }
    if cfg.crowdsec.enabled {
        for (name, svc) in crate::crowdsec::services(cfg) {
            services.insert(s(&name), svc);
        }
    }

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
                ("network_mode", s(&in_ns)),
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

    // no named volumes: everything is in the project folder (datadir)
    let doc = map(vec![("services", Value::Mapping(services))]);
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
    let mut mws = cfg.security.middlewares(&cfg.name);
    if cfg.crowdsec.enabled {
        // first: a banned address gets nothing else, not even the login page
        mws.insert(0, crate::crowdsec::middleware(cfg));
    }
    let sec_names: Vec<String> = mws.iter().map(|m| m.0.clone()).collect();
    let tls_ref = map(vec![("options", s(&cfg.name))]);
    let gate = cfg
        .gate
        .on(cfg.profile)
        .then(|| crate::gate::routes(cfg, &sec_names, &tls_ref));
    let mut app_mws = sec_names.clone();
    if gate.is_some() {
        // last: what the limits refuse never reaches the gate
        app_mws.push(crate::gate::forward_auth_name(cfg));
    }
    let mut router = vec![
        ("rule", s(&format!("Host(`{}`)", cfg.fqdn()))),
        ("entryPoints", seq(["websecure".into()])),
        ("service", s(&cfg.name)),
        ("tls", tls_ref.clone()),
    ];
    if gate.is_some() {
        router.push(("priority", Value::Number(1.into())));
    }
    if !app_mws.is_empty() {
        router.push(("middlewares", seq(app_mws)));
    }
    let mut routers = Mapping::new();
    routers.insert(s(&cfg.name), map(router));
    let mut services = Mapping::new();
    services.insert(s(&cfg.name), map(vec![("loadBalancer", map(lb))]));
    if let Some(g) = gate {
        for (k, v) in g.routers {
            routers.insert(s(&k), v);
        }
        for (k, v) in g.services {
            services.insert(s(&k), v);
        }
        mws.extend(g.middlewares);
    }
    http.insert(0, ("routers", Value::Mapping(routers)));
    if !mws.is_empty() {
        let mut mm = Mapping::new();
        for (k, v) in mws {
            mm.insert(s(&k), v);
        }
        http.push(("middlewares", Value::Mapping(mm)));
    }
    http.insert(1, ("services", Value::Mapping(services)));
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
        let mut c = sample();
        // the request log (default) needs the kernel client: netstack only without it
        assert!(render(&c, &p).unwrap().contains("NET_ADMIN"));
        c.logging.access = false;
        let out = render(&c, &p).unwrap();
        assert!(!out.contains("--accesslog"));
        assert!(!out.contains("wiki-crowdsec"));
        assert!(out.contains("netbird:0.84.0-rootless"), "{out}");
        assert!(out.contains("NB_USE_NETSTACK_MODE"));
        assert!(!out.contains("NET_ADMIN"));
        assert!(out.contains("ports: !reset []"), "{out}");
        assert!(out.contains("network_mode: service:wiki-ns"));
        // the namespace container joins the network of the service
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        let nets = &doc["services"]["wiki-ns"]["networks"];
        assert!(nets.get("front").is_some(), "{out}");
        assert!(doc["services"]["nb-wiki"].get("networks").is_none());
        // all share the namespace's /etc/hosts: its host name must not be the app's
        // service name, or http://wiki:… points back at itself (502)
        assert_eq!(
            doc["services"]["wiki-ns"]["hostname"].as_str(),
            Some("nb-wiki")
        );
        // watch: in the namespace and the pid namespace of NetBird, the daemon socket shared
        let w = &doc["services"]["wiki-watch"];
        assert_eq!(w["pid"].as_str(), Some("service:nb-wiki"));
        assert_eq!(w["network_mode"].as_str(), Some("service:wiki-ns"));
        assert_eq!(
            w["environment"]["NB_DAEMON_ADDR"],
            doc["services"]["nb-wiki"]["environment"]["NB_DAEMON_ADDR"]
        );
        assert_eq!(
            w["environment"]["WATCH_HUB"].as_str(),
            Some("https://netbird.example.org")
        );
        // the gate: Pocket ID + oauth2-proxy in the namespace, the extra DNS label
        assert_eq!(
            doc["services"]["nb-wiki"]["environment"]["NB_EXTRA_DNS_LABELS"].as_str(),
            Some("id.wiki")
        );
        assert_eq!(
            doc["services"]["wiki-id"]["network_mode"].as_str(),
            Some("service:wiki-ns")
        );
        assert!(doc["services"]["wiki-gate"]["command"].is_sequence());
        // all data in the folder: no named volumes
        assert!(doc.get("volumes").is_none());
        assert_eq!(
            doc["services"]["wiki-id"]["volumes"][0].as_str(),
            Some("./.netbirdbuddy/data/gate:/app/data:Z")
        );
        assert_eq!(
            doc["services"]["nb-wiki"]["volumes"][0].as_str(),
            Some("./.netbirdbuddy/data/netbird:/var/lib/netbird:z")
        );
        assert!(doc["services"]["wiki-proxy"]["volumes"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("./.netbirdbuddy/traefik:/etc/traefik/dynamic:ro,Z")));
        assert!(doc["services"]["wiki-proxy"]["volumes"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("./.netbirdbuddy/lego/certificates:/certs:ro,z")));
        assert_eq!(
            doc["services"]["wiki-watch"]["volumes"][1].as_str(),
            Some("./.netbirdbuddy/watch.sh:/watch/watch.sh:ro,Z")
        );
        let mut off = sample();
        off.watch.enabled = false;
        let o: Value = serde_yaml::from_str(&render(&off, &p).unwrap()).unwrap();
        assert!(o["services"].get("wiki-watch").is_none());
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
        // the identity stays in the volume when the mode changes (netstack <-> kernel)
        assert!(
            out.contains("NB_CONFIG: /var/lib/netbird/config.json"),
            "{out}"
        );
        assert!(out.contains("NB_STATE_DIR: /var/lib/netbird"), "{out}");
        assert!(out.contains("TCP-LISTEN:8443,fork,reuseaddr"));
        assert!(out.contains("TCP:ai.nb.example.org:443"));
        assert!(out.contains("- ai.nb.example.org"), "alias: {out}");
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        // capabilities on NetBird, the namespace is the pause container's
        assert!(doc["services"]["nb-wiki"]["cap_add"].is_sequence());
        assert!(doc["services"]["wiki-ns"]["networks"]["front"]["aliases"].is_sequence());
    }

    #[test]
    fn refuses_name_clash_and_network_mode() {
        let p = Project::parse("services:\n  nb-wiki: {image: x}\n  app: {image: y}\n").unwrap();
        assert!(render(&sample(), &p).is_err());
        let p = Project::parse("services:\n  app: {image: y, network_mode: host}\n").unwrap();
        assert!(render(&sample(), &p).is_err());
    }

    #[test]
    fn crowdsec_overlay() {
        let p = Project::parse(PROJECT).unwrap();
        let mut c = sample();
        c.crowdsec.enabled = true;
        c.crowdsec.ui_port = 39100;
        let out = render(&c, &p).unwrap();
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        let sv = &doc["services"];
        // the kernel client: Traefik sees the address of each device
        assert_eq!(
            sv["nb-wiki"]["image"].as_str(),
            Some("docker.io/netbirdio/netbird:0.84.0")
        );
        assert!(out.contains("NET_ADMIN"));
        assert!(!out.contains("NB_USE_NETSTACK_MODE"));
        assert_eq!(
            sv["wiki-ns"]["ports"][0].as_str(),
            Some("127.0.0.1:39100:3000")
        );
        assert!(sv["wiki-crowdsec"]["image"].is_string());
        assert!(sv["wiki-crowdsec-ui"]["image"].is_string());
        let cmd = sv["wiki-proxy"]["command"].as_sequence().unwrap();
        assert!(cmd
            .iter()
            .any(|x| x.as_str() == Some("--accesslog.format=json")));
        let vols = sv["wiki-proxy"]["volumes"].as_sequence().unwrap();
        assert!(vols
            .iter()
            .any(|v| v.as_str() == Some("./.netbirdbuddy/data/logs:/var/log/netbirdbuddy:z")));
        assert_eq!(
            sv["wiki-watch"]["environment"]["WATCH_DEVICES_LOG"].as_str(),
            Some("/var/log/netbirdbuddy/devices.log")
        );
        let cs = sv["wiki-crowdsec"]["volumes"].as_sequence().unwrap();
        for v in [
            "./.netbirdbuddy/data/crowdsec-db:/var/lib/crowdsec/data:Z",
            "./.netbirdbuddy/data/crowdsec-config:/etc/crowdsec:Z",
        ] {
            assert!(cs.iter().any(|x| x.as_str() == Some(v)), "{v}");
        }
        assert!(vols.iter().any(|v| v.as_str()
            == Some(
                "./.netbirdbuddy/crowdsec/bouncer.key:/etc/traefik/crowdsec-bouncer.key:ro,Z"
            )));
        assert!(doc.get("volumes").is_none());
        c.crowdsec.enabled = false;
        c.logging.access = false;
        let doc: Value = serde_yaml::from_str(&render(&c, &p).unwrap()).unwrap();
        assert!(doc["services"].get("wiki-crowdsec").is_none());
        assert!(doc["services"]["wiki-ns"].get("ports").is_none());
        assert!(doc.get("volumes").is_none());
    }

    #[test]
    fn route() {
        let mut with_cs = sample();
        with_cs.crowdsec.enabled = true;
        let out = traefik_route(&with_cs).unwrap();
        assert!(out.contains("Host(`wiki.nb.example.org`)"));
        assert!(out.contains("http://app:8080"));
        assert!(out.contains("/certs/wiki.nb.example.org.crt"));
        // default security: rate limit + headers, TLS 1.2 minimum
        let doc: Value = serde_yaml::from_str(&out).unwrap();
        let mws = &doc["http"]["routers"]["wiki"]["middlewares"];
        // CrowdSec first, rate limit, headers, then the gate (web: on by default)
        assert_eq!(mws.as_sequence().unwrap().len(), 4, "{out}");
        assert_eq!(mws[0].as_str(), Some("wiki-crowdsec"));
        assert_eq!(mws[3].as_str(), Some("wiki-gate"));
        assert_eq!(
            doc["http"]["middlewares"]["wiki-crowdsec"]["plugin"]["crowdsec"]["crowdsecMode"]
                .as_str(),
            Some("stream")
        );
        // the gate's own routers are protected by CrowdSec too
        assert_eq!(
            doc["http"]["routers"]["wiki-id"]["middlewares"][0].as_str(),
            Some("wiki-crowdsec")
        );
        assert!(doc["http"]["middlewares"]["wiki-gate"]["forwardAuth"]["address"].is_string());
        assert_eq!(
            doc["http"]["routers"]["wiki-id"]["rule"].as_str(),
            Some("Host(`id.wiki.nb.example.org`)")
        );
        assert_eq!(
            doc["http"]["services"]["wiki-id"]["loadBalancer"]["servers"][0]["url"].as_str(),
            Some("http://127.0.0.1:1411")
        );
        let mut off = with_cs.clone();
        off.gate.enabled = Some(false);
        let o: Value = serde_yaml::from_str(&traefik_route(&off).unwrap()).unwrap();
        assert_eq!(
            o["http"]["routers"]["wiki"]["middlewares"]
                .as_sequence()
                .unwrap()
                .len(),
            3
        );
        assert!(o["http"]["routers"].get("wiki-id").is_none());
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
