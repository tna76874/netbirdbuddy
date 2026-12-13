//! netbirdbuddy – turns a docker compose project into a NetBird peer of a hub.
//!
//! The project's compose file is never changed: netbirdbuddy writes an overlay
//! (compose.netbird.yml) with the NetBird client and a TLS proxy, gets the certificate by
//! DNS-01 in a separate lego container and exports a peer request for the hub admin.

mod archive;
mod backup;
mod cert;
mod compose;
mod config;
mod control;
mod crowdsec;
mod dashboard;
mod datadir;
mod dns;
mod dnswire;
mod dohfwd;
mod envfile;
mod export;
mod fsutil;
mod gate;
mod handover;
mod imgupdate;
mod overlay;
mod profile;
mod project;
mod registry;
mod runtime;
mod security;
mod service;
mod settings;
mod templates;
mod ui;
mod update;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use config::{ClientMode, Egress, PeerConfig, SCHEMA_VERSION, STATE_DIR};
use profile::Profile;

#[derive(Parser)]
#[command(name = "netbirdbuddy", version, about, long_about = None)]
struct Cli {
    /// project directory (default: current directory)
    #[arg(short = 'C', long, global = true, default_value = ".")]
    dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make the compose project in this directory a NetBird peer (wizard)
    Init(InitArgs),
    /// Create a new project from a template, ready as a NetBird peer
    New {
        /// template name (see `netbirdbuddy templates`)
        template: String,
        #[command(flatten)]
        init: InitArgs,
    },
    /// List the templates
    Templates,
    /// Regenerate the overlay and the proxy route from .netbirdbuddy/peer.yml
    Apply,
    /// Write the peer request for the hub admin (YAML, no secrets)
    Export {
        /// output file (default: <name>.peer-request.yml)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// print to stdout
        #[arg(long)]
        stdout: bool,
    },
    /// Take the hub's handover file <name>.json: setup key and credentials (API key of the
    /// AI gateway, OIDC client) into .netbirdbuddy/ and .env
    Import {
        /// the handover file from `./deploy <hub> peer <request>`
        file: PathBuf,
    },
    /// Store the setup key the hub admin sent (asked for when omitted)
    SetupKey {
        /// the key itself, or the hub's handover file <name>.json
        key: Option<String>,
        /// the hub's handover file (same as `netbirdbuddy import <file>`)
        #[arg(long, value_name = "FILE", conflicts_with = "key")]
        import: Option<PathBuf>,
    },
    /// Pack EVERYTHING of the peer into one file (<name>-<time>.nbb.tar.gz, next to the
    /// folder): the project folder with all data (.netbirdbuddy/data: NetBird identity, login
    /// users, CrowdSec, logs; the app's data folders), owners, modes and ACLs; named volumes
    /// the app still uses go in too. The peer is stopped meanwhile and started again. No sudo:
    /// tar runs in a helper container.
    Archive {
        /// the archive file (default: next to the folder)
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// do not stop the peer (databases may be caught mid-write)
        #[arg(long)]
        live: bool,
    },
    /// Unpack an archive of `netbirdbuddy archive` as <to>/<name> (never over an existing
    /// folder or volume), with owners, modes and ACLs
    Unarchive {
        /// the archive (.nbb.tar.gz)
        file: PathBuf,
        /// where the folder goes (default: the current folder)
        #[arg(long, default_value = ".")]
        to: PathBuf,
    },
    /// Register this peer anew with a NEW handover file: for a peer that lacks a DNS name the
    /// hub only takes at registration (id.<hostname> of the gate). The hub admin first deletes
    /// the old peer in the NetBird dashboard, then makes a new file (delete <name>.json, run the
    /// playbook). The peer gets a new NetBird address; its name stays.
    Rejoin {
        /// the hub's new handover file <name>.json
        file: PathBuf,
        /// no question
        #[arg(long, short)]
        yes: bool,
    },
    /// Get or renew the certificate (DNS-01, lego container)
    Cert {
        /// renew now, even when it is still valid for more than 30 days
        #[arg(long)]
        force: bool,
        /// lego with debug logging (every DNS query it makes)
        #[arg(long)]
        debug: bool,
    },
    /// DNS-01 helpers
    Dns {
        #[command(subcommand)]
        cmd: DnsCmd,
    },
    /// Start the project with the overlay (compose up -d)
    Up,
    /// Shut the whole peer down: stop and remove its containers (the app's and netbirdbuddy's).
    /// The data stays (it is in the folder); `up` starts it again. Shown as stopped on purpose.
    Down,
    /// Show the configuration and what is missing
    Status,
    /// Remove the overlay from the project (keeps .netbirdbuddy/ unless --purge)
    Restore {
        #[arg(long)]
        purge: bool,
    },
    /// Note this project in the list of peers of this machine (done by init/new/up itself)
    Register,
    /// Drop a peer from that list (its project stays as it is)
    Unregister { name: String },
    /// All peers of this machine with their state
    Ls {
        /// JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Control registered peers by name: start, stop, restart, reconnect, status, logs
    Ctl {
        /// start, stop, restart, reconnect (NetBird down + up), status, logs
        #[arg(value_parser = ["start", "stop", "restart", "reconnect", "status", "logs"])]
        action: String,
        /// peer names (netbirdbuddy ls)
        names: Vec<String>,
        /// all registered peers
        #[arg(long)]
        all: bool,
        /// logs: lines per container
        #[arg(long, default_value_t = 100)]
        tail: u32,
    },
    /// Local web page to control all peers (default http://127.0.0.1:7979, only this machine)
    Dashboard {
        /// address:port (default from config, 127.0.0.1:7979)
        #[arg(long)]
        bind: Option<String>,
    },
    /// Optional: the dashboard as a systemd service, started at boot (install, uninstall, status)
    Service {
        #[arg(value_parser = ["install", "uninstall", "status"])]
        action: String,
        /// system service (sudo; for a device that only runs these peers) instead of a user service
        #[arg(long)]
        system: bool,
    },
    /// Backups of the peers with restic (local repository by default, any number of others)
    Backup {
        #[command(subcommand)]
        cmd: BackupCmd,
    },
    /// Security of the peer's Traefik: IP allow list, rate limit, extra login, headers, TLS
    Security {
        #[command(subcommand)]
        cmd: Option<SecurityCmd>,
    },
    /// The gate: login with a security key in front of the service (Pocket ID at
    /// https://id.<fqdn>); registration open/invite/closed, users, invitations
    Gate {
        #[command(subcommand)]
        cmd: Option<GateCmd>,
    },
    /// CrowdSec: bans addresses that attack the service; its web UI on 127.0.0.1 of this machine
    Crowdsec {
        #[command(subcommand)]
        cmd: Option<CrowdsecCmd>,
    },
    /// The request log: who asked for what (last requests, devices, errors); rotation
    Access {
        /// how many of the last requests
        #[arg(long, default_value_t = 5000)]
        lines: u32,
        /// rotate now if due (daily or above logging.max_mb), compress, delete old files
        #[arg(long)]
        rotate: bool,
        /// with --rotate: rotate even if not due
        #[arg(long)]
        force: bool,
        /// with --rotate: every registered peer
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Updates of the containers netbirdbuddy adds (NetBird, Traefik, gate): check, install
    /// with functional test, backup and way back
    Update {
        /// install (default: only show what is available)
        #[arg(long)]
        apply: bool,
        /// how far: patch (default), minor, major
        #[arg(long, default_value = "patch")]
        level: String,
        /// the automatic run: every peer with updates.mode auto, up to its updates.level
        #[arg(long)]
        auto: bool,
        /// all registered peers (else the project in -C / the current directory)
        #[arg(long)]
        all: bool,
        /// no backup before (no rollback of the data possible)
        #[arg(long)]
        no_backup: bool,
    },
    /// Global settings (~/.config/netbirdbuddy/config.yml)
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Install the newest release
    SelfUpdate {
        /// reinstall even when this is the newest version
        #[arg(long)]
        force: bool,
        /// only tell whether there is a newer version
        #[arg(long)]
        check: bool,
    },
}

#[derive(Subcommand)]
enum DnsCmd {
    /// List the known DNS providers and their variables
    Providers,
    /// Check the DNS-01 chain of this peer hop by hop (CNAME delegation, name servers, DNSSEC)
    Check {
        /// a TXT value that must be visible now (during `cert` with provider manual)
        #[arg(long)]
        txt: Option<String>,
        /// only ask the public resolvers, not the authoritative name servers (port 53)
        #[arg(long)]
        no_authoritative: bool,
        /// take over the CNAME delegation found in DNS into peer.yml (acme.delegate) and the
        /// peer request without asking
        #[arg(long)]
        fix: bool,
    },
    /// Enter the credentials of the DNS provider (.netbirdbuddy/acme.env)
    Credentials,
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Back up peers (default: this project) into the default repositories
    Run {
        /// peer names (default: the project in -C / the current directory)
        names: Vec<String>,
        #[arg(long)]
        all: bool,
        /// repository (repeatable; default: the repositories added with --default, else local)
        #[arg(long)]
        repo: Vec<String>,
        /// do not stop the project for the backup
        #[arg(long)]
        live: bool,
    },
    /// List snapshots (of one peer, or all of netbirdbuddy)
    Snapshots {
        name: Option<String>,
        #[arg(long, default_value = "local")]
        repo: String,
    },
    /// Restore a peer: stops it, restores directory and volumes exactly, starts it
    Restore {
        name: String,
        /// snapshot id or latest
        #[arg(long, default_value = "latest")]
        snapshot: String,
        #[arg(long, default_value = "local")]
        repo: String,
        /// no question
        #[arg(long)]
        yes: bool,
    },
    /// Thin out old snapshots (backup.keep: 7 daily, 4 weekly, 6 monthly), --prune frees space
    Forget {
        #[arg(long, default_value = "local")]
        repo: String,
        #[arg(long)]
        prune: bool,
    },
    /// Restic repositories
    Repo {
        #[command(subcommand)]
        cmd: RepoCmd,
    },
}

#[derive(Subcommand)]
enum RepoCmd {
    List,
    /// Add a repository: a path, rest:https://<user>:<pw>@<host>/<user>/, s3:…, sftp:…
    Add {
        name: String,
        url: String,
        /// password file (default ~/.config/netbirdbuddy/restic/<name>.pass, created)
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// env file for the backend (RESTIC_REST_USERNAME/PASSWORD, AWS_*, …)
        #[arg(long)]
        env_file: Option<PathBuf>,
        /// run restic in the network of this registered kernel peer (repository inside NetBird)
        #[arg(long)]
        via: Option<String>,
        /// CA certificate (PEM) of a server with its own CA
        #[arg(long)]
        cacert: Option<PathBuf>,
        /// back up into it by default
        #[arg(long)]
        default: bool,
    },
    Remove {
        name: String,
    },
    /// Create the repository (password file first; nothing happens when it exists)
    Init {
        #[arg(default_value = "local")]
        name: String,
    },
}

#[derive(Subcommand)]
enum SecurityCmd {
    /// Show the settings
    Show,
    /// Change one: ip-allow <cidr,…|off>, rate-limit <per s>[/<burst>]|off, in-flight <n>|off,
    /// max-body <MB>|off, headers on|off, tls-min 1.2|1.3
    Set { key: String, value: String },
    /// Back to the defaults (rate limit 100/s, headers, TLS 1.2; no allow list, no login)
    Reset,
    /// Extra login (HTTP basic auth) in front of the service
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    /// Add a user or set a new password (asked, or --password-stdin)
    Add {
        name: String,
        #[arg(long)]
        password_stdin: bool,
    },
    Remove {
        name: String,
    },
    List,
}

#[derive(Subcommand)]
enum CrowdsecCmd {
    /// State, bans, web UI (default)
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Switch CrowdSec on (the NetBird client becomes the kernel client)
    On,
    /// Switch CrowdSec off
    Off,
    /// Lift the ban of an address (someone locked out by mistake)
    Unban { ip: String },
    /// Ban an address by hand
    Ban {
        ip: String,
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
    /// How long an automatic ban lasts
    BanHours { hours: u32 },
    /// Address, user and password of the web UI
    Ui,
}

#[derive(Subcommand)]
enum GateCmd {
    /// State, registration and users (default)
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Switch the gate on (then: netbirdbuddy cert, once, for id.<fqdn>)
    On,
    /// Switch the gate off: the service is reachable without a key
    Off,
    /// Who may register a key: open (everyone who reaches the peer), invite (only with a
    /// link), closed
    Registration {
        #[arg(value_parser = ["open", "invite", "closed"])]
        mode: String,
    },
    /// Which passkeys new registrations may use: device (Windows Hello, Touch ID, Android,
    /// password manager), any (also phone by QR code, security keys), security-key (with PIN)
    Keys {
        #[arg(value_parser = ["device", "any", "security-key"])]
        kind: String,
    },
    /// The registered users
    Users,
    /// Remove a user (lost key, left): the keys are forgotten, sessions end at once
    Rm { username: String },
    /// A sign-up link (registration invite or open)
    Invite {
        /// how many people may use it
        #[arg(long, default_value_t = 1)]
        uses: u32,
        /// valid for hours
        #[arg(long, default_value_t = 72)]
        hours: u32,
    },
    /// Set up the login layer again: the OIDC client in Pocket ID ("The requested OAuth 2.0
    /// Client does not exist" after the login)
    Repair,
    /// A one-time login link for a user, to add a new key (instead of removing the user)
    Link {
        username: String,
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Container runtime for lego and compose: auto, docker or podman
    Runtime { value: Option<String> },
}

#[derive(Args, Clone, Default)]
struct InitArgs {
    /// compose file (default: compose.yaml / docker-compose.yml …)
    #[arg(long)]
    compose: Option<String>,
    /// service that serves the application
    #[arg(long)]
    service: Option<String>,
    /// its port inside the project network
    #[arg(long)]
    port: Option<u16>,
    /// upstream scheme: http or https
    #[arg(long)]
    scheme: Option<String>,
    /// short name (compose services nb-<name>, NetBird group svc-<name>)
    #[arg(long)]
    name: Option<String>,
    /// host name in NetBird (<hostname>.<dns-domain>)
    #[arg(long)]
    hostname: Option<String>,
    /// web, ai-backend, ai-frontend, internal
    #[arg(long)]
    profile: Option<Profile>,
    /// NetBird management URL of the hub
    #[arg(long, env = "NETBIRDBUDDY_MANAGEMENT_URL")]
    management_url: Option<String>,
    /// NetBird DNS domain of the hub (e.g. nb.example.org)
    #[arg(long, env = "NETBIRDBUDDY_DNS_DOMAIN")]
    dns_domain: Option<String>,
    /// Let's Encrypt account e-mail
    #[arg(long, env = "NETBIRDBUDDY_ACME_EMAIL")]
    acme_email: Option<String>,
    /// lego DNS provider (cloudflare, hetzner, …, manual) of the zone where the TXT record is written
    #[arg(long)]
    dns_provider: Option<String>,
    /// CNAME delegation: target of _acme-challenge.<fqdn> in another zone ("" = none)
    #[arg(long)]
    acme_delegate: Option<String>,
    /// Let's Encrypt staging (test certificates)
    #[arg(long)]
    staging: bool,
    /// keep the published ports of the service
    #[arg(long)]
    keep_ports: bool,
    /// profile ai-backend: the models the server offers (comma separated; the hub enters
    /// them into its AI gateway). Kind: --backend-kind
    #[arg(long)]
    models: Option<String>,
    /// profile ai-backend: ollama or openai (OpenAI-compatible: vLLM, llama.cpp, ...)
    #[arg(long, value_parser = ["ollama", "openai"])]
    backend_kind: Option<String>,
    /// contact for the hub admin (e-mail)
    #[arg(long)]
    contact: Option<String>,
    /// no questions: defaults for everything not given
    #[arg(short, long)]
    yes: bool,
}

fn main() {
    let cli = Cli::parse();
    if !matches!(cli.cmd, Cmd::SelfUpdate { .. }) {
        update::daily_check();
    }
    if let Err(e) = run(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let dir = cli.dir;
    match cli.cmd {
        Cmd::Init(a) => {
            let cfg = init(&dir, &a, None)?;
            finish(&dir, &cfg, &a)
        }
        Cmd::New { template, init: a } => new_from_template(&dir, &template, &a),
        Cmd::Templates => {
            for t in templates::TEMPLATES {
                println!("{:<12} {}  ({})", t.name, t.description, t.url);
            }
            Ok(())
        }
        Cmd::Apply => {
            let cfg = config::load(&dir)?;
            for n in project::apply(&dir, &cfg)? {
                println!("note: {n}");
            }
            registry::note(&dir, &cfg);
            // the data folders now, so a plain `docker compose up` finds them (and the
            // NetBird identity of an older version moved over)
            if let Ok(rt) = runtime::detect() {
                match datadir::prepare(rt, &dir, &cfg) {
                    Ok(p) => p.notes.iter().for_each(|n| println!("note: {n}")),
                    Err(e) => println!("warning: data folders: {e:#}"),
                }
            }
            println!("{} written", config::OVERLAY_FILE);
            Ok(())
        }
        Cmd::Export { output, stdout } => {
            let cfg = config::load(&dir)?;
            let text = export::render(&cfg)?;
            if stdout {
                print!("{text}");
            } else {
                let out =
                    output.unwrap_or_else(|| dir.join(format!("{}.peer-request.yml", cfg.name)));
                fsutil::write_atomic(&out, text.as_bytes(), None)?;
                println!("{} – send it to the admin of the hub", out.display());
            }
            Ok(())
        }
        Cmd::Import { file } => import_handover(&dir, &file),
        Cmd::Rejoin { file, yes } => rejoin(&dir, &file, yes),
        Cmd::Archive { out, live } => {
            let cfg = config::load(&dir)?;
            let rt = runtime::detect()?;
            let f = archive::archive(rt, &dir, &cfg, out, live, &mut |l| println!("{l}"))?;
            println!(
                "{} – everything of {}; it holds the peer's secrets: keep it safe",
                f.display(),
                cfg.name
            );
            Ok(())
        }
        Cmd::Unarchive { file, to } => {
            let rt = runtime::detect()?;
            let target = archive::unarchive(rt, &file, &to, &mut |l| println!("{l}"))?;
            println!("unpacked: {}", target.display());
            println!(
                "next: cd {} && netbirdbuddy apply && netbirdbuddy up\n\
                 the same peer must never run on two machines at once: stop the old one for good",
                target.display()
            );
            Ok(())
        }
        Cmd::SetupKey { key, import } => {
            // a file given as key: take it as handover file
            let import = import.or_else(|| {
                key.as_ref()
                    .filter(|k| k.ends_with(".json") && Path::new(k).is_file())
                    .map(PathBuf::from)
            });
            if let Some(f) = import {
                return import_handover(&dir, &f);
            }
            config::load(&dir)?;
            let key = match key {
                Some(k) => k,
                None => ui::secret("setup key from the hub admin")?,
            };
            store_setup_key(&dir, &key)?;
            println!("next: netbirdbuddy cert, then netbirdbuddy up");
            Ok(())
        }
        Cmd::Cert { force, debug } => {
            let cfg = config::load(&dir)?;
            cert::obtain(&dir, &cfg, runtime::detect()?, force, debug)
        }
        Cmd::Dns { cmd } => {
            match cmd {
                DnsCmd::Providers => {
                    for p in dns::PROVIDERS {
                        println!("{:<14} {:<70} {}", p.name, p.title, p.env.join(" "));
                    }
                    println!(
                        "{:<14} TXT record by hand (zone without API; renewal needs a person)",
                        "manual"
                    );
                    println!("\nevery other lego provider works too: https://go-acme.github.io/lego/dns/");
                    Ok(())
                }
                DnsCmd::Check {
                    txt,
                    no_authoritative,
                    fix,
                } => {
                    let mut cfg = config::load(&dir)?;
                    let fqdn = cfg.fqdn();
                    let run = |cfg: &PeerConfig| {
                        dns::check(&dns::CheckInput {
                            fqdn: &fqdn,
                            dns_domain: &cfg.hub.dns_domain,
                            provider: &cfg.acme.provider,
                            delegate: cfg.acme.delegate.as_deref(),
                            txt: txt.as_deref(),
                            authoritative: !no_authoritative,
                        })
                    };
                    let mut report = run(&cfg);
                    let mut printed = false;
                    if let Some(target) = report.suggest_delegate.clone() {
                        for f in &report.findings {
                            println!("{} {}", f.tag(), f.text);
                        }
                        printed = true;
                        let was = cfg.acme.delegate.clone().unwrap_or_else(|| "–".into());
                        let take = fix
                            || (ui::interactive()
                                && ui::confirm(
                                    &format!(
                                        "\ntake over the CNAME found in DNS: acme.delegate {was} -> {target} \
                                         (peer.yml and {}.peer-request.yml)?",
                                        cfg.name
                                    ),
                                    true,
                                )?);
                        if take {
                            cfg.acme.delegate = Some(target.clone());
                            config::save(&dir, &cfg)?;
                            let req = dir.join(format!("{}.peer-request.yml", cfg.name));
                            fsutil::write_atomic(&req, export::render(&cfg)?.as_bytes(), None)?;
                            println!(
                                "set acme.delegate: {target}; {} updated – send it to the hub admin again\n\nchecking again:",
                                req.display()
                            );
                            report = run(&cfg);
                            printed = false;
                        } else {
                            println!("\n(not changed; dns check --fix takes over the CNAME)");
                        }
                    }
                    let findings = report.findings;
                    let mut bad = false;
                    for f in &findings {
                        if !printed {
                            println!("{} {}", f.tag(), f.text);
                        }
                        bad |= f.level == dns::Level::Fail;
                    }
                    // lego asks resolvers on port 53, unlike this check (DNS over HTTPS)
                    match cert::lego_dns(&cfg) {
                        Ok(d) if d.forwarder.is_some() => println!(
                            "ok   lego: port 53 blocked here, cert relays its DNS over HTTPS (tested)"
                        ),
                        Ok(d) => println!(
                            "ok   lego can ask {}{}",
                            d.resolvers.join(", "),
                            if d.tcp_only { " (TCP only)" } else { "" }
                        ),
                        Err(e) => {
                            println!("FAIL {e:#}");
                            bad = true;
                        }
                    }
                    if findings.iter().any(|f| f.level == dns::Level::Warn) && !bad {
                        println!("\nwarnings only: the certificate may work; see docs/dns-01.md");
                    }
                    if bad {
                        bail!("DNS is not ready for the certificate");
                    }
                    Ok(())
                }
                DnsCmd::Credentials => {
                    let cfg = config::load(&dir)?;
                    credentials(&dir, &cfg, true)
                }
            }
        }
        Cmd::Down => {
            let cfg = config::load(&dir)?;
            let rt = runtime::detect()?;
            print!("{}", control::down(rt, &dir)?);
            registry::set_stopped(&cfg.name, true);
            println!(
                "{} is down (data kept in the folder; netbirdbuddy up starts it)",
                cfg.name
            );
            Ok(())
        }
        Cmd::Up => {
            let cfg = config::load(&dir)?;
            registry::set_stopped(&cfg.name, false);
            for n in project::apply(&dir, &cfg)? {
                println!("note: {n}");
            }
            registry::note(&dir, &cfg);
            let rt = runtime::detect()?;
            print!("{}", control::up(rt, &dir)?);
            let cfg = config::load(&dir)?;
            if cfg.crowdsec.enabled {
                println!(
                    "crowdsec: web UI {} (netbirdbuddy crowdsec ui)",
                    crowdsec::ui_url(&cfg)
                );
            }
            Ok(())
        }
        Cmd::Update {
            apply,
            level,
            auto,
            all,
            no_backup,
        } => update_cmd(&dir, apply, &level, auto, all, no_backup),
        Cmd::Crowdsec { cmd } => {
            crowdsec_cmd(&dir, cmd.unwrap_or(CrowdsecCmd::Status { json: false }))
        }
        Cmd::Access {
            lines,
            rotate,
            force,
            all,
            json,
        } => access_cmd(&dir, lines, rotate, force, all, json),
        Cmd::Gate { cmd } => gate_cmd(&dir, cmd.unwrap_or(GateCmd::Status { json: false })),
        Cmd::Status => status(&dir),
        Cmd::Restore { purge } => {
            for d in project::restore(&dir, purge)? {
                println!("{d}");
            }
            println!("restart without NetBird: docker compose up -d --remove-orphans");
            Ok(())
        }
        Cmd::Security { cmd } => security_cmd(&dir, cmd.unwrap_or(SecurityCmd::Show)),
        Cmd::Register => {
            let cfg = config::load(&dir)?;
            let mut r = registry::load()?;
            r.add(&cfg.name, &dir)?;
            registry::save(&r)?;
            println!(
                "{} registered ({})",
                cfg.name,
                std::fs::canonicalize(&dir)?.display()
            );
            Ok(())
        }
        Cmd::Unregister { name } => {
            let mut r = registry::load()?;
            if !r.remove(&name) {
                bail!("no peer {name:?} (netbirdbuddy ls)");
            }
            registry::save(&r)?;
            println!("{name} removed from the list (the project itself is unchanged)");
            Ok(())
        }
        Cmd::Ls { json } => ls(json),
        Cmd::Ctl {
            action,
            names,
            all,
            tail,
        } => ctl(&action, &names, all, tail),
        Cmd::Dashboard { bind } => {
            let mut c = runtime::load_global_checked()?.dashboard;
            if let Some(b) = bind {
                c.bind = b;
            }
            dashboard::serve(runtime::detect()?, &c)
        }
        Cmd::Service { action, system } => service::run(&action, system),
        Cmd::Backup { cmd } => backup_cmd(&dir, cmd),
        Cmd::Config { cmd } => match cmd {
            ConfigCmd::Runtime { value } => {
                let mut g = runtime::load_global_checked()?;
                match value {
                    None => println!("{:?}", g.runtime),
                    Some(v) => {
                        g.runtime = v.parse().map_err(anyhow::Error::msg)?;
                        let p = runtime::save_global(&g)?;
                        println!("runtime {:?} ({})", g.runtime, p.display());
                    }
                }
                Ok(())
            }
        },
        Cmd::SelfUpdate { force, check } => {
            if check {
                match update::available()? {
                    Some(v) => println!("{v} is available (now {})", update::current()),
                    None => println!("{} is the newest version", update::current()),
                }
                Ok(())
            } else {
                update::self_update(force)
            }
        }
    }
}

/// the wizard; `preset` comes from a template
fn init(dir: &Path, a: &InitArgs, preset: Option<&templates::Template>) -> Result<PeerConfig> {
    let yes = a.yes || !ui::interactive();
    if config::config_path(dir).exists() {
        let again = !yes
            && ui::confirm(
                &format!("{STATE_DIR}/peer.yml exists. Configure again?"),
                false,
            )?;
        if !again {
            bail!("{STATE_DIR}/peer.yml exists: edit it and run `netbirdbuddy apply`");
        }
    }
    let compose_file = match &a.compose {
        Some(c) => c.clone(),
        None => compose::find(dir)
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .with_context(|| format!("no compose file in {}", dir.display()))?,
    };
    let compose_path = dir.join(&compose_file);
    let project = compose::Project::load(&compose_path)?;
    if preset.is_none() {
        let b = fsutil::backup(&compose_path, &dir.join(STATE_DIR).join("backup"))?;
        println!("backup of {compose_file}: {}", b.display());
    }

    let services = project.services();
    let service = match (&a.service, preset) {
        (Some(s), _) => s.clone(),
        (None, Some(t)) => t.service.into(),
        (None, None) if services.len() == 1 || yes => services[0].name.clone(),
        (None, None) => {
            let items: Vec<String> = services
                .iter()
                .map(|s| {
                    format!(
                        "{} ({}; ports {:?})",
                        s.name,
                        s.image.as_deref().unwrap_or("build"),
                        s.ports
                    )
                })
                .collect();
            services[ui::select("which service serves the application?", &items, 0)?]
                .name
                .clone()
        }
    };
    let info = project
        .service(&service)
        .with_context(|| format!("no service {service:?} in {compose_file}"))?;
    let port = match (a.port, preset) {
        (Some(p), _) => p,
        (None, Some(t)) => t.port,
        (None, None) => {
            let def = info.ports.first().copied();
            match (def, yes) {
                (Some(p), true) => p,
                (None, true) => bail!("no port known for {service}: --port"),
                (d, false) => ui::input_parse(
                    "port of the service inside the project",
                    d.map(|p| p.to_string()),
                )?,
            }
        }
    };
    let scheme = a.scheme.clone().unwrap_or_else(|| "http".into());
    let default_name = preset
        .map(|t| t.name.to_string())
        .unwrap_or_else(|| sanitize(&service));
    let name = ask(
        a.name.clone(),
        yes,
        "short name of the peer",
        Some(default_name),
    )?;
    let hostname = ask(
        a.hostname.clone(),
        yes,
        "host name in NetBird",
        Some(name.clone()),
    )?;
    let profile = match (a.profile, preset) {
        (Some(p), _) => p,
        (None, Some(t)) => t.profile,
        (None, None) if yes => Profile::Web,
        (None, None) => {
            let items: Vec<String> = profile::ALL
                .iter()
                .map(|p| format!("{p:<12} {}", p.describe()))
                .collect();
            profile::ALL[ui::select("what kind of service is it?", &items, 0)?]
        }
    };
    let management_url = ask(
        a.management_url.clone(),
        yes,
        "NetBird management URL of the hub (https://…)",
        None,
    )?;
    let dns_domain = ask(
        a.dns_domain.clone(),
        yes,
        "NetBird DNS domain of the hub (e.g. nb.example.org)",
        None,
    )?;
    let acme_email = ask(
        a.acme_email.clone(),
        yes,
        "e-mail for Let's Encrypt",
        a.contact.clone(),
    )?;
    let challenge = format!("_acme-challenge.{hostname}.{dns_domain}");
    let delegate = match &a.acme_delegate {
        Some(d) if d.trim().is_empty() => None,
        Some(d) => Some(d.trim().trim_end_matches('.').to_string()),
        None if yes => None,
        None => {
            println!(
                "DNS-01 writes a TXT record {challenge}. If you cannot write the zone of {dns_domain} \
                 (it belongs to the hub), the hub admin can set once a CNAME from there to a name in \
                 a zone of yours, e.g. {hostname}.acme.<your-domain>."
            );
            let d = ui::input(
                "CNAME target in your zone (empty = no delegation)",
                Some(String::new()),
            )?;
            let d = d.trim().trim_end_matches('.').to_string();
            (!d.is_empty()).then_some(d)
        }
    };
    let provider = match &a.dns_provider {
        Some(p) => p.clone(),
        None if yes => bail!("--dns-provider is needed (netbirdbuddy dns providers)"),
        None => {
            let mut items: Vec<String> = dns::PROVIDERS
                .iter()
                .map(|p| format!("{:<14} {}", p.name, p.title))
                .collect();
            items.push(format!(
                "{:<14} TXT record by hand (zone without API)",
                "manual"
            ));
            items.push(format!("{:<14} another lego provider", "other"));
            let zone_hint = match &delegate {
                Some(d) => format!("DNS provider of the zone of {d} (DNS-01)"),
                None => format!("DNS provider of the zone of {dns_domain} (DNS-01)"),
            };
            let i = ui::select(&zone_hint, &items, 0)?;
            if i < dns::PROVIDERS.len() {
                dns::PROVIDERS[i].name.to_string()
            } else if i == dns::PROVIDERS.len() {
                "manual".into()
            } else {
                ui::input(
                    "lego provider name (https://go-acme.github.io/lego/dns/)",
                    None,
                )?
            }
        }
    };
    let mode = profile.mode();
    let egress = if profile == Profile::AiFrontend {
        vec![Egress {
            fqdn: format!("{}.{}", profile::AGENTGATEWAY_HOSTNAME, dns_domain),
            port: 443,
            listen: 8443,
            group: Some(profile::AGENTGATEWAY_PEER_GROUP.into()),
        }]
    } else {
        vec![]
    };
    let cfg = PeerConfig {
        schema: SCHEMA_VERSION,
        name,
        hostname,
        hub: config::Hub {
            management_url: management_url.trim_end_matches('/').into(),
            dns_domain,
        },
        profile,
        mode,
        compose_files: vec![compose_file],
        target: config::Target {
            service,
            port,
            scheme,
            networks: vec![],
            keep_ports: a.keep_ports,
        },
        acme: config::Acme {
            email: acme_email,
            provider,
            staging: a.staging,
            resolvers: vec!["1.1.1.1:53".into(), "9.9.9.9:53".into()],
            delegate,
        },
        egress,
        images: config::Images::default(),
        contact: a.contact.clone(),
        credentials: config::Credentials::default(),
        backend: None,
        security: Default::default(),
        watch: Default::default(),
        gate: Default::default(),
        updates: Default::default(),
        logging: Default::default(),
        crowdsec: Default::default(),
        backup_clients: vec![],
    };
    let mut cfg = cfg;
    // a template sets its backend itself (new_from_template)
    if cfg.profile == Profile::AiBackend && preset.is_none() {
        let models = match &a.models {
            Some(m) => m.clone(),
            None if ui::interactive() && !a.yes => ui::input(
                "models the server offers (comma separated; empty = a moderator enters them)",
                Some(String::new()),
            )?,
            None => String::new(),
        };
        if !models.trim().is_empty() {
            let kind = match a.backend_kind.as_deref() {
                Some("openai") => config::BackendKind::Openai,
                Some(_) => config::BackendKind::Ollama,
                None if ui::interactive() && !a.yes => {
                    if ui::select(
                        "kind of model server",
                        &[
                            "Ollama".to_string(),
                            "OpenAI-compatible (vLLM, llama.cpp, ...)".to_string(),
                        ],
                        0,
                    )? == 0
                    {
                        config::BackendKind::Ollama
                    } else {
                        config::BackendKind::Openai
                    }
                }
                None => config::BackendKind::Ollama,
            };
            cfg.backend = Some(config::Backend {
                kind,
                models: templates::models(&models)?,
            });
        }
    }
    cfg.validate()?;
    config::save(dir, &cfg)?;
    if cfg.client_mode() == ClientMode::Kernel {
        println!(
            "note: profile {} needs the kernel NetBird client (NET_ADMIN, /dev/net/tun)",
            cfg.profile
        );
    }
    Ok(cfg)
}

fn store_setup_key(dir: &Path, key: &str) -> Result<()> {
    let key = key.trim();
    if key.len() < 20 || key.contains(char::is_whitespace) {
        bail!("that does not look like a NetBird setup key");
    }
    let path = dir.join(STATE_DIR).join(overlay::NETBIRD_ENV);
    envfile::set(&path, &[("NB_SETUP_KEY", key)], 0o600)?;
    println!(
        "setup key stored in {} (only used for the first registration)",
        path.display()
    );
    Ok(())
}

/// a new registration with a new setup key: the old identity (WireGuard key) leaves the
/// state volume, NetBird registers again and the hub takes the extra DNS labels
fn rejoin(dir: &Path, file: &Path, yes: bool) -> Result<()> {
    let cfg = config::load(dir)?;
    let h = handover::read(file, &cfg)?;
    let nb_env = dir.join(STATE_DIR).join(overlay::NETBIRD_ENV);
    if envfile::get(&nb_env, "NB_SETUP_KEY").as_deref() == Some(h.setup_key.trim()) {
        bail!(
            "{} holds the setup key this peer already used. The hub admin deletes the peer {} in \
             the NetBird dashboard, deletes {}.json on the hub and runs the playbook again: the \
             new file has a new key.",
            file.display(),
            cfg.name,
            cfg.name
        );
    }
    println!(
        "rejoin {}: NetBird forgets this peer's identity and registers anew with the new key.\n\
         - the hub admin must have DELETED the old peer {} in the NetBird dashboard first,\n\
         \x20 otherwise the new one gets another name ({}-xxxx)\n\
         - the peer gets a new NetBird address; its name {} stays\n\
         - the service is unreachable for a minute",
        cfg.name,
        cfg.name,
        cfg.hostname,
        cfg.fqdn()
    );
    if !yes && !ui::confirm("go on?", false)? {
        println!("nothing changed");
        return Ok(());
    }
    import_handover(dir, file)?;
    let rt = runtime::detect()?;
    project::apply(dir, &cfg)?;
    let nb = cfg.nb_service();
    control::compose(rt, dir, &["stop", &nb])?;
    // the namespace must run: NetBird's container joins it
    control::compose(rt, dir, &["up", "-d", &cfg.ns_service()])?;
    let files = [
        overlay::NB_CONFIG.to_string(),
        format!("{}/state.json", overlay::NB_STATE),
    ];
    let mut args = vec![
        "run",
        "--rm",
        "--no-deps",
        "--user",
        "0:0",
        "--entrypoint",
        "rm",
        &nb,
        "-f",
    ];
    args.extend(files.iter().map(String::as_str));
    control::compose(rt, dir, &args)?;
    println!("old identity removed; starting NetBird (registers with the new key)");
    println!("{}", control::up(rt, dir)?);
    if cfg.gate.on(cfg.profile) {
        println!(
            "check in a minute: https://{} must resolve inside NetBird (netbirdbuddy ctl status {})",
            gate::id_fqdn(&cfg),
            cfg.name
        );
    }
    Ok(())
}

/// the hub's handover file: setup key + credentials
fn import_handover(dir: &Path, file: &Path) -> Result<()> {
    let cfg = config::load(dir)?;
    let h = handover::read(file, &cfg)?;
    store_setup_key(dir, &h.setup_key)?;
    if let Some(c) = &h.credentials {
        let keys = handover::store_credentials(dir, &cfg, c)?;
        let mut got = vec![];
        if c.ai_gateway.is_some() {
            got.push("API key of the AI gateway");
        }
        if c.oidc.is_some() {
            got.push("OIDC client");
        }
        if !got.is_empty() {
            println!(
                "credentials (generation {}): {} -> {}/{}{}",
                c.generation.max(1),
                got.join(", "),
                STATE_DIR,
                handover::HUB_ENV,
                if keys.is_empty() {
                    String::new()
                } else {
                    format!(", .env: {}", keys.join(", "))
                }
            );
        }
    }
    let missing = handover::missing(&h, &cfg);
    if !missing.is_empty() {
        println!(
            "warning: the handover file has no {} – the hub repo may be older than this \
             netbirdbuddy; send the peer request again (netbirdbuddy export) and ask for a new file",
            missing.join(", ")
        );
    }
    println!(
        "next: netbirdbuddy cert, then netbirdbuddy up (a running project: netbirdbuddy up again)"
    );
    Ok(())
}

fn finish(dir: &Path, cfg: &PeerConfig, a: &InitArgs) -> Result<()> {
    let notes = project::apply(dir, cfg)?;
    registry::note(dir, cfg);
    if cfg.acme.provider != "manual" && ui::interactive() && !a.yes {
        credentials(dir, cfg, false)?;
    }
    let req = dir.join(format!("{}.peer-request.yml", cfg.name));
    fsutil::write_atomic(&req, export::render(cfg)?.as_bytes(), None)?;
    println!();
    println!(
        "https://{} – {} ({})",
        cfg.fqdn(),
        cfg.profile,
        cfg.profile.describe()
    );
    println!(
        "  {}   overlay (your compose file is unchanged)",
        config::OVERLAY_FILE
    );
    println!("  {}   send this to the admin of the hub", req.display());
    for n in notes {
        println!("  note: {n}");
    }
    if cfg.profile == Profile::AiFrontend {
        if let Some(e) = cfg.egress.first() {
            println!(
                "  the application reaches the AI gateway at https://{}:{}/v1 (API key from the hub)",
                e.fqdn, e.listen
            );
        }
    }
    if let Some(b) = &cfg.backend {
        println!(
            "  the request offers the models {} to the hub's AI gateway (https://{}/v1)",
            b.models.join(", "),
            cfg.fqdn()
        );
    }
    if let Some(c) = export::credentials_request(cfg) {
        let mut asks = vec![];
        if c.ai_gateway {
            asks.push("an API key of the AI gateway".to_string());
        }
        if let Some(o) = &c.oidc {
            asks.push(format!("an OIDC client ({})", o.redirect_uris.join(", ")));
        }
        println!("  the request asks the hub for {}", asks.join(" and "));
    }
    println!("\nnext:");
    println!(
        "  1. send {} to the hub admin; with the file you get back: netbirdbuddy import <name>.json",
        req.display()
    );
    println!("  2. netbirdbuddy dns check && netbirdbuddy cert");
    println!("  3. netbirdbuddy up");
    Ok(())
}

fn new_from_template(dir: &Path, name: &str, a: &InitArgs) -> Result<()> {
    let t = templates::find(name)?;
    std::fs::create_dir_all(dir)?;
    if compose::find(dir).is_some() {
        bail!(
            "{} has a compose file already: netbirdbuddy init",
            dir.display()
        );
    }
    let yes = a.yes || !ui::interactive();
    // the answers of the template first (they do not depend on the hub)
    let mut vars = BTreeMap::new();
    for q in t.questions {
        let env_key = format!("NETBIRDBUDDY_{}", q.key);
        let v = match std::env::var(&env_key) {
            Ok(v) if !v.is_empty() => v,
            _ if yes => match q.default {
                Some(d) => d.to_string(),
                None => bail!("{env_key} is needed (no questions with --yes)"),
            },
            _ if q.secret => ui::secret(q.prompt)?,
            _ => ui::input(q.prompt, q.default.map(String::from))?,
        };
        vars.insert(q.key.to_string(), v);
    }
    templates::derive(&mut vars)?;
    // a placeholder compose file so the wizard can read the service; replaced right after
    let hostname = a.hostname.clone().or_else(|| Some(t.hostname.to_string()));
    let mut a2 = a.clone();
    a2.hostname = hostname;
    a2.compose = Some("compose.yaml".into());
    let probe = dir.join("compose.yaml");
    fsutil::write_atomic(
        &probe,
        format!(
            "services:\n  {}:\n    image: placeholder\n    expose: ['{}']\n",
            t.service, t.port
        )
        .as_bytes(),
        None,
    )?;
    let cfg = match init(dir, &a2, Some(t)) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&probe);
            return Err(e);
        }
    };
    std::fs::remove_file(&probe)?;
    let mut cfg = cfg;
    if let Some(tc) = &t.credentials {
        cfg.credentials = config::Credentials {
            ai_gateway: tc.ai_gateway,
            oidc: tc.oidc_redirect.map(|p| config::OidcClient {
                name: Some(
                    tc.oidc_name_from
                        .and_then(|k| vars.get(k).cloned())
                        .or_else(|| tc.oidc_name.map(String::from))
                        .unwrap_or_else(|| t.name.to_string()),
                ),
                redirect_paths: vec![p.to_string()],
            }),
            env: tc
                .env
                .iter()
                .map(|(v, e)| (v.to_string(), e.to_string()))
                .collect(),
        };
        config::save(dir, &cfg)?;
    }
    if let Some(kind) = t.backend {
        cfg.backend = Some(config::Backend {
            kind,
            models: templates::models(vars.get("MODELS").map(String::as_str).unwrap_or(""))?,
        });
        cfg.validate()?;
        config::save(dir, &cfg)?;
    }
    vars.insert("FQDN".into(), cfg.fqdn());
    vars.insert("DNS_DOMAIN".into(), cfg.hub.dns_domain.clone());
    if let Some(e) = cfg.egress.first() {
        // the application calls the hub's AI gateway through the NetBird container
        vars.insert(
            "AI_GATEWAY_URL".into(),
            format!("https://{}:{}/v1", e.fqdn, e.listen),
        );
    }
    let written = templates::write(t, dir, &vars)?;
    // .env of the template
    let mut pairs: Vec<(String, String)> = vec![];
    for k in t.random_env {
        pairs.push((k.to_string(), templates::random_hex(24)?));
    }
    for (env_key, q) in t.answer_env {
        if let Some(v) = vars.get(*q) {
            pairs.push((env_key.to_string(), v.clone()));
        }
    }
    for k in t.empty_env {
        pairs.push((k.to_string(), String::new()));
    }
    if let (Some((u, g)), Some(first)) = (t.uid_env, t.dirs.first()) {
        if let Some((uid, gid)) = templates::owner(&dir.join(first)) {
            pairs.push((u.into(), uid));
            pairs.push((g.into(), gid));
        }
    }
    let refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    envfile::set(&dir.join(".env"), &refs, 0o600)?;
    println!("template {}: {}", t.name, written.join(", "));
    for s in t.next_steps {
        println!("  {}", templates::fill(s, &vars)?);
    }
    finish(dir, &cfg, a)
}

fn credentials(dir: &Path, cfg: &PeerConfig, required: bool) -> Result<()> {
    if cfg.acme.provider == "manual" {
        println!(
            "provider manual: no credentials, the TXT record is set by hand (netbirdbuddy cert)"
        );
        return Ok(());
    }
    let path = dir.join(STATE_DIR).join(overlay::ACME_ENV);
    let keys: Vec<String> = match dns::provider(&cfg.acme.provider) {
        Some(p) => p.env.iter().map(|s| s.to_string()).collect(),
        None => {
            let raw = ui::input(
                &format!(
                    "variables of the lego provider {} (space separated)",
                    cfg.acme.provider
                ),
                None,
            )?;
            raw.split_whitespace().map(String::from).collect()
        }
    };
    if !required
        && !ui::confirm(
            &format!("enter the credentials for {} now?", cfg.acme.provider),
            true,
        )?
    {
        println!("later: netbirdbuddy dns credentials");
        return Ok(());
    }
    println!(
        "token rights: only the DNS zone of {} (TXT records)",
        cfg.hub.dns_domain
    );
    let mut pairs = vec![];
    for k in keys {
        let secret = k.contains("TOKEN")
            || k.contains("KEY")
            || k.contains("PASSWORD")
            || k.contains("SECRET");
        let v = if secret {
            ui::secret(&k)?
        } else {
            ui::input(&k, envfile::get(&path, &k))?
        };
        pairs.push((k, v));
    }
    let refs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    envfile::set(&path, &refs, 0o600)?;
    println!("stored in {} (0600)", path.display());
    Ok(())
}

fn ls(json: bool) -> Result<()> {
    let reg = registry::load()?;
    if reg.peers.is_empty() {
        println!("no peers on this machine yet (netbirdbuddy init / new, or netbirdbuddy register -C <dir>)");
        return Ok(());
    }
    let rt = runtime::detect()?;
    let st: Vec<control::PeerStatus> = std::thread::scope(|s| {
        let hs: Vec<_> = reg
            .peers
            .iter()
            .map(|e| s.spawn(move || control::status(rt, e)))
            .collect();
        hs.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&st)?);
        return Ok(());
    }
    println!(
        "{:<16} {:<9} {:<12} {:<36} DETAIL",
        "NAME", "STATE", "PROFILE", "ADDRESS"
    );
    for p in &st {
        println!(
            "{:<16} {:<9} {:<12} {:<36} {}{}",
            p.name,
            p.state,
            p.profile,
            if p.fqdn.is_empty() {
                "-".to_string()
            } else {
                format!("https://{}", p.fqdn)
            },
            p.detail,
            if p.state == "up" && !p.watched {
                " (no watch)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

fn ctl(action: &str, names: &[String], all: bool, tail: u32) -> Result<()> {
    let mut reg = registry::load()?;
    let targets: Vec<registry::Entry> = if all {
        reg.peers.clone()
    } else {
        if names.is_empty() {
            bail!("which peer? names or --all (netbirdbuddy ls)");
        }
        names
            .iter()
            .map(|n| reg.get(n).cloned())
            .collect::<Result<_>>()?
    };
    let rt = runtime::detect()?;
    let mut failed = 0;
    for e in &targets {
        let res = (|| -> Result<()> {
            let cfg = config::load(&e.dir)?;
            match action {
                "start" => {
                    print!("{}", control::start(rt, &e.dir, &cfg)?);
                    reg.get_mut(&e.name)?.stopped = false;
                }
                "stop" => {
                    print!("{}", control::stop(rt, &e.dir)?);
                    reg.get_mut(&e.name)?.stopped = true;
                }
                "restart" => print!("{}", control::restart(rt, &e.dir)?),
                "reconnect" => control::reconnect(rt, &e.dir, &cfg)?,
                "logs" => print!("{}", control::logs(rt, &e.dir, tail, None)?),
                _ => {
                    let s = control::status(rt, e);
                    println!("{:<9} {}", s.state, s.detail);
                    for c in &s.containers {
                        println!(
                            "  {:<24} {}{}",
                            c.service,
                            c.state,
                            if c.health.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", c.health)
                            }
                        );
                    }
                }
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                if action != "status" && action != "logs" {
                    println!("{}: {action} done", e.name);
                }
            }
            Err(err) => {
                failed += 1;
                eprintln!("{}: {err:#}", e.name);
            }
        }
    }
    registry::save(&reg)?;
    if failed > 0 {
        bail!("{failed} of {} failed", targets.len());
    }
    Ok(())
}

fn backup_cmd(dir: &Path, cmd: BackupCmd) -> Result<()> {
    let mut g = runtime::load_global_checked()?;
    let mut print = |l: &str| println!("{l}");
    match cmd {
        BackupCmd::Repo { cmd } => match cmd {
            RepoCmd::List => {
                for r in g.backup.effective()? {
                    let def = g.backup.defaults().contains(&r.name);
                    println!(
                        "{:<12} {}{}{}",
                        r.name,
                        r.display_url(),
                        r.via
                            .as_ref()
                            .map(|v| format!("  (via peer {v})"))
                            .unwrap_or_default(),
                        if def { "  [default]" } else { "" }
                    );
                }
                Ok(())
            }
            RepoCmd::Add {
                name,
                url,
                password_file,
                env_file,
                via,
                cacert,
                default,
            } => {
                if let Some(v) = &via {
                    registry::load()?.get(v)?;
                }
                g.backup.add(backup::Repo {
                    name: name.clone(),
                    url,
                    password_file,
                    env_file,
                    via,
                    cacert: cacert.map(|c| c.canonicalize()).transpose()?,
                })?;
                if default {
                    // the local repository stays a target
                    g.backup.default_repos = g.backup.defaults();
                    g.backup.default_repos.push(name.clone());
                }
                runtime::save_global(&g)?;
                println!(
                    "repository {name} added; create it: netbirdbuddy backup repo init {name}"
                );
                Ok(())
            }
            RepoCmd::Remove { name } => {
                let n = g.backup.repos.len();
                g.backup.repos.retain(|r| r.name != name);
                g.backup.default_repos.retain(|r| r != &name);
                if n == g.backup.repos.len() {
                    bail!("no repository {name:?}");
                }
                runtime::save_global(&g)?;
                println!("repository {name} removed from the list (its data stays where it is)");
                Ok(())
            }
            RepoCmd::Init { name } => {
                let repo = g.backup.find(&name)?;
                backup::init(runtime::detect()?, &g.backup, &repo, &mut print)
            }
        },
        BackupCmd::Run {
            names,
            all,
            repo,
            live,
        } => {
            let reg = registry::load()?;
            let targets: Vec<(PathBuf, PeerConfig)> = if all {
                reg.peers
                    .iter()
                    .map(|e| Ok((e.dir.clone(), config::load(&e.dir)?)))
                    .collect::<Result<_>>()?
            } else if names.is_empty() {
                vec![(dir.to_path_buf(), config::load(dir)?)]
            } else {
                names
                    .iter()
                    .map(|n| {
                        let (e, c) = registry::open(n)?;
                        Ok((e.dir, c))
                    })
                    .collect::<Result<_>>()?
            };
            let repos = g.backup.selected(&repo)?;
            let rt = runtime::detect()?;
            let mut failed = vec![];
            for (d, c) in &targets {
                for r in &repos {
                    if let Err(e) = backup::backup_peer(rt, &g.backup, r, d, c, live, &mut print) {
                        eprintln!("{} -> {}: {e:#}", c.name, r.name);
                        failed.push(format!("{} -> {}", c.name, r.name));
                    }
                }
            }
            if !failed.is_empty() {
                bail!("failed: {}", failed.join(", "));
            }
            Ok(())
        }
        BackupCmd::Snapshots { name, repo } => {
            let r = g.backup.find(&repo)?;
            let s = backup::snapshots(runtime::detect()?, &g.backup, &r, name.as_deref())?;
            println!("{:<10} {:<26} {:<16} HOST", "ID", "TIME", "PEER");
            for x in s {
                println!(
                    "{:<10} {:<26} {:<16} {}",
                    x.short_id,
                    x.time.get(..19).unwrap_or(&x.time),
                    backup::peer_of(&x).unwrap_or("?"),
                    x.hostname
                );
            }
            Ok(())
        }
        BackupCmd::Restore {
            name,
            snapshot,
            repo,
            yes,
        } => {
            let (e, c) = registry::open(&name)?;
            let r = g.backup.find(&repo)?;
            if !yes
                && !ui::confirm(
                    &format!(
                        "restore {name} from {snapshot} ({repo})? Its current data is replaced                          (files that are not in the snapshot are deleted)"
                    ),
                    false,
                )?
            {
                bail!("not restored");
            }
            backup::restore_peer(
                runtime::detect()?,
                &g.backup,
                &r,
                &e.dir,
                &c,
                &snapshot,
                &mut print,
            )
        }
        BackupCmd::Forget { repo, prune } => {
            let r = g.backup.find(&repo)?;
            backup::forget(runtime::detect()?, &g.backup, &r, prune, &mut print)
        }
    }
}

fn crowdsec_cmd(dir: &Path, cmd: CrowdsecCmd) -> Result<()> {
    let rt = runtime::detect()?;
    let cfg = config::load(dir)?;
    let need_on = || {
        if cfg.crowdsec.enabled {
            Ok(())
        } else {
            bail!("CrowdSec is off: netbirdbuddy crowdsec on")
        }
    };
    match cmd {
        CrowdsecCmd::Status { json } => {
            let st = crowdsec::status(rt, dir, &cfg, 5000);
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
                return Ok(());
            }
            println!("crowdsec   {}", if st.enabled { "on" } else { "off" });
            if st.enabled {
                println!("web UI     {} (user {})", st.ui_url, st.ui_user);
                println!("ban        {} h", st.ban_hours);
                match &st.bans {
                    Some(b) if b.is_empty() => println!("bans       none"),
                    Some(b) => {
                        println!("bans");
                        for x in b {
                            println!(
                                "  {:<16} {:<36} {:<10} {}",
                                x.ip,
                                if x.device.is_empty() { "-" } else { &x.device },
                                x.until,
                                x.reason
                            );
                        }
                    }
                    None => {}
                }
            }
            if !st.error.is_empty() {
                println!("error      {}", st.error);
            }
            Ok(())
        }
        CrowdsecCmd::On | CrowdsecCmd::Off => {
            for n in crowdsec::set_enabled(rt, dir, matches!(cmd, CrowdsecCmd::On))? {
                println!("{n}");
            }
            Ok(())
        }
        CrowdsecCmd::Unban { ip } => {
            need_on()?;
            print!("{}", crowdsec::unban(rt, dir, &cfg, &ip)?);
            Ok(())
        }
        CrowdsecCmd::Ban { ip, hours } => {
            need_on()?;
            print!("{}", crowdsec::ban(rt, dir, &cfg, &ip, hours)?);
            Ok(())
        }
        CrowdsecCmd::BanHours { hours } => {
            crowdsec::set_ban_hours(rt, dir, hours)?;
            println!("automatic bans now last {hours} h");
            Ok(())
        }
        CrowdsecCmd::Ui => {
            need_on()?;
            println!("address    {}", crowdsec::ui_url(&cfg));
            println!("user       {}", crowdsec::UI_USER);
            println!("password   {}", crowdsec::ui_password(dir)?);
            println!(
                "(only from this machine; the password is in .netbirdbuddy/crowdsec/{})",
                crowdsec::UI_PASS
            );
            Ok(())
        }
    }
}

fn access_cmd(
    dir: &Path,
    lines: u32,
    rotate: bool,
    force: bool,
    all: bool,
    json: bool,
) -> Result<()> {
    let rt = runtime::detect()?;
    if rotate {
        let dirs: Vec<PathBuf> = if all {
            registry::load()?
                .peers
                .iter()
                .map(|e| e.dir.clone())
                .collect()
        } else {
            vec![dir.to_path_buf()]
        };
        let mut failed = 0;
        for d in dirs {
            let cfg = match config::load(&d) {
                Ok(c) => c,
                Err(e) => {
                    println!("{}: {e:#}", d.display());
                    failed += 1;
                    continue;
                }
            };
            match crowdsec::rotate(rt, &d, &cfg, force) {
                Ok(o) if o.is_empty() => println!("{}: nothing due", cfg.name),
                Ok(o) => println!("{}:\n{o}", cfg.name),
                Err(e) => {
                    println!("{}: {e:#}", cfg.name);
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            bail!("{failed} peer(s) failed");
        }
        return Ok(());
    }
    let cfg = config::load(dir)?;
    let s = crowdsec::summary(rt, dir, &cfg, lines.clamp(1, 200_000))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(());
    }
    println!("requests   {} ({} .. {})", s.requests, s.from, s.to);
    let st: Vec<String> = s.status.iter().map(|(k, v)| format!("{k} {v}")).collect();
    println!("status     {}", st.join(", "));
    println!("blocked    {} (CrowdSec)", s.blocked);
    println!(
        "log        {:.1} MB, {} archived files",
        s.log_bytes as f64 / 1_048_576.0,
        s.archives
    );
    println!("clients");
    for c in &s.clients {
        println!(
            "  {:<16} {:<36} {:<28} {:>7} req {:>6} err",
            c.ip,
            if c.device.is_empty() { "-" } else { &c.device },
            if c.endpoint.is_empty() {
                "-"
            } else {
                &c.endpoint
            },
            c.requests,
            c.errors
        );
    }
    if !s.not_found.is_empty() {
        println!("most frequent 404");
        for (p, n) in &s.not_found {
            println!("  {n:>6}  {p}");
        }
    }
    Ok(())
}

fn update_cmd(
    dir: &Path,
    apply: bool,
    level: &str,
    auto: bool,
    all: bool,
    no_backup: bool,
) -> Result<()> {
    let level: imgupdate::Level = level.parse().map_err(anyhow::Error::msg)?;
    let dirs: Vec<PathBuf> = if all || auto {
        registry::load()?
            .peers
            .iter()
            .map(|e| e.dir.clone())
            .collect()
    } else {
        vec![dir.to_path_buf()]
    };
    let mut out = |l: &str| println!("  {l}");
    let mut failed = 0;
    for d in dirs {
        let cfg = match config::load(&d) {
            Ok(c) => c,
            Err(e) => {
                println!("{}: {e:#}", d.display());
                failed += 1;
                continue;
            }
        };
        println!("{} ({})", cfg.name, d.display());
        if auto {
            if let Err(e) = imgupdate::auto(runtime::detect()?, &d, &mut out) {
                println!("  error: {e:#}");
                failed += 1;
            }
            continue;
        }
        let offers = imgupdate::check(&d, &cfg, &mut out)?;
        for o in &offers {
            let more: Vec<String> = [
                ("patch", &o.patch),
                ("minor", &o.minor),
                ("major", &o.major),
            ]
            .iter()
            .filter_map(|(l, v)| v.as_ref().map(|v| format!("{l} {v}")))
            .collect();
            println!(
                "  {:<16} {:<12} {}{}",
                o.key,
                o.current,
                if more.is_empty() {
                    "up to date".to_string()
                } else {
                    more.join(", ")
                },
                o.failed
                    .as_ref()
                    .map(|f| format!("  (failed before: {f})"))
                    .unwrap_or_default()
            );
        }
        if apply {
            let changes = imgupdate::plan(&offers, level, false);
            if let Err(e) = imgupdate::apply(
                runtime::detect()?,
                &d,
                &changes,
                &imgupdate::Options {
                    backup: !no_backup,
                    auto: false,
                },
                &mut out,
            ) {
                println!("  error: {e:#}");
                failed += 1;
            }
        } else {
            let n = imgupdate::plan(&offers, level, false).len();
            if n > 0 {
                println!("  install: netbirdbuddy update --apply --level {level}");
            }
        }
    }
    if failed > 0 {
        bail!("{failed} peer(s) failed");
    }
    Ok(())
}

fn gate_cmd(dir: &Path, cmd: GateCmd) -> Result<()> {
    let cfg = config::load(dir)?;
    match cmd {
        GateCmd::Status { json } => {
            let st = gate::status(runtime::detect().ok(), dir, &cfg);
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
                return Ok(());
            }
            if !st.enabled {
                println!(
                    "gate: off{}",
                    if st.possible {
                        "  (netbirdbuddy gate on)"
                    } else {
                        "  (not for this profile)"
                    }
                );
                return Ok(());
            }
            println!("gate:          on, {}", st.url);
            println!("registration:  {}", st.registration);
            println!("passkeys:      {}", st.keys);
            println!("session:       {} h", st.session_hours);
            if !st.bypass.is_empty() {
                println!("without gate:  {}", st.bypass.join(", "));
            }
            if st.cert_missing_name {
                println!("certificate:   lacks *.{}: netbirdbuddy cert", cfg.fqdn());
            }
            match st.users {
                Some(u) if u.is_empty() => println!("users:         none yet"),
                Some(u) => {
                    println!("users:");
                    for x in u {
                        println!("  {:<24} {}", x.username, x.name);
                    }
                }
                None => println!("users:         unknown ({})", st.error),
            }
            Ok(())
        }
        GateCmd::On | GateCmd::Off => {
            let on = matches!(cmd, GateCmd::On);
            for n in gate::set_enabled(runtime::detect()?, dir, on)? {
                println!("{n}");
            }
            Ok(())
        }
        GateCmd::Registration { mode } => {
            let r: gate::Registration = mode.parse().map_err(anyhow::Error::msg)?;
            gate::set_registration(runtime::detect()?, dir, r)?;
            println!("registration: {r}");
            Ok(())
        }
        GateCmd::Keys { kind } => {
            let k: gate::Keys = kind.parse().map_err(anyhow::Error::msg)?;
            gate::set_keys(runtime::detect()?, dir, k)?;
            println!("new registrations: {k} passkeys (existing ones keep working)");
            Ok(())
        }
        GateCmd::Repair => {
            let cfg = config::load(dir)?;
            if !cfg.gate.on(cfg.profile) {
                bail!("the login layer is off");
            }
            gate::after_up(runtime::detect()?, dir, &cfg)?;
            println!("login layer set up: https://{}", gate::id_fqdn(&cfg));
            Ok(())
        }
        GateCmd::Users => {
            let api = gate::Api::new(runtime::detect()?, dir, &cfg)?;
            for u in api.users()? {
                println!("{:<24} {}", u.username, u.name);
            }
            Ok(())
        }
        GateCmd::Rm { username } => {
            gate::remove_user(runtime::detect()?, dir, &cfg, &username)?;
            println!("removed {username}; all gate sessions ended (the others pass again without a key prompt)");
            Ok(())
        }
        GateCmd::Invite { uses, hours } => {
            if cfg.gate.registration == gate::Registration::Closed {
                bail!("registration is closed: netbirdbuddy gate registration invite");
            }
            if !(1..=100).contains(&uses) || !(1..=720).contains(&hours) {
                bail!("--uses 1 to 100, --hours 1 to 720");
            }
            let api = gate::Api::new(runtime::detect()?, dir, &cfg)?;
            println!("{}", api.invite(uses, hours)?);
            Ok(())
        }
        GateCmd::Link { username, hours } => {
            if !(1..=168).contains(&hours) {
                bail!("--hours 1 to 168");
            }
            let api = gate::Api::new(runtime::detect()?, dir, &cfg)?;
            let u = api.find(&username)?;
            println!("{}", api.login_link(&u, hours)?);
            println!("(once: sign in, then add the new passkey under \"Passkeys\")");
            Ok(())
        }
    }
}

fn security_cmd(dir: &Path, cmd: SecurityCmd) -> Result<()> {
    let mut cfg = config::load(dir)?;
    let changed = match cmd {
        SecurityCmd::Show => false,
        SecurityCmd::Set { key, value } => {
            cfg.security.set(&key, &value)?;
            true
        }
        SecurityCmd::Reset => {
            let users = std::mem::take(&mut cfg.security.basic_auth);
            cfg.security = Default::default();
            if !users.is_empty() {
                println!(
                    "removed the extra login of: {}",
                    users
                        .iter()
                        .map(|u| u.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            true
        }
        SecurityCmd::User { cmd } => match cmd {
            UserCmd::List => {
                for u in &cfg.security.basic_auth {
                    println!("{}", u.name);
                }
                return Ok(());
            }
            UserCmd::Remove { name } => {
                let before = cfg.security.basic_auth.len();
                cfg.security.basic_auth.retain(|u| u.name != name);
                if before == cfg.security.basic_auth.len() {
                    bail!("no user {name:?}");
                }
                true
            }
            UserCmd::Add {
                name,
                password_stdin,
            } => {
                let pw = if password_stdin {
                    let mut s = String::new();
                    std::io::stdin().read_line(&mut s)?;
                    s.trim_end_matches(['\r', '\n']).to_string()
                } else {
                    let a = ui::secret(&format!("password for {name}"))?;
                    let b = ui::secret("again")?;
                    if a != b {
                        bail!("the passwords differ");
                    }
                    a
                };
                cfg.security.add_user(&name, &pw)?;
                true
            }
        },
    };
    if changed {
        config::save(dir, &cfg)?;
        project::write_route(dir, &cfg)?;
        println!("saved; the proxy takes it over at once (route file rewritten)\n");
    }
    for l in cfg.security.describe() {
        println!("{l}");
    }
    Ok(())
}

fn status(dir: &Path) -> Result<()> {
    let cfg = config::load(dir)?;
    println!(
        "peer       https://{}  ({}, {:?})",
        cfg.fqdn(),
        cfg.profile,
        cfg.client_mode()
    );
    println!("hub        {}", cfg.hub.management_url);
    println!(
        "service    {}:{} ({})",
        cfg.target.service, cfg.target.port, cfg.target.scheme
    );
    println!(
        "dns-01     {}{}",
        cfg.acme.provider,
        if cfg.acme.staging { " (staging)" } else { "" }
    );
    let key = envfile::get(
        &dir.join(STATE_DIR).join(overlay::NETBIRD_ENV),
        "NB_SETUP_KEY",
    )
    .unwrap_or_default();
    println!(
        "setup key  {}",
        if key.is_empty() {
            "MISSING (netbirdbuddy import <name>.json)"
        } else {
            "set"
        }
    );
    if let Some(c) = export::credentials_request(&cfg) {
        let hub = dir.join(STATE_DIR).join(handover::HUB_ENV);
        let have = |k: &str| envfile::get(&hub, k).is_some_and(|v| !v.is_empty());
        let mut parts = vec![];
        if c.ai_gateway {
            parts.push(if have("AI_GATEWAY_API_KEY") {
                "AI gateway key set"
            } else {
                "AI gateway key MISSING"
            });
        }
        if c.oidc.is_some() {
            parts.push(if have("OIDC_CLIENT_SECRET") {
                "OIDC client set"
            } else {
                "OIDC client MISSING"
            });
        }
        let missing = parts.iter().any(|p| p.ends_with("MISSING"));
        println!(
            "credentials {}{}",
            parts.join(", "),
            if missing {
                " (netbirdbuddy import <name>.json)"
            } else {
                ""
            }
        );
    }
    let (crt, _) = cert::cert_files(dir, &cfg);
    match std::fs::metadata(&crt).and_then(|m| m.modified()) {
        Ok(t) => {
            let days = t.elapsed().map(|d| d.as_secs() / 86400).unwrap_or(0);
            println!("cert       {} ({days} days old; renewed by `netbirdbuddy cert` when < 30 days left)", crt.display());
        }
        Err(_) => println!("cert       MISSING (netbirdbuddy cert)"),
    }
    println!(
        "overlay    {}",
        if dir.join(config::OVERLAY_FILE).is_file() {
            "present"
        } else {
            "MISSING (netbirdbuddy apply)"
        }
    );
    match runtime::detect() {
        Ok(rt) => println!("runtime    {}", rt.bin()),
        Err(e) => println!("runtime    {e:#}"),
    }
    Ok(())
}

fn ask(given: Option<String>, yes: bool, prompt: &str, default: Option<String>) -> Result<String> {
    match (given, yes, default) {
        (Some(v), _, _) => Ok(v),
        (None, true, Some(d)) => Ok(d),
        (None, true, None) => bail!("{prompt}: needed (no questions with --yes)"),
        (None, false, d) => ui::input(prompt, d),
    }
}

fn sanitize(s: &str) -> String {
    let out: String = s
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        "app".into()
    } else {
        out.chars().take(40).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_names() {
        assert_eq!(sanitize("My_App"), "my-app");
        assert_eq!(sanitize("__"), "app");
    }

    #[test]
    fn init_non_interactive() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("docker-compose.yml"),
            "services:\n  web:\n    image: nginx\n    ports: ['80:80']\n",
        )
        .unwrap();
        let a = InitArgs {
            management_url: Some("https://netbird.example.org/".into()),
            dns_domain: Some("nb.example.org".into()),
            acme_email: Some("a@example.org".into()),
            dns_provider: Some("cloudflare".into()),
            yes: true,
            ..Default::default()
        };
        let cfg = init(d.path(), &a, None).unwrap();
        assert_eq!(cfg.fqdn(), "web.nb.example.org");
        assert_eq!(cfg.target.port, 80);
        assert_eq!(cfg.hub.management_url, "https://netbird.example.org");
        project::apply(d.path(), &cfg).unwrap();
        assert!(
            d.path()
                .join(".netbirdbuddy/backup")
                .read_dir()
                .unwrap()
                .count()
                >= 1
        );
        // a second init without --force-like confirmation is refused
        assert!(init(d.path(), &a, None).is_err());
    }
}
