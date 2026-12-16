# netbirdbuddy

Turns an existing `docker compose` project into a [NetBird](https://netbird.io) peer of a hub,
without touching your compose file:

- **Overlay, not a rewrite.** netbirdbuddy writes `compose.netbird.yml` next to your compose file
  and adds it through `COMPOSE_FILE` in `.env`. Your `compose.yaml` stays as it is (a backup goes
  to `.netbirdbuddy/backup/` anyway). `netbirdbuddy restore` takes the overlay out again.
- **NetBird client + TLS proxy.** The overlay adds a NetBird client (`nb-<name>`) and a Traefik
  proxy in its network namespace. The service is reachable as `https://<host>.<netbird-domain>`
  inside NetBird only; its published ports are removed (`--keep-ports` keeps them).
- **DNS-01 certificate in a throwaway container.** `netbirdbuddy cert` runs
  [lego](https://go-acme.github.io/lego/) in a clean container (docker, or podman). The proxy only
  reads the finished certificate files and never sees DNS credentials.
- **Peer request for the hub admin.** A YAML file with everything the hub needs: host name,
  NetBird groups, access rules for the chosen profile, setup key parameters. No secrets.
- **Templates** for new projects: `netbirdbuddy new adsum`.
- **One static binary** for Linux (x86_64, aarch64, armv7), macOS and Windows, with self-update.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/tna76874/netbirdbuddy/main/install.sh | sh
```

Installs to `/usr/local/bin` as root, else `~/.local/bin`. The download is checked against the
release's `SHA256SUMS`. `NETBIRDBUDDY_VERSION=v0.1.0` pins a version,
`NETBIRDBUDDY_BIN_DIR=…` picks the directory.

## Quick start

```sh
cd my-compose-project
netbirdbuddy init                 # wizard: service, port, profile, hub, DNS provider
#   -> compose.netbird.yml, .netbirdbuddy/, <name>.peer-request.yml
# send <name>.peer-request.yml to the admin of the hub
#   hub admin: ./deploy <hub> peer <name>.peer-request.yml  -> handover file <name>.json
netbirdbuddy import <name>.json   # checks it fits, stores the key and credentials (0600)
#   (or only a key: netbirdbuddy setup-key <KEY>)
netbirdbuddy dns check            # is the zone ready for DNS-01?
netbirdbuddy cert                 # Let's Encrypt certificate via lego
netbirdbuddy up                   # docker compose up -d (with the overlay)
netbirdbuddy down                 # everything down: containers stopped and removed, data stays
```

Everything the wizard asks can be given as options (`netbirdbuddy init --help`); with `--yes`
nothing is asked. `NETBIRDBUDDY_MANAGEMENT_URL`, `NETBIRDBUDDY_DNS_DOMAIN` and
`NETBIRDBUDDY_ACME_EMAIL` preset the hub values.

## Profiles

| Profile | Who reaches it | NetBird client |
|---|---|---|
| `web` | the users of the hub | netstack (no privileges) |
| `internal` | peer groups the hub admin chooses | netstack |
| `ai-backend` | only the hub's AI gateway (agentgateway) | netstack |
| `ai-frontend` | the users; it reaches the AI gateway with an API key from the hub | kernel (`NET_ADMIN`, `/dev/net/tun`) |
| `backup` | only backup clients: the NetBird group `backup-clients`, single peers by name | netstack |

Every peer gets its own group `svc-<name>`. `ai-frontend` peers are also in
`agentgateway-clients`, which the hub allows towards the AI gateway. The application reaches the
gateway at `https://ai.<netbird-domain>:8443/v1` (a socat forwarder in the overlay; the alias
resolves to it inside the project).

`backup` peers are also in `backup-servers`. Peers named in `.netbirdbuddy/peer.yml`
(`backup_clients: [app, …]`) go into the request; the hub admin adds more with
`scripts/peer-import … --backup-client <peer>`, a host joins the group `backup-clients`.

## Files

| Path | What |
|---|---|
| `compose.netbird.yml` | the overlay (generated, do not edit) |
| `.netbirdbuddy/peer.yml` | the configuration; edit it, then `netbirdbuddy apply` |
| `.netbirdbuddy/netbird.env` | setup key (0600) |
| `.netbirdbuddy/acme.env` | DNS provider credentials for lego (0600) |
| `.netbirdbuddy/lego/` | ACME account and certificates (0700) |
| `.netbirdbuddy/traefik/` | the proxy route |
| `.netbirdbuddy/backup/` | backups of your compose file and `.env` |
| `<name>.peer-request.yml` | for the hub admin |

`.netbirdbuddy/.gitignore` keeps secrets and certificates out of git.

## Certificate (DNS-01)

The NetBird name (`wiki.nb.example.org`) has no public A record, so the certificate comes by
DNS-01: a TXT record `_acme-challenge.<host>` in the public zone of the NetBird domain.

- **Provider with an API** (`netbirdbuddy dns providers`): credentials go to
  `.netbirdbuddy/acme.env` (`netbirdbuddy dns credentials`). Give the token the least rights
  your provider allows (TXT records of that zone). Renewal runs unattended: the
  dashboard service (`netbirdbuddy service install`) renews once a day when less than 30 days
  are left (under Actions: "daily maintenance"). Without it: `netbirdbuddy -C /path/to/project
  cert` in a daily cron job or systemd timer. The proxy reloads by itself.
- **`manual`**: lego prints the TXT record, you create it and press Enter (or, in the dashboard,
  Certificate: the page shows the record and waits for you). Every renewal (about every 60
  days) needs a person again.

- **CNAME delegation**: the zone of the NetBird domain usually belongs to the hub. The hub admin
  sets once `_acme-challenge.<host> CNAME <name in your zone>` (it is in the peer request), and
  lego writes the TXT record in your zone (`init --acme-delegate …`, `acme.delegate` in
  `peer.yml`).

`netbirdbuddy dns check` follows the chain hop by hop: zone of every name, the answer of two
public resolvers and of every authoritative name server, DNSSEC, loops, typos in CNAME targets.
`--txt <value>` checks a TXT value during a manual challenge. Guide and error table:
[docs/dns-01.md](docs/dns-01.md).

`acme.staging: true` in `peer.yml` (or `init --staging`) uses Let's Encrypt staging for tests.

## Container runtime

lego and `netbirdbuddy up` use docker if installed, else podman.
`netbirdbuddy config runtime podman` makes podman the default for this user
(`~/.config/netbirdbuddy/config.yml`); `NETBIRDBUDDY_RUNTIME=docker|podman` overrides it for one
call.

## Credentials from the hub

`credentials:` in `.netbirdbuddy/peer.yml` asks the hub for secrets; `./deploy <hub> peer`
creates them and puts them into the handover file, `netbirdbuddy import <name>.json` stores them:

```yaml
credentials:
  ai_gateway: true                  # API key of the AI gateway (ai-frontend: always)
  oidc:                             # OIDC client in the hub's authentik (peer-<name>)
    name: My App
    redirect_paths: [/oauth/callback]   # below https://<fqdn>, at most 5
  env:                              # handover value -> .env key of the project
    ai_gateway_api_key: APP_OPENAI_KEY
    oidc_discovery_url: APP_OIDC_URL    # also: oidc_issuer, oidc_client_id, oidc_client_secret
```

All values also go to `.netbirdbuddy/hub.env` (0600, `AI_GATEWAY_URL`, `AI_GATEWAY_FQDN`,
`AI_GATEWAY_API_KEY`, `OIDC_*`). Changed `credentials:`: `netbirdbuddy export`, send the request
again. New secrets (hub: `--new-secrets`): import the new file, then `netbirdbuddy up`.
`netbirdbuddy status` shows what is still missing.

## Templates

```sh
netbirdbuddy templates
netbirdbuddy new adsum ./adsum
```

| Template | What |
|---|---|
| `adsum` | [adsum](https://github.com/tna76874/adsum) with PostgreSQL; login by OIDC at an external identity provider (asks issuer, client id, client secret, admins) |
| `openwebui` | [Open WebUI](https://github.com/open-webui/open-webui) chat for the hub's users (profile `ai-frontend`): models only from the hub's AI gateway, login only at the hub's authentik; API key and OIDC client come from the hub (asks button name, role of new accounts) |
| `ollama` | [Ollama](https://ollama.com) model server for the hub's AI gateway (profile `ai-backend`): asks the models, pulls them on start (`ollama-pull`), the hub registers them in the gateway |
| `restic-rest` | [restic REST server](https://github.com/restic/rest-server) (profile `backup`): one private repository per client (`create_user`), append-only by default, so a client cannot delete its own history |

### ollama as a model server of the AI gateway

`netbirdbuddy new ollama ./ollama` asks for the models (`--models "llama3.2:3b qwen2.5:1.5b"`
with `init` on other projects; `--backend-kind openai` for vLLM, llama.cpp or LocalAI). The peer
request carries `backend: {kind, models}`; `./deploy <hub> peer` adds each model to the
gateway (`https://<fqdn>/v1`), no moderator has to enter it. Ollama has no login: only the
gateway may reach the peer (NetBird policy), applications only reach the models through the
gateway with their API key. Model names must be unique across the hub's model servers. GPU:
uncomment the `deploy` block in `compose.yaml`.

### openwebui and the AI gateway

The peer runs the kernel NetBird client and joins `agentgateway-clients`, the group the hub
lets through to its AI gateway (`./deploy <hub> peer` sets it). Inside the project,
`ai.<NetBird domain>` resolves to the NetBird container; a small socat service forwards port
8443 through NetBird to the gateway's 443, so Open WebUI calls
`https://ai.<NetBird domain>:8443/v1` with a valid certificate. The gateway only takes API keys:
the hub creates one together with the OIDC client (redirect URI
`https://<fqdn>/oauth/oidc/callback`), `netbirdbuddy import <name>.json` writes both into `.env`
(`OPENWEBUI_OPENAI_API_KEY`, `OPENWEBUI_OIDC_*`); `docker compose up` refuses to start without
them. Settings come from the compose file
on every start (`ENABLE_PERSISTENT_CONFIG=false`); the first account to log in is the admin.
Check the path to the gateway:
`docker compose exec openwebui-egress-1 getent hosts ai.<NetBird domain>` must show a NetBird
address (100.x), not the container's own.

Template answers can come from `NETBIRDBUDDY_<KEY>` environment variables (e.g.
`NETBIRDBUDDY_OIDC_ISSUER` for adsum), which `--yes` needs.

## Security of the proxy

Every peer's Traefik has its own protection, set per project in `.netbirdbuddy/peer.yml`
(`security:`) or with the command (each change is checked before it is written):

```sh
netbirdbuddy security                          # show
netbirdbuddy security set ip-allow 100.64.0.0/10,192.168.1.0/24   # or off
netbirdbuddy security set rate-limit 50/100    # per second / burst, or off
netbirdbuddy security set in-flight 20         # parallel requests per client, or off
netbirdbuddy security set max-body 50          # MB, or off
netbirdbuddy security set headers on           # HSTS, nosniff, frame and referrer policy
netbirdbuddy security set tls-min 1.3          # 1.2 (default) or 1.3
netbirdbuddy security user add anna            # extra login (basic auth, bcrypt)
netbirdbuddy security reset                    # defaults: rate limit 100/s, headers, TLS 1.2
netbirdbuddy apply                             # write the route; Traefik reloads it
```

TLS is strict about names: a request whose name has no certificate is refused, there is no
fallback certificate.

## Login with a passkey (gate)

A second lock behind NetBird, independent of the hub: before anyone reaches the service, they
sign in with a passkey at the peer's own [Pocket ID](https://github.com/pocket-id/pocket-id).
No passwords are stored anywhere. On by default for the profiles `web`, `ai-frontend` and
`internal` (people use them); off for `ai-backend` and `backup` (programs call them).

```
browser ─NetBird─> Traefik ─forwardAuth─> oauth2-proxy (<name>-gate) ──> the service
                     └─ https://id.<fqdn> ─> Pocket ID (<name>-id), passkeys
```

- **Two existing programs** in the peer's network namespace, both listening on 127.0.0.1 only:
  Pocket ID (OpenID provider that only knows passkeys, SQLite in `.netbirdbuddy/data/gate`) and
  oauth2-proxy (Traefik asks it for every request). Its own paths are below `/.nbb-gate/`, so
  they never collide with the service.
- **Name and certificate**: Pocket ID needs its own host name. The peer registers
  `id.<hostname>` as an extra DNS label in NetBird (the hub's setup keys allow that), and the
  certificate gets `*.<fqdn>`, which uses the same TXT record `_acme-challenge.<fqdn>` (and the
  same CNAME delegation): nothing new for the hub. An existing peer runs `netbirdbuddy cert`
  once after switching the gate on (`manual`: two values for the same TXT record).
- **`id.<hostname>` does not resolve** (`DNS_PROBE_FINISHED_NXDOMAIN` on the login page):
  NetBird stores extra DNS labels only when a peer registers, never at a later login, so a peer
  registered before the gate lacks the name. Best fix on the hub: a DNS zone `<hostname>` with
  `*.<hostname>` CNAME `<hostname>` (NetBird >= 0.84 custom zones); the aeg hub makes it for
  every service peer (`netbird_service_peer_wildcard`, one run of its playbook), no change here.
  Hubs without it: the hub admin deletes the peer and makes a new handover file (aeg hub:
  `./deploy <hub> peer-rejoin <name>`), then here `netbirdbuddy rejoin <name>.json` (new
  identity, new NetBird address, same name).
- **Nobody is admin of Pocket ID**: its settings come from the environment only, the first-admin
  page and the API key are refused from outside (403). netbirdbuddy manages it with a static
  API key through the NetBird container (`gate-id.env`, 0600).

```sh
netbirdbuddy gate                          # state, registration, users
netbirdbuddy gate registration open        # open | invite | closed
netbirdbuddy gate invite [--uses 5 --hours 72]   # sign-up link (registration invite)
netbirdbuddy gate keys device              # device | any | security-key (new registrations)
netbirdbuddy gate users
netbirdbuddy gate rm anna                  # passkey lost, left: user and passkeys deleted,
                                           # every gate session ends at once
netbirdbuddy gate link anna                # one-time login link to add a new passkey instead
netbirdbuddy gate off | on
```

The dashboard has the same under **Access** on each service.

| `gate.keys` | the browser offers | unlocked by |
|---|---|---|
| `device` (default) | the passkey of the device or its account: Windows Hello, Touch ID / Face ID, Android, iCloud / Google password manager | fingerprint, face, device unlock |
| `any` | also a phone by QR code and security keys | depends |
| `security-key` | security keys only, not synced | the key's **PIN** |

A security key always asks for its PIN here: Pocket ID only creates discoverable credentials,
and for those Chrome makes the key require user verification (and has the user set a PIN if
there is none). Pocket ID has no setting against it; a login by name + tap without PIN (like the
hub's authentik) is not possible with it. Synced passkeys are accepted with `device` and `any`:
they are bound to `id.<fqdn>` like any passkey (no phishing), and NetBird with the hub's login
stays in front of them.

Settings in `.netbirdbuddy/peer.yml`:

```yaml
gate:
  enabled: true          # unset: by profile
  registration: open     # open | invite | closed
  keys: device           # device | any | security-key
  session_hours: 12      # gate cookie and Pocket ID session
  bypass: [/api/]        # paths the service protects itself (tokens, health checks)
  attestation: none      # security-key only: verified, l1, l2, l3 (FIDO metadata)
```

Removing a user also renews the gate's cookie secret: everyone is signed out of the gate once
and gets back in without a prompt while their Pocket ID session lasts. Apps with their own
login (OIDC at the hub) keep it: the gate comes first.

## Staying connected

The overlay has three services per peer besides the proxy:

| Service | What |
|---|---|
| `<name>-ns` | owns the network namespace (a pause container). NetBird, proxy and egress join it, so a restart of NetBird does not leave them in a dead namespace |
| `nb-<name>` | the NetBird client, with a health check (`netbird status --check ready`) |
| `<name>-watch` | watchdog in the NetBird image: when the hub is back after an outage, it reconnects at once (`netbird down`/`up`) instead of waiting for NetBird's back-off; after 90 s without success it restarts the client |

Settings in `.netbirdbuddy/peer.yml` (`watch: {enabled, interval_s, reconnect_after_s,
restart_after_s}`). Measured against a test hub: after a 2-minute outage the peers talk again
about one minute after the hub is back (without the watch: several minutes).

## All peers of this machine

`init`, `new`, `up` and `apply` note the project in `~/.config/netbirdbuddy/registry.yml`.

```sh
netbirdbuddy ls                       # every peer: state, address, connection
netbirdbuddy ctl status app           # start, stop, restart, reconnect, status, logs
netbirdbuddy ctl restart --all
netbirdbuddy register / unregister <name>
```

## Dashboard

```sh
netbirdbuddy dashboard                # http://127.0.0.1:7979
```

A small page for all registered peers: state, start, stop, restart, reconnect, logs, back up,
snapshots and restore (restore asks for the peer's name). It listens only on 127.0.0.1. To
reach it from elsewhere, in `~/.config/netbirdbuddy/config.yml`:

```yaml
dashboard:
  bind: 0.0.0.0:7979
  allow_remote: true                 # then a token is needed: ~/.config/netbirdbuddy/dashboard.token,
                                     # log in once with http://<host>:7979/login?token=<token>
  allowed_networks: [100.64.0.0/10]  # e.g. only from NetBird
  public_host: box.nb.example.org:7979   # the name in the address bar
```

Per peer, two guided pages:

- **Certificate**: a wizard in five steps. Status (valid until, missing names such as
  `*.<fqdn>` for the login layer), DNS provider, access data (stored only in
  `.netbirdbuddy/acme.env`, 0600, never shown again), DNS check (the same as
  `netbirdbuddy dns check`, with "take over" for a CNAME found in DNS), then the certificate.
  With provider `manual` the page shows each TXT record (name and value to copy), checks
  whether it is visible, and goes on when you confirm; Cancel stops lego and changes nothing.
- **Settings**: a form for what can safely change (login layer, request log, CrowdSec,
  updates, protection, auto-reconnect, certificate). "Check changes" shows every changed
  value, which containers start, stop or restart, and what to do afterwards (e.g. a new
  certificate); only then "Apply" (save, `apply`, `up -d`). Invalid values never reach
  `peer.yml`. Name, address, kind, hub and target stay fixed: the hub knows the peer by them.

Other protection: the Host header is checked (DNS rebinding), every change needs the session's
CSRF token, the page loads no script from elsewhere (CSP).

As a service started at boot:

```sh
netbirdbuddy service install          # user service (linger on)
sudo netbirdbuddy service install --system   # a device that only runs these peers:
                                             # system service, runs as you, after docker
netbirdbuddy service status | uninstall [--system]
```

The peers need no service: compose restarts them (`restart: unless-stopped`).

## All data in the folder, archive a peer

Everything of a peer lives in its project folder. netbirdbuddy's own data is bind-mounted from
`.netbirdbuddy/data/` (git-ignored): `netbird` (the peer's identity), `gate` (Pocket ID's users
and passkeys), `logs` (request log), `crowdsec-*`; the templates keep the app's data in folders
next to `compose.yaml` (`./data`, `./postgres`, ...). No named volumes.

The generated NetBird overlay adds SELinux relabel options to its bind mounts (`:Z` for private
paths and `:z` for paths shared by services). Podman applies those labels when containers are
created; `netbirdbuddy apply` regenerates the overlay and `netbirdbuddy up` recreates changed
containers.

Peers of an older netbirdbuddy had named volumes (`<name>-netbird`, `<name>-gate`, ...). The next
`apply` or start copies each into its folder once, owners kept (the NetBird identity must not get
lost: the one-off setup key is used up), and names the old volumes that can then be removed
(`podman volume rm …`). Folders of containers that do not run as root (Pocket ID: 65532) get
that owner. Both run in a helper container (`debian:trixie-slim`, no network), no sudo.

```sh
netbirdbuddy archive                       # ../<name>-<time>.nbb.tar.gz, next to the folder
netbirdbuddy archive --out /media/usb/adsum.nbb.tar.gz
netbirdbuddy unarchive adsum-….nbb.tar.gz --to ~/peers   # -> ~/peers/<name>
```

One file with the whole folder, numeric owners, modes and ACLs (GNU tar; zip keeps neither owners
nor ACLs). Named volumes an app's own `compose.yaml` still uses go in too. The peer is stopped
meanwhile and started again (`--live`: not, databases may then be caught mid-write). tar runs in
the helper container: it reads files of container users without sudo (rootless podman in its user
namespace, docker as root). Unpack with the same runtime the archive was made with.

`unarchive` never writes over an existing folder or volume and refuses archives with absolute
paths, `..` or more than one peer. The archive holds the peer's secrets (mode 0600). After moving:
`netbirdbuddy apply` and `up` on the new machine – the same peer must never run on two machines at
once.

## Backups

restic, run in a container (`restic/restic`). The default is a local repository
(`~/.local/share/netbirdbuddy/restic`, password in `~/.config/netbirdbuddy/restic/local.pass`,
created on first use: keep a copy of it elsewhere).

```sh
netbirdbuddy backup run app           # stops the project's services (NetBird stays up), backs up
                                      # project directory + named volumes, starts them again
netbirdbuddy backup run --all --live  # without stopping
netbirdbuddy backup snapshots app [--repo nas]
netbirdbuddy backup restore app [--snapshot <id>] [--repo nas]   # replaces the data, asks first
netbirdbuddy backup forget [--repo nas] [--prune]   # keep 7 daily, 4 weekly, 6 monthly
```

More repositories, as many as needed (any restic URL):

```sh
netbirdbuddy backup repo add nas rest:https://backup.nb.example.org/app/ \
  --env-file ~/nas.env \
  --via app \
  --cacert ~/nas-ca.pem \
  --default
netbirdbuddy backup repo init nas
netbirdbuddy backup repo list
```

`--env-file`: RESTIC_REST_USERNAME/PASSWORD, AWS_* and so on. `--via app`: restic runs in the
network of the registered kernel peer `app` and so reaches a repository inside NetBird (a backup
peer of the hub, e.g. the template `restic-rest`). `--cacert`: a server with its own CA.
`--default`: a plain `backup run` also writes there (the local repository stays a target).
Backups include the peer's NetBird state (its key): restic encrypts every repository.

## The request log and CrowdSec

Every peer logs who asks for what. CrowdSec, which bans addresses that attack the service,
is off by default and can be switched on per peer. Both run inside the peer and send
nothing outside it.

```
device ─NetBird─> Traefik ─> CrowdSec bouncer ─> limits ─> gate ─> the service
                     │            ▲ bans (local copy, refreshed every 15 s)
                     ▼            │
        access.log (JSON) ──> <name>-crowdsec (collection crowdsecurity/traefik)
                                  │
                     <name>-crowdsec-ui ── http://127.0.0.1:<ui_port> (this machine only)
```

- **Request log**: Traefik writes every request as one JSON line to
  `/var/log/netbirdbuddy/access.log`, on the host `.netbirdbuddy/data/logs/`. It records time, address,
  method, path, status, duration, user agent and referer, but no cookies and no
  authorization headers. Lines are written in batches of 64.
- **Devices**: the request log only has the NetBird address. Next to it, the watch service
  writes `devices.log`: which device had which address, and where it connected from.
  With a direct connection (P2P) that is its public address:port; otherwise it is the relay
  it uses. Only changes are written:
  `2026-12-13T10:00:00Z seen 100.92.0.5 anna-laptop.nb.example.org P2P 203.0.113.7:41641`.
  The hub never sees the traffic (P2P or relayed, encrypted), so there is nothing to
  forward. Behind a relay, only the hub knows the device's public address.
- **Rotation** works like logrotate: rename the file, Traefik reopens its log (USR1), gzip.
  It runs daily, or earlier above `logging.max_mb`, and deletes files after
  `logging.keep_days`. The dashboard service checks every hour. Without it, a timer runs
  `netbirdbuddy access --rotate --all`.
- **Exploring**: in the dashboard, **Requests** on each service. Filter the current log or
  an archived day by device or address, answer (2xx … 5xx, 401, 404, blocked), method and
  path. A click on a request shows all of it, including where the device connected from.
  The device list shows which device had which address and since when. On the command
  line, `netbirdbuddy access` gives a summary.
- **CrowdSec** (off by default): only devices inside NetBird reach a peer. Bots from the
  internet and the community block list therefore do not matter here, and the passkey
  login cannot be brute-forced. CrowdSec is worth it for services many devices use: an
  infected or misused device that scans or probes is banned for that service. To lock a
  device out of everything, disable it at the hub instead.
  `<name>-crowdsec` reads the request log with the collections
  `crowdsecurity/traefik` and `crowdsecurity/http-cve` (scanners, brute force, probes for
  known vulnerabilities). It bans an address for `crowdsec.ban_hours`. The online API is
  off: nothing leaves the peer, and the community block list would not know NetBird
  addresses anyway. Traefik's bouncer plugin
  ([crowdsec-bouncer-traefik-plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin),
  pinned in `images.crowdsec_bouncer`) runs first on every router, also the gate's. A banned
  address gets 403 and nothing else. Traefik loads the plugin from plugins.traefik.io when
  it starts.
- **Kernel client**: in netstack mode NetBird hands every connection to Traefik from
  127.0.0.1. The request log would then show 127.0.0.1 instead of the device,
  `security.rate_limit` / `in_flight` would count all clients together, and a ban would
  lock out everyone. While the request log (default) or CrowdSec is on, the peer therefore
  runs NetBird as kernel client (`NET_ADMIN`, `/dev/net/tun`), so Traefik sees each
  device's own address. A machine without `/dev/net/tun` sets `logging.access: false` and
  keeps netstack, without a request log.
- **Web UI**: [crowdsec-web-ui](https://github.com/TheDuffman85/crowdsec-web-ui) shows
  alerts, decisions and metrics. It is published only on `127.0.0.1:<ui_port>` of this
  machine (a port from 39100, chosen once and kept in `peer.yml`). netbirdbuddy creates its
  admin; the password is in `.netbirdbuddy/crowdsec/ui-admin.pass`.

```sh
netbirdbuddy crowdsec on              # switch on (default off)
netbirdbuddy crowdsec                 # on/off, web UI, who is banned (with device)
netbirdbuddy crowdsec ui              # address, user, password of the web UI
netbirdbuddy crowdsec unban 100.92.0.9
netbirdbuddy crowdsec ban 100.92.0.9 --hours 24
netbirdbuddy crowdsec ban-hours 12
netbirdbuddy crowdsec off | on
netbirdbuddy access                   # last 5000 requests: status, devices, errors, 404s
netbirdbuddy access --rotate [--force] [--all]
```

In the dashboard, **Security** on each service has the switch, the button that opens
CrowdSec, the bans with an unban button, the ban duration, the requests per device and the
log size. **Requests** explores the log.

```yaml
logging:
  access: true      # needs the kernel client; needed by CrowdSec
  keep_days: 14
  max_mb: 100
crowdsec:
  enabled: false    # default; on switches NetBird to the kernel client
  ban_hours: 4
  ui_port: 39100    # chosen by netbirdbuddy apply
```

## Updates of the peer's containers

`netbirdbuddy update` keeps what netbirdbuddy adds up to date: NetBird client, Traefik, the gate
(Pocket ID, oauth2-proxy), the namespace holder, socat and lego. The project's own services are
not touched.

```sh
netbirdbuddy update                        # what is available (patch / minor / major)
netbirdbuddy update --apply                # install fixes (patch)
netbirdbuddy update --apply --level minor  # also new features
netbirdbuddy update --all                  # every peer of this machine
netbirdbuddy update --auto                 # the automatic run (for a timer)
```

Each install: functional test (containers, NetBird connected, Pocket ID answers) → backup with
restic to the default repositories (no backup, no update; `--no-backup` skips it) → new image in
`peer.yml` → pull (a missing image stops here, nothing is down) → the changed services restart →
functional test. If it fails, the previous images come back, and the automatic run does not try
that version again. Versions come straight from the registries (tags), only the same form
(`v3.7.19` → `v3.7.22`); NetBird only with its `-rootless` image.

```yaml
updates:
  mode: auto        # auto (default) | notify | off
  level: patch      # how far the automatic run goes
  backup: true
```

The dashboard service runs the automatic updates once a day (15 minutes after its start, then
every 24 hours) and shows them under **Updates** on each service. Without the service, a timer
can run `netbirdbuddy update --auto`.

## Updates of netbirdbuddy

netbirdbuddy checks for a new release once a day and says so.
`netbirdbuddy self-update` installs it (checked against `SHA256SUMS`, the binary is replaced
atomically). `NETBIRDBUDDY_AUTO_UPDATE=1` installs updates right away,
`NETBIRDBUDDY_NO_UPDATE_CHECK=1` turns the check off.

## Build

Only docker or podman is needed on the host:

```sh
make dashboard   # the dashboard page (Vite + TypeScript, dashboard/) in a Node container
make test        # fmt, clippy, unit tests
make build       # static binary for this machine -> dist/netbirdbuddy
make dist        # every release target + SHA256SUMS -> dist/
CONTAINER=podman make build
```

The page is embedded into the binary: `test`, `build` and `dist` build it first. A plain
`cargo build` needs `make dashboard` once. While working on the page:
`make dashboard-dev` (Vite on http://127.0.0.1:5173, the API from a running
`netbirdbuddy dashboard`).

## Releases

```sh
make version                 # version, latest tag, what is not pushed yet
make release                 # tag the version in Cargo.toml as it is (first release)
make release BUMP=patch      # or minor / major: bump, test, commit, tag
make release VERSION=1.4.0   # exact version
make push                    # push main + the release tag
make release BUMP=patch PUSH=1   # all in one
```

`make release` refuses unless you are on `main` with a clean tree and not behind `origin`, the
version is valid and newer than the latest tag, and `make test` passes (a failure restores
`Cargo.toml`/`Cargo.lock`). It asks before it commits, tags and pushes (`YES=1` answers yes).
The pushed tag `vX.Y.Z` makes `.github/workflows/release.yml` build and publish the binaries with
`SHA256SUMS`; `install.sh` and `netbirdbuddy self-update` pick up the newest release.

## Status

Early. Unit tests, plus end to end against the integration test hub of
[aeg-authentik-adsum](../aeg-authentik-adsum) (podman, docker compose v5): peer request, hub
import, kernel and netstack peers, backup ACLs, the watch after a hub outage, a NetBird restart,
backup and restore locally and over NetBird to `restic-rest` (append-only), the dashboard and the
system service. Not yet tested: lego with a real DNS provider, docker (instead of podman) as the
runtime.

## License

MIT
