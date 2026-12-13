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
  your provider allows (TXT records of that zone). Renewal runs unattended: put
  `netbirdbuddy -C /path/to/project cert` into a daily cron job or systemd timer; lego renews
  when less than 30 days are left and the proxy reloads by itself.
- **`manual`**: lego prints the TXT record, you create it and press Enter. Every renewal (about
  every 60 days) needs a person again.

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

## Updates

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
