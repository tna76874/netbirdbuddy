# Dashboard screenshots

Taken with a headless browser against a test peer `wiki` (test data: no containers running,
CrowdSec not reachable, the request log filled with sample entries). Paths such as
`/tmp/claude-…/gt/proj` are those of the test setup.

| Picture | What it shows |
|---|---|
| [01-overview](01-overview.png) | the peer card with all buttons |
| [02-cert-1-status](02-cert-1-status.png) | Certificate, step 1: validity, names, provider |
| [03-cert-2-provider](03-cert-2-provider.png) | step 2: who writes the TXT record |
| [04-cert-4-dnscheck](04-cert-4-dnscheck.png) | step 4: DNS check (step 3, access data, skipped for `manual`) |
| [05-settings-form](05-settings-form.png) | Settings: the fixed facts and the first sections |
| [06-settings-invalid](06-settings-invalid.png) | an invalid value is refused before anything is saved |
| [07-settings-preview](07-settings-preview.png) | "Check changes": what changes, which containers restart |
| [08-settings-applied](08-settings-applied.png) | after Apply: the job under Actions |
| [09-requests](09-requests.png) | Requests: the request log with filters |
| [10-requests-detail](10-requests-detail.png) | one request: device, public address (P2P or relay), answer |
| [11-security](11-security.png) | Security: CrowdSec web UI, bans, requests per device, log rotation |
| [12-updates](12-updates.png) | Updates of NetBird, Traefik, Pocket ID, CrowdSec, lego |
| [13-access](13-access.png) | Access: registration, passkey kind, users (login link, remove) |
| [14-jobs](14-jobs.png) | the list of actions |

Renew them: start a dashboard with a test peer on `127.0.0.1:17979`, then

```sh
npm i playwright && npx playwright install chromium-headless-shell
node docs/screenshots/ui-test.mjs docs/screenshots
```

The script clicks through every dialog, prints what it checked (Apply locked until the
preview, invalid values refused, …) and lists console errors and failed requests at the end.
It changes `logging.keep_days` of the test peer (Settings → Apply): run it only against a
test peer.
