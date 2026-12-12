# DNS-01 certificates and CNAME delegation

The peer's name (`wiki.nb.example.org`) only resolves inside NetBird, so Let's Encrypt cannot
reach it over HTTP. The certificate comes by **DNS-01**: Let's Encrypt looks up the TXT record

```
_acme-challenge.wiki.nb.example.org
```

in the public DNS, and lego (`netbirdbuddy cert`) creates it through the API of your DNS provider.

## Who writes the zone?

The zone of the NetBird domain (`nb.example.org`, or its parent `example.org`) usually belongs
to the **hub**, not to you. Two ways:

| Way | When | Setup |
|---|---|---|
| **direct** | you may write the hub's zone (or you are the hub admin) | `--dns-provider` = the provider of that zone, its API token in `.netbirdbuddy/acme.env` |
| **CNAME delegation** | the zone is not yours | the hub admin creates **one** CNAME; lego writes the TXT record in a zone of yours |

## CNAME delegation step by step

1. **Pick a name in a zone you control** (whose provider has an API, or `manual`), for example

   ```
   wiki.acme.my-school.net
   ```

   The name does not need to exist. lego creates a TXT record there during each challenge and
   removes it afterwards.

2. **Tell netbirdbuddy** (wizard question, or):

   ```sh
   netbirdbuddy init --acme-delegate wiki.acme.my-school.net --dns-provider <provider of my-school.net>
   ```

   or in `.netbirdbuddy/peer.yml`:

   ```yaml
   acme:
     provider: hetzner          # the provider of my-school.net
     delegate: wiki.acme.my-school.net
   ```

   then `netbirdbuddy apply`. The API token in `.netbirdbuddy/acme.env` is the one for
   **my-school.net**: limit it to that zone (or to TXT records) if your provider allows.

3. **Send the peer request** (`netbirdbuddy export`). It contains the record for the hub admin:

   ```yaml
   certificate:
     delegate: wiki.acme.my-school.net
     public_records:
     - _acme-challenge.wiki.nb.example.org. 300 IN CNAME wiki.acme.my-school.net.
   ```

   The hub admin creates exactly this CNAME in the hub's public zone. It never changes again,
   renewals need nothing from the hub.

4. **Check the chain** before the first certificate:

   ```sh
   netbirdbuddy dns check
   ```

   If the CNAME already exists but `acme.delegate` is missing or different in `peer.yml`,
   `dns check` offers to take the target over (and rewrites the peer request);
   `dns check --fix` does it without asking.

5. `netbirdbuddy cert`. lego follows the CNAME and writes the TXT record at
   `wiki.acme.my-school.net`.

Why this is safe for the hub: the CNAME only lets you answer the challenge for this one name.
It gives you no other record of the hub's zone.

## What `dns check` shows

```
ok   NetBird domain nb.example.org: public zone example.org (name servers ns1.hoster.de, ns2.hoster.de)
ok   start: _acme-challenge.wiki.nb.example.org  [zone example.org]  CNAME -> wiki.acme.my-school.net
ok           ns1.hoster.de (192.0.2.1): CNAME wiki.acme.my-school.net
ok           ns2.hoster.de (192.0.2.2): CNAME wiki.acme.my-school.net
ok   hop 1: wiki.acme.my-school.net  [zone my-school.net]  does not exist (fine: lego creates the TXT record here during the challenge)
ok           hydrogen.ns.hetzner.com (…): NXDOMAIN, no TXT record
ok   delegation as configured: _acme-challenge.wiki.nb.example.org -> wiki.acme.my-school.net
info lego writes the TXT record at wiki.acme.my-school.net: the credentials of hetzner must be for zone my-school.net
ok   wiki.nb.example.org: no public A record (fine, it resolves inside NetBird)
```

For every name of the chain (start, hop 1, hop 2, …) it shows:

- the **zone** the name belongs to (SOA lookup), so you see which provider is responsible,
- what **two public resolvers** (Cloudflare, Google; DNS over HTTPS) see, and whether they agree.
  They are asked by IP address (1.1.1.1, 8.8.8.8), never through the local resolver: on a machine
  with the NetBird client (or another VPN) that one answers the internal view. If HTTPS does not
  get through, the same resolvers are asked on port 53.
- what **every authoritative name server** of that zone answers right now (port 53; skipped
  with `--no-authoritative` or when port 53 is blocked, shown as `info … no answer`).

`ok` is fine, `info` is a note, `WARN` may work but deserves a look, `FAIL` will break the
certificate. The command exits with an error when something is `FAIL`.

During a `manual` challenge, check from a second terminal whether the value lego showed is
visible yet:

```sh
netbirdbuddy dns check --txt "<value lego printed>"
```

## Errors and what they mean

| Message | Cause | Fix |
|---|---|---|
| `acme.delegate is X, but _acme-challenge… has no CNAME` | the hub admin has not set the CNAME yet, or in the wrong zone | send the peer request again; the record is under `public_records` |
| `the chain ends at Y` (not X) | the CNAME points somewhere else (typo, old target) | fix the CNAME, or `acme.delegate` in `peer.yml` |
| `only the top-level zone net answers` at a hop | the target domain is not registered or not delegated (typo in the CNAME target) | check the spelling of the CNAME target |
| `<ns>: CNAME …, the resolvers see …` | a name server has a different version: change not yet everywhere, or a secondary is stuck | wait one TTL; if it stays, the zone transfer of that name server is broken |
| `not authoritative (lame delegation)` / `REFUSED` | the zone lists a name server that does not serve the zone | fix the NS records at the registrar / parent zone |
| `referral to … (zone …)` | the name is in a delegated sub-zone (e.g. `acme.my-school.net` has its own NS) | the provider of **that** sub-zone must be the one in `acme.provider` |
| `SERVFAIL, but an answer with DNSSEC checking disabled` | DNSSEC broken somewhere in the chain (DS without DNSKEY, expired signatures); the hop is marked `DNSSEC validation fails in zone …` | fix DNSSEC at that zone (or remove its DS record at the registrar). Let's Encrypt validates DNSSEC and fails otherwise |
| `the resolvers disagree` | caching after a recent change, or name servers with different data | wait one TTL and check again |
| `CNAME loop` | two CNAMEs point at each other | fix the CNAMEs |
| `nb.example.org itself is a CNAME` | the whole NetBird domain was CNAMEd elsewhere; a CNAME covers only that one name, not the names below it | remove that CNAME; delegate `_acme-challenge.<host>` instead (or delegate the sub-zone with NS records) |
| `DNAME A -> B` (info) | a DNAME rewrites a whole subtree; works for DNS-01 | nothing, just to know where the chain goes |
| `does not see the TXT value` (`--txt`) | record not created yet, wrong name, or still cached as missing (negative TTL of the SOA) | create it at the name shown at the last hop; wait for the TTL |
| `netbirdbuddy cert` stops after `dns01: preparing to solve the challenge`, no `Found CNAME entry`, no TXT value | lego cannot reach its DNS resolvers (port 53; `dns check` itself uses HTTPS and does not notice) | `netbirdbuddy cert` now tries `acme.resolvers` and other public resolvers first (UDP, then TCP) and only starts lego with ones that answer; `dns check` shows it in the line `lego can ask …`. If none answers (a network that blocks port 53 to public resolvers), `cert` runs a local DNS forwarder on 127.0.0.1 that relays lego's queries over HTTPS to 1.1.1.1/8.8.8.8 (`lego: port 53 blocked here, cert relays its DNS over HTTPS`). `cert --debug` shows every query of lego |

## Renewal

With an API provider, renewal runs unattended (`netbirdbuddy -C <project> cert` daily from
cron or a systemd timer; lego renews below 30 days). The CNAME stays as it is. With `manual`,
every renewal needs a person; `dns check --txt` helps each time.
