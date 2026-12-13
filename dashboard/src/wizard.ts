// The certificate wizard (DNS-01, step by step) and the settings form (preview, then apply).
import { api, type CertState, type DnsReport, type Job, type Preview, type Settings, type SettingsView, type TxtRecord } from "./api";
import { clear, dialog, h, toast } from "./dom";

type Peer = { name: string };

function btn(label: string, onclick: () => void, kind = "", disabled = false, title?: string): HTMLButtonElement {
  return h("button", { type: "button", class: kind, disabled, title, onclick }, label);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** waits until the job is done; true when it went well */
async function waitJob(id: number, onlog?: (j: Job) => void): Promise<boolean> {
  for (;;) {
    const j = (await api.jobs()).find((x) => x.id === id);
    if (j && onlog) onlog(j);
    if (!j || j.state !== "running") return j?.state === "ok";
    await sleep(1500);
  }
}

function copyButton(text: string): HTMLButtonElement {
  return btn("Copy", () => {
    void navigator.clipboard?.writeText(text).then(
      () => toast("copied"),
      () => toast("copy did not work: select the text by hand", "error"),
    );
  }, "ghost small");
}

function findings(r: DnsReport): HTMLElement {
  return h(
    "ul",
    { class: "findings" },
    ...r.findings.map((f) => h("li", { class: `f-${f.level}` }, h("span", { class: "badge" }, f.level.toUpperCase()), " ", f.text)),
  );
}

// ---------------------------------------------------------------------------------------
// certificate wizard
// ---------------------------------------------------------------------------------------

const STEPS = ["Status", "DNS provider", "Access data", "DNS check", "Certificate"];

export async function certDialog(p: Peer, onchange: () => void): Promise<void> {
  const steps = h("ol", { class: "steps" });
  const body = h("div", { class: "form" }, "loading …");
  const d = dialog(`Certificate of ${p.name}`, h("div", {}, steps, body));
  d.classList.add("wide");
  let st: CertState;
  let manual = false;
  let view: SettingsView;
  let polling = false;
  d.addEventListener("close", () => (polling = false));

  const reload = async () => {
    [st, view] = await Promise.all([api.cert(p.name), api.settings(p.name)]);
    manual = st.manual;
  };
  // provider manual has no access data: that step is shown as skipped
  const mark = (i: number) =>
    clear(
      steps,
      ...STEPS.map((s, k) =>
        h("li", { class: k === 2 && manual ? "skipped" : k === i ? "now" : k < i ? "done" : "", title: k === 2 && manual ? "not needed: the TXT record is set by hand" : undefined }, s),
      ),
    );
  const fail = (e: unknown) => clear(body, h("p", { class: "error" }, (e as Error).message), btn("Start over", () => void step0(), "ghost"));

  // 1: what is there
  const step0 = async () => {
    mark(0);
    try {
      await reload();
    } catch (e) {
      return fail(e);
    }
    const i = st.info;
    // a job of this peer that still waits for a TXT record: straight to the last step
    if (st.wait) return step4(true);
    const state = !i.exists
      ? h("p", { class: "warn" }, "There is no certificate yet: the service is not reachable over HTTPS.")
      : i.missing_names
        ? h("p", { class: "warn" }, `The certificate lacks a name the peer now needs (${i.names.join(", ")}). Get a new one.`)
        : i.days_left >= 0 && i.days_left < 30
          ? h("p", { class: "warn" }, `Valid for ${i.days_left} more days: time to renew.`)
          : h("p", { class: "ok" }, i.days_left >= 0 ? `Valid until ${new Date(i.not_after).toLocaleDateString()} (${i.days_left} days).` : "A certificate is there.");
    clear(
      body,
      state,
      h("dl", {}, h("dt", {}, "Names"), h("dd", { class: "mono" }, i.names.join(", ")), h("dt", {}, "DNS provider"), h("dd", {}, st.manual ? "by hand (TXT record)" : st.provider_title || st.provider)),
      i.staging ? h("p", { class: "warn" }, "Test mode (Let's Encrypt staging): browsers do not trust this certificate. Switch it off under Settings → Certificate.") : null,
      h("p", { class: "hint" }, "The wizard leads through every step. Nothing changes until you start it in the last step."),
      h("div", { class: "actions" }, btn("Next", () => void step1(), "primary")),
    );
  };

  // 2: the provider (who writes the TXT record)
  const step1 = async () => {
    mark(1);
    const sel = h("select", {}, ...view.providers.map((pr) => h("option", { value: pr.name, selected: pr.name === st.provider }, `${pr.name} – ${pr.title}`)));
    clear(
      body,
      h("p", {}, `Let's Encrypt checks that you control ${st.fqdn}: a short-lived TXT record _acme-challenge.${st.fqdn} proves it. Who writes it?`),
      h("label", {}, "DNS provider", sel),
      h("p", { class: "hint" }, "With an API (Cloudflare, Hetzner …) everything runs by itself, also the renewal every 60 days. \"By hand\" means you create the record at your provider each time."),
      st.delegate ? h("p", { class: "hint" }, `The record is delegated by CNAME to ${st.delegate}: the provider writes there.`) : null,
      h(
        "div",
        { class: "actions" },
        btn("Back", () => void step0(), "ghost"),
        btn("Next", async () => {
          if (sel.value !== st.provider) {
            const s: Settings = structuredClone(view.settings);
            s.acme.provider = sel.value;
            try {
              const pv = await api.previewSettings(p.name, s);
              if (pv.error) throw new Error(pv.error);
              const { job } = await api.applySettings(p.name, s);
              clear(body, h("p", {}, "saving the provider …"));
              if (!(await waitJob(job))) throw new Error("saving failed: see Actions");
              await reload();
              onchange();
            } catch (e) {
              return fail(e);
            }
          }
          void (st.manual ? step3() : step2());
        }, "primary"),
      ),
    );
  };

  // 3: credentials for the provider API (stored 0600 on this machine, never shown again)
  const step2 = async () => {
    mark(2);
    const inputs = st.credentials.map((c) => ({
      c,
      el: h("input", {
        type: c.secret ? "password" : "text",
        autocomplete: "off",
        placeholder: c.set ? "stored – leave empty to keep" : "required",
      }),
    }));
    const save = async () => {
      const values: Record<string, string> = {};
      for (const { c, el } of inputs) values[c.key] = el.value;
      const missing = inputs.filter(({ c, el }) => !c.set && !el.value.trim()).map(({ c }) => c.key);
      if (missing.length) return toast(`missing: ${missing.join(", ")}`, "error");
      try {
        await api.dnsCredentials(p.name, values);
        await reload();
        void step3();
      } catch (e) {
        toast((e as Error).message, "error");
      }
    };
    clear(
      body,
      h("p", {}, `The access data of ${st.provider_title || st.provider}. Give the token only the right to change DNS records of the zone (TXT), nothing else.`),
      ...inputs.map(({ c, el }) => h("label", {}, c.key, el)),
      st.credentials.length === 0 ? h("p", { class: "warn" }, `${st.provider} is not in the list: the variables come from the lego documentation (netbirdbuddy dns credentials on the machine).`) : null,
      h("p", { class: "hint" }, "Stored only on this machine (.netbirdbuddy/acme.env, readable only by you); the page never shows them again."),
      h("div", { class: "actions" }, btn("Back", () => void step1(), "ghost"), btn("Save and go on", () => void save(), "primary")),
    );
  };

  // 4: does DNS look right (CNAME delegation, zone, name servers)?
  const step3 = async () => {
    mark(3);
    clear(body, h("p", {}, "checking DNS (a few seconds) …"));
    let r: DnsReport;
    try {
      r = await api.dnsCheck(p.name);
    } catch (e) {
      return fail(e);
    }
    clear(
      body,
      r.ok ? h("p", { class: "ok" }, "DNS is ready.") : h("p", { class: "error" }, "Something is not right yet: see the red lines. Without a fix the certificate fails."),
      findings(r),
      r.suggest_delegate
        ? h(
            "p",
            { class: "warn" },
            `In DNS, _acme-challenge.${st.fqdn} points to ${r.suggest_delegate}, which peer.yml does not know. `,
            btn("Take it over", async () => {
              try {
                const x = await api.dnsFix(p.name);
                toast(`delegation: ${x.delegate}; send ${x.peer_request} to the hub admin again`);
                await reload();
                void step3();
              } catch (e) {
                toast((e as Error).message, "error");
              }
            }),
          )
        : null,
      h(
        "div",
        { class: "actions" },
        btn("Back", () => void (st.manual ? step1() : step2()), "ghost"),
        btn("Check again", () => void step3(), "ghost"),
        btn("Next", () => void step4(false), "primary", !r.ok, r.ok ? undefined : "fix the red lines first"),
      ),
    );
  };

  // 5: get it (lego); with provider manual the page shows each TXT record and waits
  const step4 = async (running: boolean) => {
    mark(4);
    const log = h("pre", { class: "log scroll" });
    const live = h("div", {});
    const force = h("input", { type: "checkbox" });
    const showJob = (j: Job) => {
      log.textContent = j.log.join("\n");
      log.scrollTop = log.scrollHeight;
    };
    const watch = async (id?: number) => {
      polling = true;
      let shown = "";
      while (polling) {
        const [s, jobs] = await Promise.all([api.cert(p.name), api.jobs()]);
        st = s;
        const j = jobs.find((x) => (id ? x.id === id : x.peer === p.name && x.title.startsWith("cert")));
        if (j) showJob(j);
        const w = st.wait?.waiting;
        const key = w ? `${w.name}=${w.value}` : "";
        if (key !== shown) {
          shown = key;
          clear(live, w ? txtBox(w, st.wait!.records.length) : null);
        }
        if (j && j.state !== "running") {
          polling = false;
          clear(
            live,
            j.state === "ok"
              ? h("p", { class: "ok" }, st.manual ? "Done: the certificate is in place. You can delete the TXT record(s) at your provider now." : "Done: the certificate is in place; Traefik uses it at once.")
              : h("p", { class: "error" }, "That did not work: the log above says why. Nothing changed for the service."),
            btn("Close", () => d.close(), "primary"),
          );
          onchange();
        }
        await sleep(1500);
      }
    };
    const txtBox = (w: TxtRecord, n: number) => {
      const out = h("div", {});
      return h(
        "div",
        { class: "txtbox" },
        h("h3", {}, n > 1 ? "Second TXT record (keep the first one!)" : "Create this TXT record at your DNS provider"),
        h("dl", {}, h("dt", {}, "Name"), h("dd", { class: "mono" }, w.name, " ", copyButton(w.name)), h("dt", {}, "Value"), h("dd", { class: "mono" }, w.value, " ", copyButton(w.value)), h("dt", {}, "TTL"), h("dd", {}, "120 (or the smallest your provider allows)")),
        h("p", { class: "hint" }, "Then check whether it is visible. It can take a few minutes."),
        out,
        h(
          "div",
          { class: "actions" },
          btn("Is it visible?", async () => {
            clear(out, "checking …");
            try {
              const r = await api.dnsCheck(p.name, w.value);
              clear(out, findings(r));
            } catch (e) {
              clear(out, h("p", { class: "error" }, (e as Error).message));
            }
          }),
          btn("Record is in place – go on", () => void api.certContinue(p.name, true).catch((e) => toast((e as Error).message, "error")), "primary"),
          btn("Cancel", () => void api.certContinue(p.name, false), "danger"),
        ),
      );
    };
    if (running) {
      clear(body, live, log);
      void watch();
      return;
    }
    const i = st.info;
    const fresh = i.exists && !i.missing_names && i.days_left > 30;
    clear(
      body,
      h("p", {}, st.manual
        ? "lego asks Let's Encrypt for the certificate. It then shows a TXT record here: create it at your DNS provider and confirm. With the login layer on there can be two values for the same record."
        : "lego asks Let's Encrypt for the certificate and writes the TXT record through the provider API. That takes one to three minutes."),
      fresh ? h("label", { class: "check" }, force, " renew now although it is valid for more than 30 days") : null,
      h(
        "div",
        { class: "actions" },
        btn("Back", () => void step3(), "ghost"),
        btn("Get certificate", async () => {
          try {
            const { job } = await api.action(p.name, "cert", force.checked ? { force: "yes" } : {});
            clear(body, live, log);
            void watch(job);
          } catch (e) {
            toast((e as Error).message, "error");
          }
        }, "primary"),
      ),
    );
  };

  void step0();
}

// ---------------------------------------------------------------------------------------
// settings form
// ---------------------------------------------------------------------------------------

const num = (v: number, min: number, max: number) => h("input", { type: "number", min: String(min), max: String(max), value: String(v), step: "1" });
const check = (v: boolean) => h("input", { type: "checkbox", checked: v });
const select = (v: string, opts: [string, string][]) => h("select", {}, ...opts.map(([k, t]) => h("option", { value: k, selected: k === v }, t)));
function row(label: string, el: HTMLElement, hint?: string): HTMLElement {
  const small = hint ? h("small", { class: "hint" }, hint) : null;
  if (el instanceof HTMLInputElement && el.type === "checkbox") return h("label", { class: "check" }, el, ` ${label}`, small);
  return h("label", {}, label, el, small);
}

export async function settingsDialog(p: Peer, onchange: () => void): Promise<void> {
  const body = h("div", { class: "form" }, "loading …");
  const d = dialog(`Settings of ${p.name}`, body);
  d.classList.add("wide");
  let v: SettingsView;
  try {
    v = await api.settings(p.name);
  } catch (e) {
    clear(body, h("p", { class: "error" }, (e as Error).message));
    return;
  }
  const s = v.settings;
  const f = {
    gateOn: check(s.gate.enabled),
    reg: select(s.gate.registration, [["open", "open: anyone in the VPN can register"], ["invite", "invite links only"], ["closed", "closed: no new users"]]),
    keys: select(s.gate.keys, [["device", "passkey of the device (no PIN on the stick)"], ["any", "any passkey, also synced (phone, password manager)"], ["security-key", "security keys only (asks for the PIN)"]]),
    hours: num(s.gate.session_hours, 1, 720),
    bypass: h("textarea", { rows: "2", placeholder: "/api/\n/health" }),
    access: check(s.logging.access),
    keep: num(s.logging.keep_days, 1, 365),
    maxmb: num(s.logging.max_mb, 1, 10000),
    csOn: check(s.crowdsec.enabled),
    ban: num(s.crowdsec.ban_hours, 1, 720),
    upMode: select(s.updates.mode, [["auto", "automatic (once a day)"], ["notify", "only show"], ["off", "off"]]),
    upLevel: select(s.updates.level, [["patch", "fixes only (recommended)"], ["minor", "new features too"], ["major", "everything (can break things)"]]),
    upBackup: check(s.updates.backup),
    headers: check(s.security.headers),
    rlOn: check(s.security.rate_limit !== null),
    rlAvg: num(s.security.rate_limit?.average ?? 100, 1, 100000),
    rlBurst: num(s.security.rate_limit?.burst ?? 200, 1, 100000),
    inflight: num(s.security.in_flight, 0, 100000),
    body: num(s.security.max_body_mb, 0, 100000),
    ipAllow: h("textarea", { rows: "2", placeholder: "100.92.0.0/16" }),
    tls: select(s.security.tls_min, [["1.2", "TLS 1.2 or newer"], ["1.3", "TLS 1.3 only"]]),
    wOn: check(s.watch.enabled),
    wInt: num(s.watch.interval_s, 5, 3600),
    wRec: num(s.watch.reconnect_after_s, 5, 3600),
    wRes: num(s.watch.restart_after_s, 10, 7200),
    email: h("input", { type: "email", value: s.acme.email }),
    provider: select(s.acme.provider, v.providers.map((pr) => [pr.name, `${pr.name} – ${pr.title}`])),
    staging: check(s.acme.staging),
    delegate: h("input", { type: "text", value: s.acme.delegate ?? "", placeholder: "none" }),
  };
  f.bypass.value = s.gate.bypass.join("\n");
  f.ipAllow.value = s.security.ip_allow.join("\n");
  const lines = (t: HTMLTextAreaElement) => t.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
  const int = (i: HTMLInputElement) => Math.max(0, Math.round(Number(i.value) || 0));
  const read = (): Settings => ({
    gate: { enabled: f.gateOn.checked, registration: f.reg.value as Settings["gate"]["registration"], keys: f.keys.value as Settings["gate"]["keys"], session_hours: int(f.hours), bypass: lines(f.bypass) },
    logging: { access: f.access.checked, keep_days: int(f.keep), max_mb: int(f.maxmb) },
    crowdsec: { enabled: f.csOn.checked, ban_hours: int(f.ban) },
    updates: { mode: f.upMode.value as Settings["updates"]["mode"], level: f.upLevel.value as Settings["updates"]["level"], backup: f.upBackup.checked },
    security: {
      headers: f.headers.checked,
      rate_limit: f.rlOn.checked ? { average: int(f.rlAvg), burst: int(f.rlBurst) } : null,
      in_flight: int(f.inflight),
      max_body_mb: int(f.body),
      ip_allow: lines(f.ipAllow),
      tls_min: f.tls.value,
    },
    watch: { enabled: f.wOn.checked, interval_s: int(f.wInt), reconnect_after_s: int(f.wRec), restart_after_s: int(f.wRes) },
    acme: { email: f.email.value.trim(), provider: f.provider.value, staging: f.staging.checked, delegate: f.delegate.value.trim() || null },
  });

  const result = h("div", { class: "preview" });
  const apply = btn("Apply", () => void doApply(), "primary", true, "first: Check changes");
  let checked: Settings | null = null;
  const dirty = () => {
    checked = null;
    apply.disabled = true;
    clear(result, h("p", { class: "hint" }, "Changed: check the changes before applying."));
  };
  body.addEventListener("input", dirty);
  body.addEventListener("change", dirty);

  const doPreview = async () => {
    const want = read();
    clear(result, "checking …");
    let pv: Preview;
    try {
      pv = await api.previewSettings(p.name, want);
    } catch (e) {
      return clear(result, h("p", { class: "error" }, (e as Error).message));
    }
    if (pv.error) return clear(result, h("p", { class: "error" }, `Not possible: ${pv.error}`));
    if (!pv.changes.length) return clear(result, h("p", { class: "hint" }, "Nothing changed."));
    checked = want;
    apply.disabled = false;
    clear(
      result,
      h("h3", {}, "What changes"),
      h("table", { class: "small" }, h("thead", {}, h("tr", {}, h("th", {}, "Setting"), h("th", {}, "now"), h("th", {}, "new"))), h("tbody", {}, ...pv.changes.map((c) => h("tr", {}, h("td", { class: "mono" }, c.field), h("td", {}, c.from), h("td", {}, c.to))))),
      pv.added.length ? h("p", {}, `Starts: ${pv.added.join(", ")}`) : null,
      pv.removed.length ? h("p", {}, `Stops and goes away: ${pv.removed.join(", ")}`) : null,
      pv.restarts.length ? h("p", {}, `Restarts (a few seconds offline): ${pv.restarts.join(", ")}`) : h("p", {}, "No container restarts."),
      ...pv.notes.map((n) => h("p", { class: "warn" }, n)),
    );
  };
  const doApply = async () => {
    if (!checked) return;
    try {
      const { job } = await api.applySettings(p.name, checked);
      apply.disabled = true;
      clear(result, h("p", {}, "applying … (see Actions)"));
      const ok = await waitJob(job);
      onchange();
      if (ok) {
        toast(`${p.name}: settings applied`);
        d.close();
      } else {
        clear(result, h("p", { class: "error" }, "Applying failed: the log is under Actions. peer.yml has the new values; fix them here and apply again."));
      }
    } catch (e) {
      toast((e as Error).message, "error");
    }
  };

  const section = (title: string, ...kids: (HTMLElement | null)[]) => h("fieldset", {}, h("legend", {}, title), ...kids);
  clear(
    body,
    h(
      "dl",
      {},
      h("dt", {}, "Address"), h("dd", { class: "mono" }, v.fqdn),
      h("dt", {}, "Kind"), h("dd", {}, v.profile),
      h("dt", {}, "Service"), h("dd", { class: "mono" }, v.target),
      h("dt", {}, "Hub"), h("dd", { class: "mono" }, v.hub),
      h("dt", {}, "NetBird"), h("dd", {}, v.mode === "kernel" ? "kernel client (sees the devices)" : "netstack client"),
    ),
    h("p", { class: "hint" }, "Name, address, kind and hub cannot change here: the hub knows the peer by them (netbirdbuddy init on the machine)."),
    v.gate_possible
      ? section(
          "Login layer (passkeys)",
          row("on", f.gateOn, "people log in with a passkey before they see the service"),
          row("Registration", f.reg),
          row("Which passkeys", f.keys),
          row("Login lasts (hours)", f.hours),
          row("Paths without login (one per line)", f.bypass, "only for paths the service protects itself, e.g. an API with tokens"),
        )
      : null,
    section(
      "Request log",
      row("record every request (who, what, from which device)", f.access, "needs the kernel client: /dev/net/tun on this machine"),
      row("keep (days)", f.keep),
      row("rotate above (MB)", f.maxmb),
    ),
    section("CrowdSec", row("on: blocks devices that attack", f.csOn), row("ban for (hours)", f.ban)),
    section("Updates", row("Mode", f.upMode), row("Automatic up to", f.upLevel), row("backup before every update", f.upBackup)),
    section(
      "Protection",
      row("security headers", f.headers),
      row("rate limit per device", f.rlOn),
      row("requests per second", f.rlAvg),
      row("burst", f.rlBurst),
      row("at most at the same time (0: no limit)", f.inflight),
      row("largest upload (MB, 0: no limit)", f.body),
      row("only these addresses (empty: everyone the hub allows)", f.ipAllow),
      row("TLS", f.tls),
    ),
    section("Auto-reconnect", row("on", f.wOn), row("check every (s)", f.wInt), row("reconnect after (s)", f.wRec), row("restart NetBird after (s)", f.wRes)),
    section(
      "Certificate",
      row("Contact e-mail for Let's Encrypt", f.email),
      row("DNS provider", f.provider, "after a change: enter its access data under Certificate"),
      row("CNAME delegation of _acme-challenge", f.delegate, "the hub admin sets the CNAME; leave empty without delegation"),
      row("test mode (staging: untrusted certificate)", f.staging),
    ),
    result,
    h("div", { class: "actions" }, btn("Check changes", () => void doPreview()), apply),
  );
}
