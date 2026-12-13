import { encode as encodeQr } from "uqr";
import "./style.css";
import { api, type AccessPage, type AccessQuery, type LogEntry, type Security, type Gate, type Job, type Peer, type PeerAction, type Repo, type Session } from "./api";
import { clear, dialog, h, toast } from "./dom";
import { certDialog, settingsDialog } from "./wizard";

const STATE_TEXT: Record<string, string> = {
  up: "Running",
  degraded: "Problem",
  down: "Down",
  stopped: "Stopped",
  error: "Error",
};

const PROFILE_TEXT: Record<string, string> = {
  web: "Web application",
  "ai-frontend": "AI chat",
  "ai-backend": "AI model server",
  internal: "Internal service",
  backup: "Backup server",
};

const app = document.querySelector<HTMLDivElement>("#app")!;
const peersEl = h("section", { class: "peers", "aria-live": "polite" });
const jobsEl = h("section", { class: "jobs" });
const reposEl = h("section", { class: "repos" });
const stamp = h("span", { class: "stamp" });

let session: Session | null = null;
let repos: Repo[] = [];
let busy = new Set<string>();

function layout(): void {
  clear(
    app,
    h(
      "header",
      { class: "top" },
      h("h1", {}, "netbirdbuddy"),
      h("span", { class: "machine" }, session ? `${session.machine} · v${session.version}` : ""),
      stamp,
    ),
    h("main", {}, h("h2", {}, "Services"), peersEl, h("div", { class: "side" }, jobsEl, reposEl)),
  );
}

async function run(peer: string, action: PeerAction, args: Record<string, string> = {}): Promise<void> {
  try {
    await api.action(peer, action, args);
    busy.add(peer);
    toast(`${action} ${peer}: started`);
    await refreshJobs();
  } catch (e) {
    toast(`${action} ${peer}: ${(e as Error).message}`, "error");
  }
}

function button(label: string, onclick: () => void, opts: { kind?: string; disabled?: boolean; title?: string } = {}) {
  return h(
    "button",
    { type: "button", class: opts.kind ?? "", disabled: opts.disabled, title: opts.title, onclick },
    label,
  );
}

function confirmDialog(title: string, text: string, ok: string, onok: () => void): void {
  const yes = button(ok, () => {
    d.close();
    onok();
  }, { kind: "danger" });
  const d = dialog(title, h("p", {}, text), [yes]);
}

function peerCard(p: Peer): HTMLElement {
  const isBusy = busy.has(p.name);
  const running = p.state === "up" || p.state === "degraded";
  const nb = p.netbird;
  const facts = h(
    "dl",
    {},
    h("dt", {}, "Address"),
    h("dd", {}, p.fqdn ? h("a", { href: `https://${p.fqdn}`, target: "_blank", rel: "noopener" }, p.fqdn) : "–"),
    h("dt", {}, "Kind"),
    h("dd", {}, PROFILE_TEXT[p.profile] ?? (p.profile || "–")),
    h("dt", {}, "NetBird"),
    h(
      "dd",
      {},
      nb
        ? `${nb.management ? "connected to the hub" : "no connection to the hub"} · ${nb.peers_connected}/${nb.peers_total} peers`
        : "–",
    ),
    h("dt", {}, "Auto-reconnect"),
    h("dd", {}, running ? (p.watched ? "on" : "off") : "–"),
    h("dt", {}, "Folder"),
    h("dd", { class: "mono" }, p.dir),
  );
  const actions = h(
    "div",
    { class: "actions" },
    running
      ? button("Stop", () => confirmDialog(`Stop ${p.name}?`, "The service will not be reachable until it is started again.", "Stop", () => run(p.name, "stop")), { disabled: isBusy })
      : button("Start", () => run(p.name, "start"), { kind: "primary", disabled: isBusy }),
    button("Restart", () => run(p.name, "restart"), { disabled: isBusy || !running }),
    button("Reconnect", () => run(p.name, "reconnect"), {
      disabled: isBusy || !running,
      title: "NetBird connects to the hub again at once",
    }),
    button("Back up now", () => backupDialog(p), { disabled: isBusy }),
    button("Backups", () => snapshotsDialog(p), { kind: "ghost" }),
    button("Logs", () => logsDialog(p), { kind: "ghost" }),
    button("Requests", () => requestsDialog(p), {
      kind: "ghost",
      title: "the request log: who asked for what, from which device",
    }),
    button("Security", () => securityDialog(p), {
      kind: "ghost",
      title: "CrowdSec (bans), the request log: who asked for what",
    }),
    button("Updates", () => updatesDialog(p), {
      kind: "ghost",
      title: "NetBird, Traefik and the login service of this peer",
    }),
    button("Certificate", () => void certDialog(p, () => void refreshPeers()), {
      kind: "ghost",
      title: "HTTPS certificate: status, DNS check, get or renew it step by step",
    }),
    button("Settings", () => void settingsDialog(p, () => void refreshPeers()), {
      kind: "ghost",
      title: "change the settings of this peer: preview first, then apply",
    }),
    button("Access", () => gateDialog(p), {
      kind: "ghost",
      title: "Passkey login in front of the service: registration, users",
    }),
  );
  return h(
    "article",
    { class: `peer state-${p.state}` },
    h(
      "header",
      {},
      h("h3", {}, p.name),
      h("span", { class: `badge state-${p.state}` }, STATE_TEXT[p.state] ?? p.state),
    ),
    p.detail ? h("p", { class: "detail" }, p.detail) : null,
    facts,
    actions,
  );
}

function repoSelect(): HTMLSelectElement {
  return h("select", {}, ...repos.map((r) => h("option", { value: r.name }, `${r.name} – ${r.url}`)));
}

function backupDialog(p: Peer): void {
  const sel = repoSelect();
  const live = h("input", { type: "checkbox" });
  const go = button("Back up", () => {
    d.close();
    run(p.name, "backup", { repo: sel.value, live: String(live.checked) });
  }, { kind: "primary" });
  const d = dialog(
    `Back up ${p.name}`,
    h(
      "div",
      { class: "form" },
      h("label", {}, "Repository", sel),
      h("label", { class: "check" }, live, "without stopping the service (databases may be inconsistent)"),
      h("p", { class: "hint" }, "The service is stopped for the backup and started again afterwards."),
    ),
    [go],
  );
}

async function snapshotsDialog(p: Peer): Promise<void> {
  const sel = repoSelect();
  const list = h("div", { class: "snapshots" }, "loading …");
  const load = async () => {
    clear(list, "loading …");
    try {
      const snaps = await api.snapshots(p.name, sel.value);
      if (!snaps.length) {
        clear(list, h("p", {}, "No backups of this service in this repository yet."));
        return;
      }
      clear(
        list,
        h(
          "table",
          {},
          h("thead", {}, h("tr", {}, h("th", {}, "Time"), h("th", {}, "ID"), h("th", {}, "Machine"), h("th", {}, ""))),
          h(
            "tbody",
            {},
            ...snaps.map((s) =>
              h(
                "tr",
                {},
                h("td", {}, new Date(s.time).toLocaleString()),
                h("td", { class: "mono" }, s.short_id),
                h("td", {}, s.hostname),
                h("td", {}, button("Restore", () => restoreDialog(p, sel.value, s.short_id, s.time), { kind: "danger" })),
              ),
            ),
          ),
        ),
      );
    } catch (e) {
      clear(list, h("p", { class: "error" }, (e as Error).message));
    }
  };
  sel.addEventListener("change", load);
  dialog(`Backups of ${p.name}`, h("div", { class: "form" }, h("label", {}, "Repository", sel), list));
  await load();
}

function restoreDialog(p: Peer, repo: string, snapshot: string, time: string): void {
  const input = h("input", { type: "text", autocomplete: "off", placeholder: p.name });
  const go = button("Restore", () => {
    if (input.value !== p.name) {
      toast("Type the name of the service to confirm", "error");
      return;
    }
    d.close();
    run(p.name, "restore", { repo, snapshot, confirm: input.value });
  }, { kind: "danger" });
  const d = dialog(
    `Restore ${p.name}?`,
    h(
      "div",
      { class: "form" },
      h(
        "p",
        {},
        `The service is stopped and its data is replaced by the backup from ${new Date(time).toLocaleString()} (${snapshot}). Changes since then are lost.`,
      ),
      h("label", {}, `Type ${p.name} to confirm`, input),
    ),
    [go],
  );
  input.focus();
}

async function logsDialog(p: Peer): Promise<void> {
  const pre = h("pre", { class: "log" }, "loading …");
  dialog(`Logs of ${p.name}`, pre);
  try {
    pre.textContent = await api.logs(p.name, 300);
    pre.scrollTop = pre.scrollHeight;
  } catch (e) {
    pre.textContent = (e as Error).message;
  }
}

const REG_TEXT: Record<string, string> = {
  open: "Open – everyone who reaches the service can register a passkey",
  invite: "Invite only – people need a sign-up link",
  closed: "Closed – nobody new",
};

const KEYS_TEXT: Record<string, string> = {
  device: "Passkey of the device (Windows Hello, Touch ID, Android, password manager)",
  any: "Any passkey (also a phone by QR code or a security key)",
  "security-key": "Security keys only (asks for the key's PIN)",
};

/** copy text: clipboard API (localhost counts as secure), else the selected field */
function copyText(text: string, field?: HTMLInputElement): void {
  const fallback = () => {
    field?.focus();
    field?.select();
    const ok = document.execCommand?.("copy");
    toast(ok ? "copied" : "copy did not work: the link is selected, press Ctrl+C", ok ? "ok" : "error");
  };
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text).then(() => toast("copied"), fallback);
  } else {
    fallback();
  }
}

/** a link to hand on: what it is, the whole link in one field (click selects it), Copy */
/** a QR code of the text as SVG (built with DOM calls, no markup strings); black on white
 * with the standard quiet zone, so phone cameras read it in dark mode too */
function qrCode(text: string, label: string): SVGSVGElement {
  const qr = encodeQr(text, { ecc: "M", border: 4 });
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${qr.size} ${qr.size}`);
  svg.setAttribute("class", "qr");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  svg.setAttribute("shape-rendering", "crispEdges");
  const bg = document.createElementNS(ns, "rect");
  bg.setAttribute("width", "100%");
  bg.setAttribute("height", "100%");
  bg.setAttribute("fill", "#fff");
  let d = "";
  qr.data.forEach((row, y) => row.forEach((dark, x) => { if (dark) d += `M${x} ${y}h1v1h-1z`; }));
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#000");
  svg.append(bg, path);
  return svg;
}

function linkBox(note: string, url: string): HTMLElement {
  const field = h("input", { type: "text", readonly: true, value: url, class: "mono", "aria-label": note });
  field.addEventListener("focus", () => field.select());
  field.addEventListener("click", () => field.select());
  return h(
    "div",
    { class: "linkbox" },
    h("p", {}, h("strong", {}, note)),
    h(
      "div",
      { class: "linkqr" },
      h(
        "div",
        { class: "linkmain" },
        h("div", { class: "linkrow" }, field, button("Copy", () => copyText(url, field), { kind: "primary" })),
        h(
          "p",
          { class: "hint" },
          "Send it to the person (e-mail, chat), or let them scan the code with the camera of the device " +
            "that should log in. It works only inside NetBird.",
        ),
      ),
      qrCode(url, `QR code: ${note}`),
    ),
  );
}

/** the gate: passkey login in front of the service (Pocket ID) */
async function gateDialog(p: Peer): Promise<void> {
  const body = h("div", { class: "form" }, "loading …");
  const d = dialog(`Access to ${p.name}`, body);
  const links = h("div", {});
  const makeLink = async (kind: "invite" | "link", args: Record<string, string>) => {
    clear(links, h("p", { class: "hint" }, "creating the link …"));
    try {
      const l = await api.gateLink(p.name, kind, args);
      const box = linkBox(l.note, l.url);
      clear(links, box);
      box.scrollIntoView({ block: "nearest" });
      box.querySelector("input")?.select();
    } catch (e) {
      clear(links);
      toast((e as Error).message, "error");
    }
  };
  const act = async (action: PeerAction, args: Record<string, string> = {}, reload = true) => {
    await run(p.name, action, args);
    if (reload) setTimeout(() => void load(), 6000);
  };
  const load = async (): Promise<void> => {
    let g: Gate;
    try {
      g = await api.gate(p.name);
    } catch (e) {
      clear(body, h("p", { class: "error" }, (e as Error).message));
      return;
    }
    if (!g.possible) {
      clear(body, h("p", {}, "Programs call this service (no people): it has no passkey login."));
      return;
    }
    if (!g.enabled) {
      clear(
        body,
        h("p", {}, "Off: everyone NetBird lets through reaches the service without a further login."),
        h("p", { class: "hint" }, "On: everyone registers a passkey once and signs in with it (fingerprint, face or device unlock)."),
        button("Switch on", () => void act("gate-on"), { kind: "primary" }),
      );
      return;
    }
    const reg = h(
      "select",
      { "aria-label": "Registration" },
      ...["open", "invite", "closed"].map((m) => h("option", { value: m, selected: g.registration === m }, REG_TEXT[m])),
    );
    reg.addEventListener("change", () => void act("gate-registration", { mode: reg.value }));
    const keys = h(
      "select",
      { "aria-label": "Passkeys" },
      ...["device", "any", "security-key"].map((k) => h("option", { value: k, selected: g.keys === k }, KEYS_TEXT[k])),
    );
    keys.addEventListener("change", () => void act("gate-keys", { kind: keys.value }));
    const users =
      g.users === null
        ? h("p", { class: "error" }, `Users unknown: ${g.error || "the service is not running"}`)
        : g.users.length === 0
          ? h("p", { class: "hint" }, "Nobody has registered yet.")
          : h(
              "table",
              {},
              h("thead", {}, h("tr", {}, h("th", {}, "User"), h("th", {}, "Name"), h("th", {}, ""))),
              h(
                "tbody",
                {},
                ...g.users.map((u) =>
                  h(
                    "tr",
                    {},
                    h("td", { class: "mono" }, u.username),
                    h("td", {}, u.name),
                    h(
                      "td",
                      {},
                      button("Login link", () => void makeLink("link", { user: u.username }), {
                        kind: "ghost",
                        title: "one-time link (24 h) to add a new passkey, e.g. on a new phone",
                      }),
                      button("Remove", () => removeUserDialog(p, u.username, () => void load()), { kind: "danger" }),
                    ),
                  ),
                ),
              ),
            );
    clear(
      body,
      h("p", {}, "Login page: ", h("a", { href: g.url, target: "_blank", rel: "noopener" }, g.url)),
      g.client_ok === false
        ? h(
            "div",
            { class: "error" },
            h("p", {}, "The login is not set up: after the passkey people see \u201cThe requested OAuth 2.0 Client does not exist\u201d."),
            button("Repair", () => void act("gate-repair"), { kind: "primary" }),
          )
        : null,
      g.cert_missing_name
        ? h("p", { class: "error" }, "The certificate does not cover the login page yet: renew it (Certificate).")
        : null,
      h("label", {}, "Registration", reg),
      h("label", {}, "Passkeys for new registrations", keys),
      h("p", { class: "hint" }, "Changing a setting restarts the login service (a few seconds); signed-in people stay signed in."),
      h(
        "div",
        { class: "actions" },
        button("Sign-up link", () => void makeLink("invite", { uses: "1", hours: "72" }), {
          disabled: g.registration === "closed",
          title: "one person, valid 3 days",
        }),
        button("Switch off", () =>
          confirmDialog(
            `Switch off the login of ${p.name}?`,
            "Everyone NetBird lets through then reaches the service without a passkey.",
            "Switch off",
            () => {
              d.close();
              void act("gate-off", {}, false);
            },
          ), { kind: "danger" }),
      ),
      links,
      h("h3", {}, "Users"),
      users,
    );
  };
  await load();
}

function statusClass(e: LogEntry): string {
  if (e.blocked) return "st5";
  return `st${Math.floor(e.status / 100)}`;
}

function fileLabel(f: { name: string; bytes: number; modified: number }): string {
  const day = new Date(f.modified * 1000).toLocaleString();
  return f.name === "access.log" ? `current (${mb(f.bytes)})` : `until ${day} (${mb(f.bytes)}${f.name.endsWith(".gz") ? ", packed" : ""})`;
}

/** explore the request log: filter by device, status, path; devices with their origin */
async function requestsDialog(p: Peer, preset: AccessQuery = {}): Promise<void> {
  const q: AccessQuery = { lines: 5000, ...preset };
  const fileSel = h("select", { "aria-label": "Log file" }, h("option", { value: "" }, "current"));
  const linesSel = h(
    "select",
    { "aria-label": "Lines" },
    ...[1000, 5000, 20000, 100000].map((n) => h("option", { value: String(n), selected: q.lines === n }, `newest ${n.toLocaleString()}`)),
  );
  const who = h("input", { type: "text", placeholder: "device or 100.x address", list: `dev-${p.name}`, value: q.who ?? "" });
  const devList = h("datalist", { id: `dev-${p.name}` });
  const statusSel = h(
    "select",
    { "aria-label": "Status" },
    ...[
      ["", "all answers"],
      ["2xx", "2xx ok"],
      ["3xx", "3xx redirect"],
      ["4xx", "4xx refused / not found"],
      ["5xx", "5xx service error"],
      ["blocked", "blocked by CrowdSec"],
      ["401", "401 not logged in"],
      ["404", "404 not found"],
    ].map(([v, t]) => h("option", { value: v, selected: q.status === v }, t)),
  );
  const text = h("input", { type: "text", placeholder: "path or host contains …", value: q.q ?? "" });
  const methodSel = h(
    "select",
    { "aria-label": "Method" },
    ...["", "GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => h("option", { value: m }, m || "all methods")),
  );
  const info = h("p", { class: "hint" }, "");
  const results = h("div", { class: "scroll" }, "loading …");
  const devices = h("div", { class: "scroll" });
  const detail = h("pre", { class: "log" });
  detail.hidden = true;

  const search = async (): Promise<void> => {
    q.file = fileSel.value;
    q.lines = Number(linesSel.value);
    q.who = who.value.trim();
    q.status = statusSel.value;
    q.q = text.value.trim();
    q.method = methodSel.value;
    clear(results, "searching …");
    let page: AccessPage;
    try {
      page = await api.access(p.name, q);
    } catch (e) {
      clear(results, h("p", { class: "error" }, (e as Error).message));
      return;
    }
    const keep = fileSel.value;
    clear(
      fileSel,
      ...page.files
        .filter((f) => f.name.startsWith("access.log"))
        .map((f) => h("option", { value: f.name === "access.log" ? "" : f.name, selected: (keep || "access.log") === f.name || keep === f.name }, fileLabel(f))),
    );
    clear(devList, ...page.devices.map((d) => h("option", { value: d.device }, d.ip)));
    info.textContent = `${page.matched.toLocaleString()} of ${page.scanned.toLocaleString()} requests match${page.matched > page.entries.length ? ` (showing the newest ${page.entries.length})` : ""}.`;
    if (page.entries.length === 0) {
      clear(results, h("p", { class: "hint" }, "Nothing found."));
    } else {
      clear(
        results,
        h(
          "table",
          { class: "small" },
          h("thead", {}, h("tr", {}, ...["Time", "Device", "Method", "Path", "Status", "ms"].map((t) => h("th", {}, t)))),
          h(
            "tbody",
            {},
            ...page.entries.map((e) =>
              h(
                "tr",
                {
                  class: "click",
                  title: "details",
                  onclick: () => {
                    detail.hidden = false;
                    detail.textContent = [
                      `time      ${new Date(e.time).toLocaleString()} (${e.time})`,
                      `address   ${e.ip}${e.device ? `  ${e.device}` : ""}`,
                      `from      ${e.endpoint || "unknown (no devices.log entry)"}`,
                      `request   ${e.method} https://${e.host}${e.path}`,
                      `answer    ${e.status}${e.blocked ? " (blocked by CrowdSec)" : ""}, ${e.bytes} bytes, ${e.ms.toFixed(1)} ms`,
                      `router    ${e.router}`,
                      `browser   ${e.agent || "–"}`,
                    ].join("\n");
                    detail.scrollIntoView({ block: "nearest" });
                  },
                },
                h("td", {}, new Date(e.time).toLocaleTimeString()),
                h("td", { title: e.ip }, e.device || e.ip),
                h("td", {}, e.method),
                h("td", { class: "mono path", title: e.path }, e.path),
                h("td", { class: statusClass(e) }, e.blocked ? "blocked" : String(e.status)),
                h("td", {}, e.ms.toFixed(0)),
              ),
            ),
          ),
        ),
      );
    }
    clear(
      devices,
      page.devices.length === 0
        ? h("p", { class: "hint" }, "No device seen yet (devices.log is written by the watch service every minute).")
        : h(
            "table",
            { class: "small" },
            h("thead", {}, h("tr", {}, ...["Device", "Address", "Connected from", "State", "Since"].map((t) => h("th", {}, t)))),
            h(
              "tbody",
              {},
              ...page.devices.map((d) =>
                h(
                  "tr",
                  {
                    class: "click",
                    title: "show the requests of this device",
                    onclick: () => {
                      who.value = d.ip;
                      void search();
                    },
                  },
                  h("td", {}, d.device),
                  h("td", { class: "mono" }, d.ip),
                  h("td", { class: "mono" }, d.endpoint),
                  h("td", { class: d.state === "seen" ? "st2" : "hint" }, d.state === "seen" ? "connected" : "gone"),
                  h("td", {}, new Date(d.since).toLocaleString()),
                ),
              ),
            ),
          ),
    );
  };

  for (const el of [fileSel, linesSel, statusSel, methodSel]) el.addEventListener("change", () => void search());
  for (const el of [who, text])
    el.addEventListener("keydown", (ev) => {
      if ((ev as KeyboardEvent).key === "Enter") void search();
    });
  const d = dialog(
    `Requests to ${p.name}`,
    h(
      "div",
      { class: "form" },
      h(
        "div",
        { class: "filters" },
        h("label", {}, "File", fileSel),
        h("label", {}, "Search in", linesSel),
        h("label", {}, "Who", who, devList),
        h("label", {}, "Answer", statusSel),
        h("label", {}, "Method", methodSel),
        h("label", {}, "Path", text),
        button("Search", () => void search(), { kind: "primary" }),
      ),
      info,
      results,
      detail,
      h("h3", {}, "Devices"),
      h("p", { class: "hint" }, "Which device had which NetBird address, and where it connected from (P2P: its public address; Relayed: the relay)."),
      devices,
    ),
  );
  d.classList.add("wide");
  await search();
}

function mb(bytes: number): string {
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

function when(t: string): string {
  return t ? new Date(t).toLocaleString() : "–";
}

/** CrowdSec and the request log */
async function securityDialog(p: Peer): Promise<void> {
  const body = h("div", { class: "form" }, "loading …");
  dialog(`Security of ${p.name}`, body);
  const act = async (action: PeerAction, args: Record<string, string> = {}) => {
    await run(p.name, action, args);
    setTimeout(() => void load(), 8000);
  };
  const load = async (): Promise<void> => {
    let s: Security;
    try {
      s = await api.security(p.name);
    } catch (e) {
      clear(body, h("p", { class: "error" }, (e as Error).message));
      return;
    }
    const parts: (HTMLElement | null)[] = [];
    if (!s.enabled) {
      parts.push(
        h("p", {}, "CrowdSec is off: nobody is banned, however many attacks come from an address."),
        h(
          "p",
          { class: "hint" },
          "On: CrowdSec reads every request and bans an address that scans or attacks the service (for a few hours). NetBird then runs as kernel client (needs /dev/net/tun on this machine), so that a ban only hits that one device.",
        ),
        button("Switch on", () => void act("crowdsec-on"), { kind: "primary" }),
      );
    } else {
      const pass = h("span", { class: "mono" }, "••••••••");
      parts.push(
        h(
          "div",
          { class: "actions" },
          button("Open CrowdSec", () => window.open(s.ui_url, "_blank", "noopener"), { kind: "primary" }),
          h("span", { class: "hint" }, `user ${s.ui_user}, password `, pass, " "),
          button("show", () => {
            pass.textContent = s.ui_password || "(not set yet)";
          }, { kind: "ghost" }),
        ),
        h("p", { class: "hint" }, `Opens only on this machine (${s.ui_url}).`),
      );
      const hours = h(
        "select",
        { "aria-label": "Ban duration" },
        ...[1, 4, 12, 24, 72, 168].map((n) =>
          h("option", { value: String(n), selected: s.ban_hours === n }, n < 24 ? `${n} hours` : `${n / 24} days`),
        ),
      );
      hours.addEventListener("change", () => void act("crowdsec-ban-hours", { hours: hours.value }));
      parts.push(h("label", {}, "An automatic ban lasts", hours));
      parts.push(h("h3", {}, "Banned now"));
      if (s.bans === null) {
        parts.push(h("p", { class: "error" }, "CrowdSec does not answer (starting or stopped)."));
      } else if (s.bans.length === 0) {
        parts.push(h("p", { class: "hint" }, "Nobody."));
      } else {
        parts.push(
          h(
            "table",
            {},
            h("thead", {}, h("tr", {}, h("th", {}, "Address"), h("th", {}, "Device"), h("th", {}, "Why"), h("th", {}, "Left"), h("th", {}, ""))),
            h(
              "tbody",
              {},
              ...s.bans.map((b) =>
                h(
                  "tr",
                  {},
                  h("td", { class: "mono" }, b.ip),
                  h("td", {}, b.device || "–"),
                  h("td", {}, b.reason.replace("crowdsecurity/", "")),
                  h("td", {}, b.until),
                  h(
                    "td",
                    {},
                    button("Unban", () =>
                      confirmDialog(
                        `Unban ${b.ip}?`,
                        `${b.device || b.ip} can reach ${p.name} again at once.`,
                        "Unban",
                        () => void act("crowdsec-unban", { ip: b.ip }),
                      ), { kind: "ghost" }),
                  ),
                ),
              ),
            ),
          ),
        );
      }
      parts.push(
        h(
          "div",
          { class: "actions" },
          button("Switch CrowdSec off", () =>
            confirmDialog(
              `Switch off CrowdSec of ${p.name}?`,
              "Nobody is banned any more. The request log stays.",
              "Switch off",
              () => void act("crowdsec-off"),
            ), { kind: "danger" }),
        ),
      );
    }
    parts.push(h("h3", {}, "Requests"));
    const sum = s.summary;
    if (!s.logging) {
      parts.push(h("p", { class: "hint" }, "No request log (logging.access: false in peer.yml)."));
    } else if (!sum) {
      parts.push(h("p", { class: "error" }, s.error || "The log cannot be read (is the peer running?)."));
    } else {
      const st = Object.entries(sum.status)
        .map(([k, v]) => `${k}: ${v}`)
        .join(" · ");
      parts.push(
        h("p", {}, `Last ${sum.requests} requests (${when(sum.from)} – ${when(sum.to)}): ${st || "none"}; blocked by CrowdSec: ${sum.blocked}`),
      );
      if (sum.clients.length > 0) {
        parts.push(
          h(
            "table",
            {},
            h("thead", {}, h("tr", {}, h("th", {}, "Address"), h("th", {}, "Device"), h("th", {}, "From"), h("th", {}, "Requests"), h("th", {}, "Errors"))),
            h(
              "tbody",
              {},
              ...sum.clients.map((c) =>
                h(
                  "tr",
                  {},
                  h("td", { class: "mono" }, c.ip),
                  h("td", {}, c.device || "–"),
                  h("td", { class: "mono" }, c.endpoint || "–"),
                  h("td", {}, String(c.requests)),
                  h("td", {}, String(c.errors)),
                ),
              ),
            ),
          ),
        );
      }
      if (sum.not_found.length > 0) {
        parts.push(
          h("p", { class: "hint" }, "Not found most often (scanners look for these): ", sum.not_found.map(([path, n]) => `${path} (${n})`).join(", ")),
        );
      }
      parts.push(
        h(
          "p",
          { class: "hint" },
          `Log: ${mb(sum.log_bytes)}, ${sum.archives} archived days. Rotated daily or above ${s.max_mb} MB, kept ${s.keep_days} days.`,
        ),
        h("div", { class: "actions" }, button("Rotate now", () => void act("log-rotate"), { kind: "ghost" })),
      );
    }
    clear(body, ...parts);
  };
  await load();
}

const COMPONENT_TEXT: Record<string, string> = {
  netbird_version: "NetBird client",
  traefik: "Traefik (TLS, routing)",
  pocket_id: "Pocket ID (passkey login)",
  oauth2_proxy: "oauth2-proxy (login check)",
  crowdsec: "CrowdSec (bans)",
  crowdsec_ui: "CrowdSec web UI",
  pause: "Network namespace",
  socat: "Connection to the AI gateway",
  lego: "lego (certificates)",
};

async function updatesDialog(p: Peer): Promise<void> {
  const body = h("div", { class: "form" }, "loading …");
  dialog(`Updates of ${p.name}`, body);
  try {
    const u = await api.updates(p.name);
    const rows = u.components.map((c) => {
      const av = u.state.available[c.key] ?? {};
      const next = av.patch ?? av.minor ?? av.major;
      const failed = u.state.failed[c.key];
      return h(
        "tr",
        {},
        h("td", {}, COMPONENT_TEXT[c.key] ?? c.key),
        h("td", { class: "mono" }, c.tag),
        h(
          "td",
          {},
          next
            ? `${av.patch ? `${av.patch} (fixes)` : ""}${av.patch && (av.minor || av.major) ? ", " : ""}${av.minor && av.minor !== av.patch ? `${av.minor} (new features)` : ""}`
            : "up to date",
          failed ? h("small", { class: "error" }, ` · ${failed} failed here`) : null,
        ),
      );
    });
    clear(
      body,
      h(
        "p",
        {},
        u.mode === "auto"
          ? `Automatic: fixes (${u.level}) are installed once a day, with a backup before and the old version back if something breaks.`
          : u.mode === "notify"
            ? "Only shown, nothing is installed by itself."
            : "Off.",
      ),
      h(
        "table",
        {},
        h("thead", {}, h("tr", {}, h("th", {}, "Part"), h("th", {}, "Version"), h("th", {}, "Available"))),
        h("tbody", {}, ...rows),
      ),
      h("p", { class: "hint" }, u.state.checked ? `Last check: ${new Date(u.state.checked).toLocaleString()}` : "Not checked yet."),
      u.state.last ? h("p", { class: "hint" }, `Last update: ${u.state.last}`) : null,
      h(
        "div",
        { class: "actions" },
        button("Check now", () => void run(p.name, "update-check")),
        button("Install fixes", () => void run(p.name, "update", { level: "patch" }), {
          kind: "primary",
          title: "patch versions: backup, install, test; the old version comes back on failure",
        }),
        button("Install new features too", () =>
          confirmDialog(
            `Larger update of ${p.name}?`,
            "Minor versions bring new features and can change behaviour. A backup is made first, and the old version comes back if the test fails.",
            "Install",
            () => void run(p.name, "update", { level: "minor" }),
          ), { kind: "ghost" }),
      ),
    );
  } catch (e) {
    clear(body, h("p", { class: "error" }, (e as Error).message));
  }
}

function removeUserDialog(p: Peer, user: string, after: () => void): void {
  const input = h("input", { type: "text", autocomplete: "off", placeholder: user });
  const go = button("Remove", () => {
    if (input.value !== user) {
      toast("Type the user name to confirm", "error");
      return;
    }
    d.close();
    void run(p.name, "gate-rm", { user, confirm: input.value }).then(() => setTimeout(after, 5000));
  }, { kind: "danger" });
  const d = dialog(
    `Remove ${user}?`,
    h(
      "div",
      { class: "form" },
      h("p", {}, `${user} and their passkeys are deleted; everyone is signed out of ${p.name} once (the others get back in without a prompt). ${user} can register again while registration is open.`),
      h("label", {}, `Type ${user} to confirm`, input),
    ),
    [go],
  );
  input.focus();
}

function jobItem(j: Job): HTMLElement {
  const pre = h("pre", { class: "log" }, j.log.join("\n"));
  return h(
    "details",
    { class: `job job-${j.state}`, open: j.state === "running" },
    h("summary", {}, h("span", { class: `badge job-${j.state}` }, j.state), " ", j.title, h("small", {}, new Date(j.started).toLocaleTimeString())),
    pre,
  );
}

async function refreshJobs(): Promise<void> {
  try {
    const jobs = await api.jobs();
    busy = new Set(jobs.filter((j) => j.state === "running" && j.peer).map((j) => j.peer));
    clear(jobsEl, h("h2", {}, "Actions"), jobs.length ? h("div", {}, ...jobs.slice(0, 10).map(jobItem)) : h("p", { class: "hint" }, "Nothing yet."));
  } catch {
    /* shown by the peers refresh */
  }
}

async function refreshRepos(): Promise<void> {
  try {
    repos = await api.repos();
    clear(
      reposEl,
      h("h2", {}, "Backup repositories"),
      h(
        "ul",
        {},
        ...repos.map((r) =>
          h(
            "li",
            {},
            h("strong", {}, r.name),
            h("span", { class: "mono" }, r.url),
            r.via ? h("small", {}, `through ${r.via}`) : null,
            button("Prepare", async () => {
              try {
                await api.initRepo(r.name);
                await refreshJobs();
              } catch (e) {
                toast((e as Error).message, "error");
              }
            }, { kind: "ghost", title: "create the repository (nothing happens when it exists)" }),
          ),
        ),
      ),
      h("p", { class: "hint" }, "More repositories: netbirdbuddy backup repo add <name> <url>"),
    );
  } catch (e) {
    clear(reposEl, h("h2", {}, "Backup repositories"), h("p", { class: "error" }, (e as Error).message));
  }
}

async function refreshPeers(): Promise<void> {
  try {
    const peers = await api.peers();
    if (!peers.length) {
      clear(
        peersEl,
        h(
          "p",
          { class: "empty" },
          "No services on this machine yet. Set one up with netbirdbuddy new <template> <folder> or netbirdbuddy init in a compose project.",
        ),
      );
    } else {
      clear(peersEl, ...peers.map(peerCard));
    }
    stamp.textContent = `updated ${new Date().toLocaleTimeString()}`;
    stamp.classList.remove("error");
  } catch (e) {
    stamp.textContent = `no connection to netbirdbuddy: ${(e as Error).message}`;
    stamp.classList.add("error");
  }
}

async function main(): Promise<void> {
  try {
    session = await api.session();
  } catch (e) {
    clear(app, h("p", { class: "error" }, `netbirdbuddy does not answer: ${(e as Error).message}`));
    return;
  }
  layout();
  await Promise.all([refreshRepos(), refreshJobs(), refreshPeers()]);
  setInterval(refreshPeers, 5000);
  setInterval(refreshJobs, 2000);
  setInterval(refreshRepos, 60000);
}

void main();
