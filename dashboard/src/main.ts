import "./style.css";
import { api, type Job, type Peer, type PeerAction, type Repo, type Session } from "./api";
import { clear, dialog, h, toast } from "./dom";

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
