// API of `netbirdbuddy dashboard` (src/dashboard.rs). Every change is a POST with the
// session's CSRF token in X-Netbirdbuddy-Csrf; long actions come back as jobs.

export interface Container {
  service: string;
  name: string;
  state: string;
  health: string;
}

export interface NbStatus {
  management: boolean;
  signal: boolean;
  management_error: string;
  peers_connected: number;
  peers_total: number;
  ip: string;
  fqdn: string;
}

export interface Peer {
  name: string;
  dir: string;
  fqdn: string;
  profile: string;
  hub: string;
  stopped: boolean;
  watched: boolean;
  /** up, degraded, down, stopped, error */
  state: string;
  detail: string;
  containers: Container[];
  netbird: NbStatus | null;
}

export interface Job {
  id: number;
  title: string;
  peer: string;
  /** running, ok, failed */
  state: string;
  started: string;
  log: string[];
}

export interface Repo {
  name: string;
  url: string;
  via: string | null;
  local: boolean;
  password_file: string | null;
}

export interface Snapshot {
  id: string;
  short_id: string;
  time: string;
  hostname: string;
  tags: string[];
}

export interface Session {
  csrf: string;
  machine: string;
  version: string;
}

export type PeerAction = "start" | "stop" | "restart" | "reconnect" | "backup" | "restore";

let csrf = "";

async function call<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method === "POST") {
    headers["X-Netbirdbuddy-Csrf"] = csrf;
    headers["Content-Type"] = "application/json";
  }
  const r = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const text = await r.text();
  if (!r.ok) {
    let msg = text;
    try {
      msg = (JSON.parse(text) as { error?: string }).error ?? text;
    } catch {
      /* plain text */
    }
    throw new Error(msg || `${r.status} ${r.statusText}`);
  }
  const type = r.headers.get("Content-Type") ?? "";
  return (type.includes("json") ? JSON.parse(text) : text) as T;
}

const enc = encodeURIComponent;

export const api = {
  async session(): Promise<Session> {
    const s = await call<Session>("GET", "/api/session");
    csrf = s.csrf;
    return s;
  },
  peers: () => call<Peer[]>("GET", "/api/peers"),
  jobs: () => call<Job[]>("GET", "/api/jobs"),
  repos: () => call<Repo[]>("GET", "/api/repos"),
  logs: (peer: string, tail = 200) => call<string>("GET", `/api/peers/${enc(peer)}/logs?tail=${tail}`),
  snapshots: (peer: string, repo: string) =>
    call<Snapshot[]>("GET", `/api/peers/${enc(peer)}/snapshots?repo=${enc(repo)}`),
  action: (peer: string, action: PeerAction, args: Record<string, string> = {}) =>
    call<{ job: number }>("POST", `/api/peers/${enc(peer)}/${action}`, args),
  initRepo: (repo: string) => call<{ job: number }>("POST", `/api/repos/${enc(repo)}/init`),
};
