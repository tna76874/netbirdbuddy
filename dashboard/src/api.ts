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

export interface GateUser {
  id: string;
  username: string;
  name: string;
  admin: boolean;
  disabled: boolean;
}

/** the gate of a peer: passkey login in front of the service (Pocket ID) */
export interface Gate {
  enabled: boolean;
  /** the profile allows it (people use the service, not programs) */
  possible: boolean;
  /** open, invite, closed */
  registration: string;
  /** device, any, security-key */
  keys: string;
  url: string;
  session_hours: number;
  bypass: string[];
  attestation: string;
  cert_missing_name: boolean;
  /** null: Pocket ID not reachable (stopped) */
  users: GateUser[] | null;
  /** false: the OIDC client is missing, the login fails ("Repair") */
  client_ok: boolean | null;
  error: string;
}

export interface GateLink {
  url: string;
  note: string;
}

export interface Ban {
  id: number;
  ip: string;
  device: string;
  reason: string;
  until: string;
  origin: string;
}

export interface AccessClient {
  ip: string;
  device: string;
  endpoint: string;
  requests: number;
  errors: number;
}

export interface AccessSummary {
  requests: number;
  from: string;
  to: string;
  status: Record<string, number>;
  blocked: number;
  clients: AccessClient[];
  not_found: [string, number][];
  log_bytes: number;
  archives: number;
}

/** CrowdSec and the request log of a peer */
export interface Security {
  enabled: boolean;
  logging: boolean;
  /** kernel or netstack */
  mode: string;
  ui_url: string;
  ui_user: string;
  ui_password: string;
  ban_hours: number;
  keep_days: number;
  max_mb: number;
  bans: Ban[] | null;
  summary: AccessSummary | null;
  error: string;
}

export interface LogEntry {
  time: string;
  ip: string;
  device: string;
  endpoint: string;
  method: string;
  host: string;
  path: string;
  status: number;
  ms: number;
  bytes: number;
  agent: string;
  router: string;
  blocked: boolean;
}

export interface LogFile {
  name: string;
  bytes: number;
  modified: number;
}

export interface DeviceRow {
  ip: string;
  device: string;
  endpoint: string;
  /** seen (connected) or gone */
  state: string;
  since: string;
}

export interface AccessPage {
  file: string;
  files: LogFile[];
  scanned: number;
  matched: number;
  entries: LogEntry[];
  devices: DeviceRow[];
}

export interface AccessQuery {
  file?: string;
  lines?: number;
  who?: string;
  status?: string;
  q?: string;
  method?: string;
}

export interface UpdateInfo {
  /** auto, notify, off */
  mode: string;
  level: string;
  components: { key: string; repo: string; tag: string; services: string[] }[];
  state: {
    checked: string;
    available: Record<string, Record<string, string>>;
    failed: Record<string, string>;
    last: string;
    last_time: string;
  };
}

export interface Settings {
  gate: { enabled: boolean; registration: "open" | "invite" | "closed"; keys: "device" | "any" | "security-key"; session_hours: number; bypass: string[] };
  logging: { access: boolean; keep_days: number; max_mb: number };
  crowdsec: { enabled: boolean; ban_hours: number };
  updates: { mode: "auto" | "notify" | "off"; level: "patch" | "minor" | "major"; backup: boolean };
  security: {
    headers: boolean;
    rate_limit: { average: number; burst: number } | null;
    in_flight: number;
    max_body_mb: number;
    ip_allow: string[];
    tls_min: string;
  };
  watch: { enabled: boolean; interval_s: number; reconnect_after_s: number; restart_after_s: number };
  acme: { email: string; provider: string; staging: boolean; delegate: string | null };
}

export interface DnsProvider {
  name: string;
  title: string;
  env: string[];
}

export interface SettingsView {
  settings: Settings;
  name: string;
  fqdn: string;
  hub: string;
  profile: string;
  target: string;
  gate_possible: boolean;
  mode: string;
  providers: DnsProvider[];
}

export interface Preview {
  changes: { field: string; from: string; to: string }[];
  restarts: string[];
  removed: string[];
  added: string[];
  route_changes: boolean;
  notes: string[];
  error: string;
}

export interface TxtRecord {
  name: string;
  value: string;
}

export interface CertState {
  info: { exists: boolean; not_after: string; days_left: number; names: string[]; missing_names: boolean; staging: boolean };
  fqdn: string;
  dns_domain: string;
  provider: string;
  provider_title: string;
  manual: boolean;
  delegate: string | null;
  email: string;
  credentials: { key: string; set: boolean; secret: boolean }[];
  wait: { records: TxtRecord[]; waiting: TxtRecord | null } | null;
}

export interface DnsReport {
  findings: { level: "ok" | "info" | "warn" | "fail"; text: string }[];
  ok: boolean;
  suggest_delegate: string | null;
}

export type PeerAction =
  | "start"
  | "stop"
  | "restart"
  | "reconnect"
  | "backup"
  | "restore"
  | "gate-on"
  | "gate-off"
  | "gate-registration"
  | "gate-keys"
  | "gate-rm"
  | "gate-invite"
  | "gate-link"
  | "gate-repair"
  | "update-check"
  | "update"
  | "crowdsec-on"
  | "crowdsec-off"
  | "crowdsec-unban"
  | "crowdsec-ban"
  | "crowdsec-ban-hours"
  | "log-rotate"
  | "cert";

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
  access: (peer: string, q: AccessQuery) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== "") p.set(k, String(v));
    return call<AccessPage>("GET", `/api/peers/${enc(peer)}/access?${p.toString()}`);
  },
  security: (peer: string) => call<Security>("GET", `/api/peers/${enc(peer)}/security`),
  updates: (peer: string) => call<UpdateInfo>("GET", `/api/peers/${enc(peer)}/updates`),
  gate: (peer: string) => call<Gate>("GET", `/api/peers/${enc(peer)}/gate`),
  gateLink: (peer: string, kind: "invite" | "link", args: Record<string, string>) =>
    call<GateLink>("POST", `/api/peers/${enc(peer)}/gate/${kind}`, args),
  settings: (peer: string) => call<SettingsView>("GET", `/api/peers/${enc(peer)}/settings`),
  previewSettings: (peer: string, s: Settings) => call<Preview>("POST", `/api/peers/${enc(peer)}/settings/preview`, s),
  applySettings: (peer: string, s: Settings) => call<{ job: number }>("POST", `/api/peers/${enc(peer)}/settings/apply`, s),
  cert: (peer: string) => call<CertState>("GET", `/api/peers/${enc(peer)}/cert`),
  dnsCheck: (peer: string, txt = "") => call<DnsReport>("GET", `/api/peers/${enc(peer)}/dnscheck?txt=${enc(txt)}`),
  dnsFix: (peer: string) => call<{ delegate: string; peer_request: string }>("POST", `/api/peers/${enc(peer)}/dns/fix`, {}),
  dnsCredentials: (peer: string, values: Record<string, string>) =>
    call<{ stored: number }>("POST", `/api/peers/${enc(peer)}/dns/credentials`, values),
  certContinue: (peer: string, go: boolean) => call<{ go: boolean }>("POST", `/api/peers/${enc(peer)}/cert/continue`, { go: go ? "yes" : "no" }),
  action: (peer: string, action: PeerAction, args: Record<string, string> = {}) =>
    call<{ job: number }>("POST", `/api/peers/${enc(peer)}/${action}`, args),
  initRepo: (repo: string) => call<{ job: number }>("POST", `/api/repos/${enc(repo)}/init`),
};
