// Typed API client for the Vanguard backend.
// Auth is an HttpOnly session cookie; nothing is kept in localStorage.

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

/** Fired when the server says the session is gone, so App can show Login. */
export const SESSION_LOST = 'vanguard:session-lost';

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'vanguard', // required by the server's CSRF guard
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/auth/')) {
      window.dispatchEvent(new Event(SESSION_LOST));
    }
    throw new ApiError(res.status, (data && data.error) || `HTTP ${res.status}`);
  }
  return data as T;
}

/** Multipart upload (used for CSV/XLSX import). */
export async function upload<T>(path: string, file: File): Promise<T> {
  const fd = new FormData();
  fd.append('file', file);
  const res = await fetch(path, {
    method: 'POST', credentials: 'same-origin', body: fd,
    headers: { 'X-Requested-With': 'vanguard' },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401) window.dispatchEvent(new Event(SESSION_LOST));
    throw new ApiError(res.status, data?.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  get:    <T>(path: string)                 => request<T>('GET', path),
  post:   <T>(path: string, body?: unknown) => request<T>('POST', path, body ?? {}),
  put:    <T>(path: string, body: unknown)  => request<T>('PUT', path, body),
  delete: <T>(path: string)                 => request<T>('DELETE', path),
};

export interface Operator {
  id: number;
  username: string;
  role: 'admin' | 'operator';
  source: 'local' | 'pam';
  totp_enabled: boolean;
  disabled: boolean;
  created_at: number;
  last_login_at: number;
  idp_email: string;
}

export interface NodeInfo {
  hostname?: string; distro?: string; arch?: string; kernel?: string; init_system?: string;
  has_docker?: boolean; has_podman?: boolean; has_ansible?: boolean; has_puppet?: boolean;
}

export interface NodeStats {
  cpu_percent?: number; mem_used_mb?: number; mem_total_mb?: number;
  load_avg_1?: number; uptime_seconds?: number; disk_used_gb?: number; disk_total_gb?: number;
}

export interface FleetNode {
  id: number;
  name: string;
  url: string;
  fingerprint: string;
  tags: string[];
  notes: string;
  credential_id: number | null;
  credential_name: string;
  created_at: number;
  created_by: string;
  status: 'unknown' | 'online' | 'offline' | 'error';
  last_seen_at: number;
  last_polled_at: number;
  last_error: string;
  info: NodeInfo;
  stats: NodeStats;
  scores: NodeScores;
  scores_at: number;
}

export interface NodeScore { pct: number; level?: string; rank?: string; passed?: number; total?: number }
export interface NodeScores { health?: NodeScore; security?: NodeScore; performance?: NodeScore }

export interface AuditEntry {
  id: number; ts: number; operator: string; action: string;
  target: string; detail: string; ip: string; success: boolean;
}

export interface Credential {
  id: number; name: string; notes: string; created_at: number;
  created_by: string; rotated_at: number; node_count: number;
}

export interface CertInfo {
  fingerprint: string; subject: string; issuer: string; not_after: string; self_signed: boolean;
}

/** A server found by discovery or read from an import file (not yet enrolled). */
export interface Candidate {
  line?: number;
  name: string;
  url: string;
  fingerprint: string;
  tags: string[];
  notes: string;
  error?: string;
  cert?: CertInfo;
  is_webux: boolean;
  existing?: string;
}

/** A saved network discovery scan that reruns on the Settings interval. */
export interface DiscoveryJob {
  id: number;
  name: string;
  targets: string;
  ports: number[];
  enabled: boolean;
  created_at: number;
  created_by: string;
  last_run_at: number;
  last_status: '' | 'ok' | 'partial' | 'error';
  last_error?: string;
  last_seconds: number;
  last_scanned: number;
  last_responding: number;
  last_webux: number;
  new: number;
  running: boolean;
  next_run_at: number;
  results?: Candidate[];
}

export interface IdPSettings { issuer: string; client_id: string; has_secret: boolean; hosted_domain?: string }

export interface AppSettings {
  discovery: { interval_minutes: number; default_interval_minutes: number };
  mfa: {
    provider: 'local' | 'okta' | 'google';
    public_url: string;
    email_domain: string;
    okta: IdPSettings;
    google: IdPSettings;
  };
  mfa_info: { callback_url: string; operators: number; operators_on_idp: number };
}
