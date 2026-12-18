// Webux API calls for the Control panel, sent through Vanguard to the node
// that the panel is showing. The pages ported from Webux call `api.get('/api/…')`
// and `nodeFetch('/api/…')` exactly as they call Webux itself; this module
// rewrites `/api/x` to `/api/nodes/{id}/remote/x`.
//
// Only one Control panel is open at a time, and it remounts its page when the
// node changes, so the current node is module state.

import { api as vanguard } from '$lib/api';

let nodeId = 0;

export function setNode(id: number) { nodeId = id; }
export function currentNode() { return nodeId; }

/** Vanguard URL for a Webux /api path on the current node. */
export function nodeUrl(path: string): string {
  if (!path.startsWith('/api/')) throw new Error(`not a Webux API path: ${path}`);
  return `/api/nodes/${nodeId}/remote/${path.slice(5)}`;
}

/** fetch() for a Webux /api path on the current node. */
export function nodeFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set('X-Requested-With', 'vanguard'); // Vanguard's CSRF guard
  return fetch(nodeUrl(path), { ...init, headers, credentials: 'same-origin' });
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await nodeFetch(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const text = await res.text();
    let msg = text;
    try { msg = JSON.parse(text).error ?? text; } catch { /* plain text */ }
    throw new Error(msg || `HTTP ${res.status}`);
  }
  const ct = res.headers.get('content-type') ?? '';
  if (ct.includes('application/json')) return res.json();
  return res.text() as unknown as T;
}

/** Same shape as Webux's own `api` helper. */
export const api = {
  get:    <T>(path: string)                 => request<T>('GET', path),
  post:   <T>(path: string, body?: unknown) => request<T>('POST', path, body ?? {}),
  put:    <T>(path: string, body: unknown)  => request<T>('PUT', path, body),
  delete: <T>(path: string, body?: unknown) => request<T>('DELETE', path, body),
};

/**
 * Open a page of the node's own Webux in a new tab, signed in as the current
 * operator through a one-time link. `next` is a Webux hash route such as
 * "#/files?path=/etc". The tab opens first so popup blockers allow it.
 */
export async function openInWebux(next: string, id = nodeId): Promise<void> {
  const tab = window.open('about:blank', '_blank');
  try {
    const r = await vanguard.post<{ url: string }>(`/api/nodes/${id}/connect`, { next });
    if (tab) { tab.opener = null; tab.location.href = r.url; }
    else window.location.href = r.url;
  } catch (e) {
    tab?.close();
    throw e;
  }
}
