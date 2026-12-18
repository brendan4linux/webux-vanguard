export function ago(ts: number): string {
  if (!ts) return 'never';
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function dateTime(ts: number): string {
  return ts ? new Date(ts * 1000).toLocaleString() : '—';
}

export function uptime(sec?: number): string {
  if (!sec) return '—';
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600);
  return d ? `${d}d ${h}h` : `${h}h ${Math.floor((sec % 3600) / 60)}m`;
}

export function pct(used?: number, total?: number): number {
  return used && total ? Math.min(100, Math.round((used / total) * 100)) : 0;
}

/** Group a hex fingerprint as AA:BB:… for comparison with openssl output. */
export function fingerprint(fp: string): string {
  return (fp.toUpperCase().match(/.{2}/g) ?? []).join(':');
}

export const statusDot: Record<string, string> = {
  online: 'dot-green', offline: 'dot-red', error: 'dot-yellow', unknown: 'dot-gray',
};
export const statusBadge: Record<string, string> = {
  online: 'badge-green', offline: 'badge-red', error: 'badge-yellow', unknown: 'badge-gray',
};

/** Bar class for a 0–100 score where higher is better. */
export function scoreClass(p: number): string {
  return p >= 75 ? 'good' : p >= 50 ? 'fair' : 'poor';
}

/** Time until a unix timestamp, e.g. "in 5h 20m". */
export function until(ts: number): string {
  if (!ts) return '—';
  const s = Math.floor(ts - Date.now() / 1000);
  if (s <= 60) return 'due now';
  if (s < 3600) return `in ${Math.ceil(s / 60)}m`;
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  if (h < 24) return m ? `in ${h}h ${m}m` : `in ${h}h`;
  return `in ${Math.floor(h / 24)}d ${h % 24}h`;
}

/** "6 hours", "30 minutes", "1 day" for an interval in minutes. */
export function interval(min: number): string {
  if (!min) return 'off';
  if (min % 1440 === 0) return `${min / 1440} day${min === 1440 ? '' : 's'}`;
  if (min % 60 === 0) return `${min / 60} hour${min === 60 ? '' : 's'}`;
  return `${min} minutes`;
}
