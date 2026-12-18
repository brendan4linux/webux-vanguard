// Remote terminal windows, kept at app level so a shell survives closing
// the Control panel or moving between Vanguard pages.

export type TermMode = 'normal' | 'maximized' | 'minimized' | 'hidden';

export interface TermWindow {
  key: number;
  nodeId: number;
  nodeName: string;
  mode: TermMode;
  /** mode to go back to when restored from minimized/hidden */
  restoreTo: 'normal' | 'maximized';
}

let nextKey = 1;

export const terminals = $state<{ list: TermWindow[]; focused: number }>({ list: [], focused: 0 });

/** Open a terminal on a node, or bring its existing one back. */
export function openTerminal(nodeId: number, nodeName: string) {
  const existing = terminals.list.find(t => t.nodeId === nodeId);
  if (existing) { restore(existing.key); return; }
  const key = nextKey++;
  terminals.list.push({ key, nodeId, nodeName, mode: 'normal', restoreTo: 'normal' });
  terminals.focused = key;
}

function find(key: number) { return terminals.list.find(t => t.key === key); }

export function setMode(key: number, mode: TermMode) {
  const t = find(key);
  if (!t) return;
  if (mode === 'normal' || mode === 'maximized') { t.restoreTo = mode; terminals.focused = key; }
  t.mode = mode;
}

export function restore(key: number) {
  const t = find(key);
  if (t) setMode(key, t.restoreTo);
}

export function closeTerminal(key: number) {
  terminals.list = terminals.list.filter(t => t.key !== key);
}

/** Closes every terminal (on sign-out). */
export function closeAllTerminals() { terminals.list = []; }
