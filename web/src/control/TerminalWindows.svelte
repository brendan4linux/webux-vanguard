<script lang="ts">
  // Floating remote-terminal windows: drag by the title bar, minimize to the
  // dock, maximize, hide (keeps the shell running) and restore.
  import TermView from './TermView.svelte';
  import { terminals, setMode, restore, closeTerminal, type TermWindow } from './terminals.svelte';

  // Window positions (normal mode), by key.
  let pos = $state<Record<number, { x: number; y: number }>>({});
  let status = $state<Record<number, boolean>>({});
  let showHidden = $state(false);

  const W = 780, H = 460;

  function defaultPos(i: number) {
    const off = (i % 5) * 28;
    return {
      x: Math.max(16, window.innerWidth - W - 32 - off),
      y: Math.max(64, window.innerHeight - H - 72 - off),
    };
  }

  // New windows start bottom-right, cascading.
  $effect(() => {
    terminals.list.forEach((t, i) => { if (!pos[t.key]) pos[t.key] = defaultPos(i); });
  });

  let minimized = $derived(terminals.list.filter(t => t.mode === 'minimized'));
  let hidden = $derived(terminals.list.filter(t => t.mode === 'hidden'));

  function dockIndex(t: TermWindow) { return minimized.findIndex(m => m.key === t.key); }

  function styleFor(t: TermWindow, i: number) {
    if (t.mode === 'maximized') return 'inset: 60px 12px 12px 232px;';
    if (t.mode === 'minimized') {
      const right = 12 + dockIndex(t) * 250 + (hidden.length ? 150 : 0);
      return `right:${right}px; bottom:12px; width:240px; height:auto;`;
    }
    const p = pos[t.key] ?? defaultPos(i);
    return `left:${p.x}px; top:${p.y}px; width:${W}px; height:${H}px;`;
  }

  // ── drag ──
  let drag: { key: number; dx: number; dy: number } | null = null;
  function startDrag(e: PointerEvent, t: TermWindow) {
    if (t.mode !== 'normal' || (e.target as HTMLElement).closest('button')) return;
    const p = pos[t.key];
    drag = { key: t.key, dx: e.clientX - p.x, dy: e.clientY - p.y };
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    terminals.focused = t.key;
  }
  function onDrag(e: PointerEvent) {
    if (!drag) return;
    pos[drag.key] = {
      x: Math.min(Math.max(0, e.clientX - drag.dx), window.innerWidth - 120),
      y: Math.min(Math.max(0, e.clientY - drag.dy), window.innerHeight - 40),
    };
  }
  function endDrag() { drag = null; }

  function titleDblClick(t: TermWindow) {
    if (t.mode === 'minimized') restore(t.key);
    else setMode(t.key, t.mode === 'maximized' ? 'normal' : 'maximized');
  }

  function close(t: TermWindow) {
    if (status[t.key] && !confirm(`Close the terminal on ${t.nodeName}? Its shell will end.`)) return;
    closeTerminal(t.key);
  }
</script>

{#each terminals.list as t, i (t.key)}
  <div class="term-win mode-{t.mode}" class:focused={terminals.focused === t.key}
    style={styleFor(t, i)} role="dialog" aria-label="Terminal on {t.nodeName}" tabindex="-1"
    onpointerdown={() => { if (t.mode !== 'minimized' && t.mode !== 'hidden') terminals.focused = t.key; }}>
    <div class="term-title" role="toolbar" tabindex="-1"
      onpointerdown={(e) => startDrag(e, t)} onpointermove={onDrag} onpointerup={endDrag}
      ondblclick={() => titleDblClick(t)}>
      <span class="dot {status[t.key] ? 'dot-green' : 'dot-gray'}"></span>
      <span class="term-name mono">▮ {t.nodeName}</span>
      <span class="term-actions">
        {#if t.mode === 'minimized'}
          <button class="tbtn" title="Restore" onclick={() => restore(t.key)}>▴</button>
        {:else}
          <button class="tbtn" title="Minimize" onclick={() => setMode(t.key, 'minimized')}>▁</button>
          {#if t.mode === 'maximized'}
            <button class="tbtn" title="Restore size" onclick={() => setMode(t.key, 'normal')}>❐</button>
          {:else}
            <button class="tbtn" title="Maximize" onclick={() => setMode(t.key, 'maximized')}>☐</button>
          {/if}
        {/if}
        <button class="tbtn" title="Hide (keeps the shell running)" onclick={() => setMode(t.key, 'hidden')}>◌</button>
        <button class="tbtn close" title="Close terminal" onclick={() => close(t)}>✕</button>
      </span>
    </div>
    <div class="term-body">
      <TermView nodeId={t.nodeId} visible={t.mode === 'normal' || t.mode === 'maximized'}
        onstatus={(c) => (status[t.key] = c)} />
    </div>
  </div>
{/each}

{#if hidden.length}
  <div class="hidden-dock">
    {#if showHidden}
      <div class="hidden-menu card">
        <div class="hidden-head">Hidden terminals</div>
        {#each hidden as t (t.key)}
          <button class="hidden-item" onclick={() => { restore(t.key); showHidden = hidden.length > 1; }}>
            <span class="dot {status[t.key] ? 'dot-green' : 'dot-gray'}"></span>
            <span class="mono">{t.nodeName}</span>
            <span class="restore">Restore</span>
          </button>
        {/each}
      </div>
    {/if}
    <button class="btn hidden-pill" title="Show hidden terminals" onclick={() => (showHidden = !showHidden)}>
      ▮ {hidden.length} hidden
    </button>
  </div>
{/if}

<style>
.term-win {
  position: fixed; z-index: 60;
  display: flex; flex-direction: column;
  background: var(--bg-base);
  border: 1px solid var(--border-strong, rgba(99,140,255,0.28));
  border-radius: var(--r-lg);
  box-shadow: 0 18px 48px rgba(0,0,0,0.55);
  overflow: hidden;
}
.term-win.focused { z-index: 61; border-color: var(--accent); }
.term-win.mode-hidden { display: none; }
.term-win.mode-minimized .term-body { display: none; }
.term-win.mode-maximized { border-radius: var(--r-md); }

.term-title {
  display: flex; align-items: center; gap: 0.5rem;
  height: 32px; padding: 0 0.4rem 0 0.7rem;
  background: var(--bg-raised); border-bottom: 1px solid var(--border-subtle);
  cursor: grab; user-select: none; touch-action: none;
}
.mode-maximized .term-title, .mode-minimized .term-title { cursor: default; }
.mode-minimized .term-title { border-bottom: none; }
.term-name { flex: 1; font-size: 0.75rem; color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.term-actions { display: flex; gap: 0.1rem; }
.tbtn {
  width: 26px; height: 22px; display: inline-flex; align-items: center; justify-content: center;
  background: none; border: 1px solid transparent; border-radius: var(--r-sm);
  color: var(--text-secondary); cursor: pointer; font-size: 0.72rem;
}
.tbtn:hover { background: var(--bg-hover); color: var(--text-primary); border-color: var(--border-default); }
.tbtn.close:hover { color: var(--red); border-color: var(--red); }
.term-body { position: relative; flex: 1; min-height: 0; }

.dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }

.hidden-dock { position: fixed; right: 12px; bottom: 12px; z-index: 62; display: flex; flex-direction: column; align-items: flex-end; gap: 0.4rem; }
.hidden-pill { font-size: 0.72rem; padding: 0.3rem 0.7rem; box-shadow: 0 6px 18px rgba(0,0,0,0.45); }
.hidden-menu { padding: 0.4rem; min-width: 230px; }
.hidden-head { font-size: 0.65rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-tertiary); padding: 0.2rem 0.4rem 0.35rem; }
.hidden-item {
  display: flex; align-items: center; gap: 0.5rem; width: 100%;
  background: none; border: none; border-radius: var(--r-sm); padding: 0.35rem 0.4rem;
  color: var(--text-primary); cursor: pointer; font-size: 0.78rem; text-align: left;
}
.hidden-item:hover { background: var(--bg-hover); }
.hidden-item .mono { flex: 1; }
.hidden-item .restore { font-size: 0.68rem; color: var(--accent); }
</style>
