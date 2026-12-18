<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type FleetNode } from '$lib/api';
  import { ago, pct, uptime, statusDot, statusBadge, scoreClass } from '$lib/format';
  import { isAdmin, noteFleet } from '$lib/session.svelte';
  import ControlPanel from '../control/ControlPanel.svelte';

  let nodes = $state<FleetNode[]>([]);
  let loading = $state(true);
  let error = $state('');
  let query = $state('');
  let tag = $state('');
  let polling = $state<Record<number, boolean>>({});
  let lowCodes = $state(sessionStorage.getItem('vanguard_low_codes'));

  async function load() {
    try { nodes = await api.get<FleetNode[]>('/api/nodes'); noteFleet(nodes); error = ''; }
    catch (e: any) { error = e.message; }
    finally { loading = false; }
  }

  async function poll(n: FleetNode) {
    polling[n.id] = true;
    try {
      const updated = await api.post<FleetNode>(`/api/nodes/${n.id}/poll`);
      nodes = nodes.map(x => (x.id === n.id ? updated : x));
    } catch (e: any) { error = e.message; }
    finally { polling[n.id] = false; }
  }

  let connecting = $state<Record<number, boolean>>({});

  // Sign in to the node's own Webux in a new tab. The tab is opened before the
  // request so popup blockers allow it, then pointed at the one-time link.
  async function connect(n: FleetNode) {
    const tab = window.open('about:blank', '_blank');
    connecting[n.id] = true; error = '';
    try {
      const r = await api.post<{ url: string }>(`/api/nodes/${n.id}/connect`);
      if (tab) { tab.opener = null; tab.location.href = r.url; }
      else window.location.href = r.url;
    } catch (e: any) {
      tab?.close();
      error = `Connect to ${n.name}: ${e.message}`;
    } finally { connecting[n.id] = false; }
  }

  // Control panel: drive this server's Webux from here, without signing in.
  let controlId = $state<number | null>(null);
  let controlNode = $derived(nodes.find(n => n.id === controlId) ?? null);

  const scoreRows = (n: FleetNode) => [
    { key: 'HEALTH', title: 'System health checks', s: n.scores?.health },
    { key: 'SECURITY', title: 'Security hardening score', s: n.scores?.security },
    { key: 'PERF', title: 'Performance tuning score', s: n.scores?.performance },
  ].filter(r => r.s);

  onMount(() => {
    load();
    const t = setInterval(load, 15_000);
    return () => clearInterval(t);
  });

  let allTags = $derived([...new Set(nodes.flatMap(n => n.tags))].sort());
  let filtered = $derived(nodes.filter(n => {
    if (tag && !n.tags.includes(tag)) return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return [n.name, n.url, n.info?.hostname, n.info?.distro, ...n.tags]
      .some(v => v?.toLowerCase().includes(q));
  }));
  let counts = $derived({
    total: nodes.length,
    online: nodes.filter(n => n.status === 'online').length,
    offline: nodes.filter(n => n.status === 'offline').length,
    error: nodes.filter(n => n.status === 'error').length,
  });
</script>

<div class="page-header">
  <div>
    <h1>Fleet overview</h1>
    <div class="subtitle">read-only status of every enrolled Webux server</div>
  </div>
  <div class="actions">
    <button class="btn" onclick={load}>↻ Refresh</button>
    {#if isAdmin()}<a class="btn btn-primary" href="#/nodes">+ Add server</a>{/if}
  </div>
</div>

{#if lowCodes}
  <div class="alert alert-warn" style="margin-bottom:1rem">
    You signed in with a recovery code and have {lowCodes} left.
    <a href="#/account" onclick={() => { sessionStorage.removeItem('vanguard_low_codes'); lowCodes = null; }}>Generate new codes</a>.
  </div>
{/if}
{#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}

<div class="stat-row">
  <div class="card stat"><span class="stat-label">Servers</span><span class="stat-value">{counts.total}</span></div>
  <div class="card stat"><span class="stat-label">Online</span><span class="stat-value" style="color:var(--green)">{counts.online}</span></div>
  <div class="card stat"><span class="stat-label">Offline</span><span class="stat-value" style="color:var(--red)">{counts.offline}</span></div>
  <div class="card stat"><span class="stat-label">Errors</span><span class="stat-value" style="color:var(--yellow)">{counts.error}</span></div>
</div>

<div class="filters">
  <input class="search-input" placeholder="Filter by name, host, distro or tag…" bind:value={query} />
  {#if allTags.length}
    <div class="tags">
      <button class="badge {tag === '' ? 'badge-green' : 'badge-gray'} tag-btn" onclick={() => (tag = '')}>all</button>
      {#each allTags as t}
        <button class="badge {tag === t ? 'badge-green' : 'badge-gray'} tag-btn" onclick={() => (tag = tag === t ? '' : t)}>{t}</button>
      {/each}
    </div>
  {/if}
</div>

{#if loading}
  <div class="grid">{#each Array(3) as _}<div class="skeleton" style="height:170px"></div>{/each}</div>
{:else if nodes.length === 0}
  <div class="card empty">
    No servers enrolled yet.
    {#if isAdmin()}<br /><a href="#/nodes">Add your first Webux server</a>{/if}
  </div>
{:else if filtered.length === 0}
  <div class="card empty">No servers match this filter.</div>
{:else}
  <div class="grid">
    {#each filtered as n (n.id)}
      {@const cpu = Math.round(n.stats?.cpu_percent ?? 0)}
      {@const mem = pct(n.stats?.mem_used_mb, n.stats?.mem_total_mb)}
      {@const disk = pct(n.stats?.disk_used_gb, n.stats?.disk_total_gb)}
      <div class="card node">
        <div class="node-head">
          <span class="dot {statusDot[n.status]}"></span>
          <span class="node-name mono">{n.name}</span>
          <span class="badge {statusBadge[n.status]}">{n.status}</span>
          {#if isAdmin()}
            <button class="btn connect" title="Sign in to this server's Webux as yourself, in a new tab"
              onclick={() => connect(n)} disabled={connecting[n.id]}>
              {connecting[n.id] ? 'Connecting…' : 'Connect ↗'}
            </button>
            <button class="btn connect" title="Manage this server from here: services, users, firewall, packages, terminal…"
              onclick={() => (controlId = n.id)}>Control</button>
          {/if}
          <button class="btn btn-ghost poll" title="Poll now" onclick={() => poll(n)} disabled={polling[n.id]}>
            {polling[n.id] ? '…' : '↻'}
          </button>
        </div>
        <div class="node-sub mono">
          {n.info?.hostname ?? new URL(n.url).host}
          {#if n.info?.distro}· {n.info.distro}{/if}
          {#if n.info?.arch}· {n.info.arch}{/if}
        </div>

        {#if n.status === 'online' || n.last_seen_at}
          <div class="meters">
            <div class="meter"><span>CPU</span><div class="bar"><div style="width:{cpu}%" class:hot={cpu > 85}></div></div><span class="mono">{cpu}%</span></div>
            <div class="meter"><span>MEM</span><div class="bar"><div style="width:{mem}%" class:hot={mem > 85}></div></div><span class="mono">{mem}%</span></div>
            <div class="meter"><span>DISK</span><div class="bar"><div style="width:{disk}%" class:hot={disk > 85}></div></div><span class="mono">{disk}%</span></div>
            {#each scoreRows(n) as r, i (r.key)}
              <div class="meter score" class:first={i === 0}
                title="{r.title}: {r.s!.pct}%{r.s!.total ? ` (${r.s!.passed}/${r.s!.total} checks pass)` : ''}{r.s!.level ? ` · ${r.s!.level}` : ''}{r.s!.rank ? ` · ${r.s!.rank}` : ''}">
                <span>{r.key}</span>
                <div class="bar"><div style="width:{r.s!.pct}%" class={scoreClass(r.s!.pct)}></div></div>
                <span class="mono">{r.s!.total ? `${r.s!.passed}/${r.s!.total}` : `${r.s!.pct}%`}</span>
              </div>
            {/each}
          </div>
        {/if}
        {#if n.last_error}<div class="node-error mono" title={n.last_error}>{n.last_error}</div>{/if}

        <div class="node-foot">
          <span>up {uptime(n.stats?.uptime_seconds)}</span>
          <span>seen {ago(n.last_seen_at)}</span>
        </div>
        {#if n.tags.length}
          <div class="tags">{#each n.tags as t}<span class="badge badge-blue">{t}</span>{/each}</div>
        {/if}
      </div>
    {/each}
  </div>
{/if}

{#if controlNode}
  <ControlPanel node={controlNode} onclose={() => (controlId = null)} />
{/if}

<style>
.stat-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.75rem; margin-bottom: 1rem; }
.stat { display: flex; flex-direction: column; gap: 0.2rem; }
.stat-label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-tertiary); }
.stat-value { font-family: var(--font-mono); font-size: 1.6rem; font-weight: 600; }

.filters { display: flex; gap: 0.75rem; align-items: center; margin-bottom: 1rem; flex-wrap: wrap; }
.filters .search-input { max-width: 340px; }
.tags { display: flex; gap: 0.35rem; flex-wrap: wrap; }
.tag-btn { border: none; cursor: pointer; }

.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 0.75rem; }
.node { display: flex; flex-direction: column; gap: 0.55rem; }
.node-head { display: flex; align-items: center; gap: 0.5rem; }
.node-name { font-weight: 600; color: var(--text-primary); flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.poll { padding: 0.15rem 0.45rem; }
.node-sub { font-size: 0.75rem; color: var(--text-tertiary); }
.meters { display: flex; flex-direction: column; gap: 0.3rem; }
.meter { display: grid; grid-template-columns: 3.9rem 1fr 2.6rem; align-items: center; gap: 0.5rem; font-size: 0.68rem; color: var(--text-tertiary); }
.meter .mono { text-align: right; color: var(--text-secondary); }
.bar { height: 5px; background: var(--bg-active); border-radius: 3px; overflow: hidden; }
.bar > div { height: 100%; background: var(--accent); border-radius: 3px; transition: width 0.3s; }
.bar > div.hot { background: var(--red); }
.meter.score.first { margin-top: 0.3rem; padding-top: 0.45rem; border-top: 1px solid var(--border-subtle); }
.bar > div.good { background: var(--accent); }
.bar > div.fair { background: var(--yellow); }
.bar > div.poor { background: var(--red); }
.connect { padding: 0.15rem 0.5rem; font-size: 0.7rem; }
.node-error { font-size: 0.7rem; color: var(--yellow); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.node-foot { display: flex; justify-content: space-between; font-size: 0.7rem; color: var(--text-tertiary); }
</style>
