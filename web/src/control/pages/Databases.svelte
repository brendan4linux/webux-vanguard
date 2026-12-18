<script lang="ts">
  import { onMount } from 'svelte';
  import { api, nodeFetch, nodeUrl, openInWebux } from '../nodeapi';

  interface DBInstance {
    driver: string; host: string; port: number;
    data_dir: string; version: string; socket: string;
    running: boolean; can_query: boolean;
  }

  let instances: DBInstance[] = $state([]);
  let loading = $state(true);
  let error = $state('');
  interface SvcCheck { id: string; label: string; pass: boolean; detail: string; fix: string; severity: string; }
  let secChecks = $state<SvcCheck[]>([]);
  let secLoading = $state(false);
  let secError = $state('');
  let secLoaded = $state(false);

  async function loadSecurity() {
    secLoading = true; secError = ''; secLoaded = false;
    try {
      const res = await nodeFetch('/api/databases/security');
      if (!res.ok) throw new Error(await res.text());
      const d = await res.json();
      secChecks = d.checks ?? [];
      secLoaded = true;
    } catch(e: any) { secError = e.message; }
    finally { secLoading = false; }
  }

  async function load() {
    loading = true; error = '';
    try {
      const res = await api.get<any>('/api/databases');
      instances = res.instances ?? [];
    } catch(e: any) { error = e.message; }
    finally { loading = false; }
  }

  // Vanguard: querying happens on the server's own Webux Databases page.
  function connect() {
    openInWebux('#/databases').catch((e: any) => error = e.message);
  }

  function driverIcon(d: string) {
    return {mysql:'🐬', postgres:'🐘', redis:'🔴', mongodb:'🍃'}[d] ?? '🗄';
  }

  onMount(load);
</script>

<div class="db-page">
  <div class="page-header">
    <div><h1>Databases</h1>
      <p class="subtitle">{instances.length} detected</p>
    </div>
    <button class="btn" onclick={load} disabled={loading}>⟳ Refresh</button>
  </div>

  {#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}

  <div class="db-layout">
    <!-- Left: detected instances -->
    <div class="db-instances">
      {#if loading}
        {#each [1,2] as _}<div class="card skeleton" style="height:80px"></div>{/each}
      {:else if instances.length === 0}
        <div class="card" style="text-align:center;padding:2rem;color:var(--text-tertiary)">
          No databases detected on well-known ports (3306, 5432, 6379, 27017)
        </div>
      {:else}
        {#each instances as inst}
          <div class="card inst-card" >
            <div class="inst-header">
              <span class="inst-icon">{driverIcon(inst.driver)}</span>
              <div>
                <div class="mono" style="font-weight:600">{inst.driver}</div>
                <div style="font-size:0.72rem;color:var(--text-tertiary)">
                  {inst.socket || inst.host + ':' + inst.port}
                </div>
              </div>
              <div style="margin-left:auto">
                {#if !inst.can_query}
                  <span class="badge badge-gray" title="Rebuild with -tags {inst.driver}">No driver</span>
                {:else}
                  <span class="badge {inst.running ? 'badge-yellow' : 'badge-gray'}">
                    {inst.running ? 'Detected' : 'Offline'}
                  </span>
                {/if}
              </div>
            </div>
            <div style="font-size:0.72rem;color:var(--text-tertiary);margin-top:0.25rem">
              {inst.version}
            </div>
            {#if inst.can_query && inst.running}
              <div style="margin-top:0.5rem">
                <button class="btn btn-primary" style="font-size:0.75rem"
                  title="Open this server's Webux Databases page to connect and run queries"
                  onclick={connect}>Connect ↗</button>
              </div>
            {:else if !inst.can_query}
              <div style="margin-top:0.375rem;font-size:0.7rem;color:var(--text-tertiary)">
                Rebuild with <code>-tags {inst.driver}</code> to enable queries
              </div>
            {/if}
          </div>
        {/each}
      {/if}
    </div>


  </div>

  <!-- MySQL/MariaDB security checks -->
  {#if instances.some(i => i.driver === 'mysql' || i.driver === 'mariadb')}
    <div class="sec-section">
      <div class="sec-header">
        <span class="sec-title">🔒 MySQL/MariaDB Security</span>
        <button class="btn btn-ghost" style="font-size:0.78rem" onclick={loadSecurity} disabled={secLoading}>
          {secLoading ? '…' : secLoaded ? '⟳ Refresh' : 'Run checks'}
        </button>
      </div>
      {#if secError}<div class="alert alert-error">{secError}</div>
      {:else if secLoaded}
        <div class="card" style="padding:0">
          {#each secChecks as c (c.id)}
            <div class="sec-row" class:sec-pass={c.pass} class:sec-fail={!c.pass}>
              <span class="sec-icon">{c.pass ? '✓' : '✗'}</span>
              <div class="sec-body">
                <div class="sec-label">{c.label}
                  <span class="badge badge-{c.severity === 'high' ? 'red' : c.severity === 'medium' ? 'yellow' : 'gray'}" style="margin-left:0.375rem;font-size:0.65rem">{c.severity}</span>
                </div>
                <div class="sec-detail">{c.pass ? c.detail : c.fix}</div>
                {#if !c.pass && c.detail}<div class="sec-found">Found: {c.detail}</div>{/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}

</div>

<style>
.db-page { max-width:1200px; padding-bottom:220px; }
.db-layout { display:flex; gap:1rem; align-items:flex-start; }
.db-instances { width:280px; flex-shrink:0; display:flex; flex-direction:column; gap:0.5rem; }
.inst-card { padding:0.875rem; cursor:default; }
.inst-header { display:flex; align-items:center; gap:0.625rem; }
.inst-icon { font-size:1.4rem; }
.sec-section { margin-top:1.25rem; }
.sec-header { display:flex; align-items:center; gap:0.75rem; margin-bottom:0.5rem; }
.sec-title { font-size:0.9rem; font-weight:600; color:var(--text-primary); }
.sec-row { display:flex; align-items:flex-start; gap:0.75rem; padding:0.75rem 1rem; border-bottom:1px solid var(--border-subtle); }
.sec-row:last-child { border-bottom:none; }
.sec-icon { font-size:0.85rem; font-weight:700; width:16px; flex-shrink:0; margin-top:0.1rem; }
.sec-pass .sec-icon { color:var(--accent); }
.sec-fail .sec-icon { color:#f87171; }
.sec-body { flex:1; min-width:0; }
.sec-label { font-size:0.82rem; font-weight:500; color:var(--text-primary); display:flex; align-items:center; flex-wrap:wrap; gap:0.25rem; }
.sec-fail .sec-label { color:#f87171; }
.sec-detail { font-size:0.74rem; color:var(--text-secondary); margin-top:0.2rem; }
.sec-found { font-size:0.7rem; color:var(--text-tertiary); margin-top:0.15rem; font-style:italic; }
</style>
