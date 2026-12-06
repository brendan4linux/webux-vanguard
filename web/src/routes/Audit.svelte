<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type AuditEntry } from '$lib/api';
  import { dateTime } from '$lib/format';

  let entries = $state<AuditEntry[]>([]);
  let loading = $state(true);
  let more = $state(true);
  let error = $state('');
  let operator = $state('');

  async function load(reset = true) {
    loading = true;
    try {
      const before = reset ? 0 : entries[entries.length - 1]?.id ?? 0;
      const q = new URLSearchParams({ limit: '100', ...(before ? { before: String(before) } : {}), ...(operator ? { operator } : {}) });
      const page = await api.get<AuditEntry[]>(`/api/audit?${q}`);
      entries = reset ? page : [...entries, ...page];
      more = page.length === 100;
      error = '';
    } catch (e: any) { error = e.message; }
    finally { loading = false; }
  }
  onMount(() => load());
</script>

<div class="page-header">
  <div>
    <h1>Audit log</h1>
    <div class="subtitle">every sign-in and operator action, newest first</div>
  </div>
  <div class="actions">
    <input class="search-input" style="width:200px" placeholder="Filter by operator" bind:value={operator}
      onkeydown={(e) => e.key === 'Enter' && load()} />
    <button class="btn" onclick={() => load()}>↻ Refresh</button>
  </div>
</div>

{#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}

<div class="card" style="padding:0">
  <table class="data-table">
    <thead><tr><th>Time</th><th>Operator</th><th>Action</th><th>Target</th><th>Detail</th><th>IP</th><th>Result</th></tr></thead>
    <tbody>
      {#each entries as e (e.id)}
        <tr>
          <td class="mono" style="white-space:nowrap">{dateTime(e.ts)}</td>
          <td class="mono">{e.operator}</td>
          <td class="mono" style="color:var(--text-primary)">{e.action}</td>
          <td class="mono">{e.target}</td>
          <td>{e.detail}</td>
          <td class="mono">{e.ip}</td>
          <td>{#if e.success}<span class="badge badge-green">ok</span>{:else}<span class="badge badge-red">denied</span>{/if}</td>
        </tr>
      {/each}
    </tbody>
  </table>
  {#if !loading && entries.length === 0}<div class="empty">No entries.</div>{/if}
</div>
{#if more && entries.length}
  <div style="text-align:center;margin-top:0.75rem"><button class="btn" onclick={() => load(false)} disabled={loading}>Load older</button></div>
{/if}
