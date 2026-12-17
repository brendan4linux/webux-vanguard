<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type Credential, type FleetNode } from '$lib/api';
  import { ago, dateTime, fingerprint, statusBadge } from '$lib/format';
  import { isAdmin, noteFleet } from '$lib/session.svelte';

  let nodes = $state<FleetNode[]>([]);
  let loading = $state(true);
  let error = $state('');

  // Add / edit modal
  let editing = $state<FleetNode | null>(null);
  let open = $state(false);
  let form = $state({ name: '', url: '', fingerprint: '', token: '', tags: '', notes: '', credential_id: null as number | null });
  let creds = $state<Credential[]>([]);
  let useShared = $state(false);
  let probe = $state<{ fingerprint: string; subject: string; issuer: string; not_after: string; self_signed: boolean } | null>(null);
  let verified = $state(false);
  let busy = $state(false);
  let formError = $state('');
  let confirmDelete = $state(false);

  async function load() {
    try { nodes = await api.get<FleetNode[]>('/api/nodes'); noteFleet(nodes); error = ''; }
    catch (e: any) { error = e.message; }
    finally { loading = false; }
  }
  onMount(async () => {
    await load();
    if (isAdmin()) creds = await api.get<Credential[]>('/api/credentials').catch(() => []);
  });

  function openAdd() {
    editing = null; probe = null; verified = false; formError = ''; confirmDelete = false;
    form = { name: '', url: 'https://', fingerprint: '', token: '', tags: '', notes: '', credential_id: creds[0]?.id ?? null };
    useShared = creds.length > 0;
    open = true;
  }

  function openEdit(n: FleetNode) {
    editing = n; probe = null; verified = true; formError = ''; confirmDelete = false;
    form = { name: n.name, url: n.url, fingerprint: n.fingerprint, token: '', tags: n.tags.join(', '), notes: n.notes,
      credential_id: n.credential_id ?? creds[0]?.id ?? null };
    useShared = n.credential_id !== null;
    open = true;
  }

  async function fetchCert() {
    busy = true; formError = ''; probe = null;
    try {
      const r = await api.post<{ url: string; cert: any }>('/api/nodes/probe', { url: form.url });
      form.url = r.url;
      probe = r.cert;
      if (form.fingerprint !== r.cert.fingerprint) verified = false;
      form.fingerprint = r.cert.fingerprint;
      // Default the name to the server's hostname (from its certificate).
      if (!form.name.trim() && r.cert.hostname) {
        form.name = r.cert.hostname.split('.')[0].replace(/[^a-zA-Z0-9._-]+/g, '-').slice(0, 63);
      }
    } catch (e: any) { formError = e.message; }
    finally { busy = false; }
  }

  async function save() {
    if (!verified) { formError = 'Confirm that you have checked the certificate fingerprint.'; return; }
    busy = true; formError = '';
    const body = {
      name: form.name, url: form.url, fingerprint: form.fingerprint,
      token: useShared ? '' : form.token, credential_id: useShared ? form.credential_id : null,
      tags: form.tags.split(',').map(t => t.trim()).filter(Boolean), notes: form.notes,
    };
    try {
      if (editing) await api.put(`/api/nodes/${editing.id}`, body);
      else await api.post('/api/nodes', body);
      open = false;
      await load();
    } catch (e: any) { formError = e.message; }
    finally { busy = false; }
  }

  async function remove() {
    if (!editing) return;
    busy = true;
    try { await api.delete(`/api/nodes/${editing.id}`); open = false; await load(); }
    catch (e: any) { formError = e.message; }
    finally { busy = false; }
  }
</script>

<div class="page-header">
  <div>
    <h1>Servers</h1>
    <div class="subtitle">enrolled Webux nodes · TLS pinned by certificate fingerprint</div>
  </div>
  <div class="actions">
    {#if isAdmin()}
      <a class="btn" href="#/bulk">⇨ Bulk add</a>
      <button class="btn btn-primary" onclick={openAdd}>+ Add server</button>
    {/if}
  </div>
</div>

{#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}

<div class="card" style="padding:0">
  {#if loading}
    <div class="skeleton" style="height:120px;margin:1rem"></div>
  {:else if nodes.length === 0}
    <div class="empty">No servers yet.{#if isAdmin()} Use “Add server” to enroll a Webux node.{/if}</div>
  {:else}
    <table class="data-table">
      <thead><tr><th>Name</th><th>Status</th><th>URL</th><th>Host</th><th>Tags</th><th>Credential</th><th>Last seen</th><th>Added</th><th></th></tr></thead>
      <tbody>
        {#each nodes as n (n.id)}
          <tr>
            <td class="mono" style="color:var(--text-primary)">{n.name}</td>
            <td><span class="badge {statusBadge[n.status]}" title={n.last_error}>{n.status}</span></td>
            <td class="mono">{n.url}</td>
            <td>{n.info?.hostname ?? '—'}</td>
            <td>{#each n.tags as t}<span class="badge badge-blue" style="margin-right:0.25rem">{t}</span>{/each}</td>
            <td class="mono">{n.credential_name || 'own token'}</td>
            <td>{ago(n.last_seen_at)}</td>
            <td title={dateTime(n.created_at)}>{n.created_by}</td>
            <td style="text-align:right">{#if isAdmin()}<button class="btn btn-ghost" onclick={() => openEdit(n)}>Edit</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="modal-backdrop" onclick={(e) => e.target === e.currentTarget && (open = false)}>
    <div class="modal" role="dialog" aria-modal="true">
      <h2>{editing ? `Edit ${editing.name}` : 'Add a Webux server'}</h2>
      {#if formError}<div class="alert alert-error" style="margin-bottom:0.875rem">{formError}</div>{/if}

      <div class="form-grid">
        <div class="field">
          <label for="n-name">Name</label>
          <input id="n-name" class="input" bind:value={form.name} placeholder="web-01" />
        </div>
        <div class="field">
          <label for="n-url">Webux URL</label>
          <div style="display:flex;gap:0.5rem">
            <input id="n-url" class="input" bind:value={form.url} placeholder="https://10.0.0.5:8989" />
            <button class="btn" onclick={fetchCert} disabled={busy}>Fetch certificate</button>
          </div>
        </div>

        <div class="field">
          <label for="n-fp">Pinned certificate fingerprint (SHA-256)</label>
          <input id="n-fp" class="input" bind:value={form.fingerprint} oninput={() => (verified = false)}
            placeholder="fetch it above, or paste from the node" />
          {#if probe}
            <div class="cert">
              <div><span class="k">Subject</span> {probe.subject}</div>
              <div><span class="k">Expires</span> {new Date(probe.not_after).toLocaleDateString()}
                {#if probe.self_signed}<span class="badge badge-yellow">self-signed</span>{/if}</div>
              <div class="fp">{fingerprint(probe.fingerprint)}</div>
            </div>
          {/if}
          <span class="hint">On the node, compare with:
            <code>openssl x509 -in /var/lib/webux/webux.crt -noout -fingerprint -sha256</code></span>
          <label class="check">
            <input type="checkbox" bind:checked={verified} />
            I have checked this fingerprint matches the server
          </label>
        </div>

        <div class="field">
          <span class="label">Webux token</span>
          <div class="seg">
            <button class:on={useShared} onclick={() => (useShared = true)} disabled={!creds.length}
              title={creds.length ? '' : 'Add one under Credentials first'}>Shared credential</button>
            <button class:on={!useShared} onclick={() => (useShared = false)}>Token for this server</button>
          </div>
          {#if useShared}
            <select class="input" bind:value={form.credential_id} aria-label="Shared credential">
              {#each creds as c}<option value={c.id}>{c.name} ({c.node_count} servers)</option>{/each}
            </select>
          {:else}
            <input id="n-token" type="password" class="input" bind:value={form.token} autocomplete="off" aria-label="Token"
              placeholder={editing && editing.credential_id === null ? 'leave blank to keep the current token' : 'X-Webux-Token value'} />
          {/if}
          <span class="hint">Stored encrypted; never shown again. A bypass token has full access to the server.</span>
        </div>
        <div class="field">
          <label for="n-tags">Tags</label>
          <input id="n-tags" class="input" bind:value={form.tags} placeholder="prod, web, eu-west" />
        </div>
        <div class="field">
          <label for="n-notes">Notes</label>
          <textarea id="n-notes" class="input" bind:value={form.notes}></textarea>
        </div>
      </div>

      <div class="modal-actions">
        {#if editing}
          {#if confirmDelete}
            <button class="btn btn-danger" onclick={remove} disabled={busy}>Confirm remove</button>
          {:else}
            <button class="btn btn-danger" style="margin-right:auto" onclick={() => (confirmDelete = true)}>Remove</button>
          {/if}
        {/if}
        <button class="btn" onclick={() => (open = false)}>Cancel</button>
        <button class="btn btn-primary" onclick={save} disabled={busy}>{editing ? 'Save' : 'Enroll server'}</button>
      </div>
    </div>
  </div>
{/if}

<style>
.cert {
  margin-top: 0.4rem; padding: 0.55rem 0.7rem; background: var(--bg-raised);
  border: 1px solid var(--border-subtle); border-radius: var(--r-md);
  font-size: 0.75rem; color: var(--text-secondary); display: flex; flex-direction: column; gap: 0.2rem;
}
.k { color: var(--text-tertiary); display: inline-block; width: 4.5rem; }
.check { display: flex; align-items: center; gap: 0.45rem; font-size: 0.78rem !important; color: var(--text-primary) !important; margin-top: 0.3rem; cursor: pointer; }
.hint code { font-size: 0.68rem; }
.seg { display: flex; gap: 0; margin-bottom: 0.35rem; }
.seg button {
  flex: 1; padding: 0.35rem 0.5rem; background: var(--bg-raised); border: 1px solid var(--border-default);
  color: var(--text-secondary); font-size: 0.78rem; cursor: pointer; font-family: var(--font-sans);
}
.seg button:first-child { border-radius: var(--r-md) 0 0 var(--r-md); }
.seg button:last-child { border-radius: 0 var(--r-md) var(--r-md) 0; border-left: none; }
.seg button.on { background: var(--accent-dim); color: var(--accent); border-color: var(--accent); }
.seg button:disabled { opacity: 0.45; cursor: not-allowed; }
</style>
