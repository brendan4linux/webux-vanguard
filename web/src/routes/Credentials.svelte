<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type Credential } from '$lib/api';
  import { ago, dateTime } from '$lib/format';

  let creds = $state<Credential[]>([]);
  let loading = $state(true);
  let error = $state('');
  let notice = $state('');

  let open = $state(false);
  let editing = $state<Credential | null>(null);
  let form = $state({ name: '', token: '', notes: '' });
  let formError = $state('');
  let busy = $state(false);
  let confirmDelete = $state(false);

  async function load() {
    try { creds = await api.get<Credential[]>('/api/credentials'); error = ''; }
    catch (e: any) { error = e.message; }
    finally { loading = false; }
  }
  onMount(load);

  function openNew() { editing = null; form = { name: '', token: '', notes: '' }; formError = ''; confirmDelete = false; open = true; }
  function openEdit(c: Credential) { editing = c; form = { name: c.name, token: '', notes: c.notes }; formError = ''; confirmDelete = false; open = true; }

  async function save() {
    busy = true; formError = ''; notice = '';
    try {
      if (editing) {
        await api.put(`/api/credentials/${editing.id}`, form);
        if (form.token) notice = `Token for ${form.name} rotated. All ${editing.node_count} server(s) using it are being re-polled now.`;
      } else {
        await api.post('/api/credentials', form);
      }
      open = false;
      await load();
    } catch (e: any) { formError = e.message; }
    finally { busy = false; }
  }

  async function remove() {
    if (!editing) return;
    busy = true;
    try { await api.delete(`/api/credentials/${editing.id}`); open = false; await load(); }
    catch (e: any) { formError = e.message; }
    finally { busy = false; }
  }
</script>

<div class="page-header">
  <div>
    <h1>Credentials</h1>
    <div class="subtitle">shared Webux tokens · one token, many servers, rotated in one place</div>
  </div>
  <div class="actions"><button class="btn btn-primary" onclick={openNew}>+ Add credential</button></div>
</div>

{#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}
{#if notice}<div class="alert alert-info" style="margin-bottom:1rem">{notice}</div>{/if}

<div class="alert alert-warn" style="margin-bottom:1rem">
  A shared token gives full control of every server that accepts it. Anyone who gets it from one
  server (or from Vanguard) can use it on all of them, so rotate it if any server is compromised.
</div>

<div class="card" style="padding:0">
  {#if loading}
    <div class="skeleton" style="height:90px;margin:1rem"></div>
  {:else if creds.length === 0}
    <div class="empty">No shared credentials yet. Add your fleet's Webux token (e.g. the SSO bypass token) to enroll servers in bulk.</div>
  {:else}
    <table class="data-table">
      <thead><tr><th>Name</th><th>Servers</th><th>Created</th><th>Last rotated</th><th>Notes</th><th></th></tr></thead>
      <tbody>
        {#each creds as c (c.id)}
          <tr>
            <td class="mono" style="color:var(--text-primary)">{c.name}</td>
            <td>{c.node_count}</td>
            <td title={dateTime(c.created_at)}>{c.created_by} · {ago(c.created_at)}</td>
            <td>{c.rotated_at ? ago(c.rotated_at) : 'never'}</td>
            <td>{c.notes}</td>
            <td style="text-align:right"><button class="btn btn-ghost" onclick={() => openEdit(c)}>Edit / rotate</button></td>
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
      <h2>{editing ? `Edit ${editing.name}` : 'Add shared credential'}</h2>
      {#if formError}<div class="alert alert-error" style="margin-bottom:0.875rem">{formError}</div>{/if}
      <div class="form-grid">
        <div class="field"><label for="c-name">Name</label><input id="c-name" class="input" bind:value={form.name} placeholder="fleet-sso" /></div>
        <div class="field">
          <label for="c-token">{editing ? 'New token (leave blank to keep)' : 'Webux token'}</label>
          <input id="c-token" type="password" class="input" bind:value={form.token} autocomplete="off"
            placeholder="bypass_token, or a wxt_… service token" />
          <span class="hint">Sent as the X-Webux-Token header. Stored encrypted and never shown again.</span>
        </div>
        <div class="field"><label for="c-notes">Notes</label><textarea id="c-notes" class="input" bind:value={form.notes}></textarea></div>
      </div>
      <div class="modal-actions">
        {#if editing}
          {#if confirmDelete}
            <button class="btn btn-danger" onclick={remove} disabled={busy}>Confirm delete</button>
          {:else}
            <button class="btn btn-danger" style="margin-right:auto" onclick={() => (confirmDelete = true)}
              disabled={editing.node_count > 0} title={editing.node_count ? 'Move its servers to another credential first' : ''}>Delete</button>
          {/if}
        {/if}
        <button class="btn" onclick={() => (open = false)}>Cancel</button>
        <button class="btn btn-primary" onclick={save} disabled={busy}>{editing ? (form.token ? 'Rotate token' : 'Save') : 'Add'}</button>
      </div>
    </div>
  </div>
{/if}
