<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type Operator } from '$lib/api';
  import { ago } from '$lib/format';
  import { session } from '$lib/session.svelte';

  let ops = $state<Operator[]>([]);
  let loading = $state(true);
  let error = $state('');
  let notice = $state('');
  let pending = $state<{ id: number; action: 'delete' | 'reset' } | null>(null);

  let open = $state(false);
  let form = $state({ username: '', password: '', role: 'operator' });
  let formError = $state('');
  let busy = $state(false);

  // Identity at the external 2FA provider (Settings → Two-factor authentication)
  let mfa = $state<{ provider: string; email_domain: string } | null>(null);
  let linking = $state<{ id: number; email: string } | null>(null);

  async function saveLink(o: Operator) {
    if (!linking) return;
    error = ''; notice = '';
    try {
      await api.put(`/api/operators/${o.id}/idp-email`, { email: linking.email });
      notice = linking.email ? `${o.username} will sign in as ${linking.email.toLowerCase()}.` : `Unlinked ${o.username}.`;
      linking = null;
    } catch (e: any) { error = e.message; }
    await load();
  }

  async function load() {
    try { ops = await api.get<Operator[]>('/api/operators'); error = ''; }
    catch (e: any) { error = e.message; }
    finally { loading = false; }
  }
  onMount(() => {
    load();
    api.get<{ mfa: { provider: string; email_domain: string } }>('/api/settings').then(r => (mfa = r.mfa)).catch(() => {});
  });
  let idpLabel = $derived(mfa?.provider === 'okta' ? 'Okta' : mfa?.provider === 'google' ? 'Google' : '');

  async function create() {
    busy = true; formError = '';
    try {
      await api.post('/api/operators', form);
      open = false;
      notice = `Created ${form.username}. Give them the password through a separate channel; they will set up 2FA at first sign-in.`;
      await load();
    } catch (e: any) { formError = e.message; }
    finally { busy = false; }
  }

  async function update(o: Operator, patch: Partial<Operator>) {
    error = ''; notice = '';
    try { await api.put(`/api/operators/${o.id}`, { role: patch.role ?? o.role, disabled: patch.disabled ?? o.disabled }); }
    catch (e: any) { error = e.message; }
    await load();
  }

  async function confirm(o: Operator) {
    if (!pending) return;
    error = ''; notice = '';
    try {
      if (pending.action === 'delete') { await api.delete(`/api/operators/${o.id}`); notice = `Deleted ${o.username}.`; }
      else { await api.post(`/api/operators/${o.id}/reset-2fa`); notice = `${o.username} must set up 2FA again at next sign-in.`; }
    } catch (e: any) { error = e.message; }
    pending = null;
    await load();
  }
</script>

<div class="page-header">
  <div>
    <h1>Operators</h1>
    <div class="subtitle">Server accounts appear after their first sign-in · 2FA is mandatory for everyone{#if idpLabel} · {idpLabel} sign-in for linked accounts{/if}</div>
  </div>
  <div class="actions">
    <button class="btn btn-primary" onclick={() => { form = { username: '', password: '', role: 'operator' }; formError = ''; open = true; }}>+ Add local account</button>
  </div>
</div>

{#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}
{#if notice}<div class="alert alert-info" style="margin-bottom:1rem">{notice}</div>{/if}

<div class="card" style="padding:0">
  {#if loading}
    <div class="skeleton" style="height:100px;margin:1rem"></div>
  {:else}
    <table class="data-table">
      <thead><tr><th>Username</th><th>Sign-in</th><th>Role</th><th>2FA</th>{#if idpLabel}<th>{idpLabel} account</th>{/if}<th>Status</th><th>Last sign-in</th><th></th></tr></thead>
      <tbody>
        {#each ops as o (o.id)}
          {@const self = o.id === session.operator?.id}
          <tr>
            <td class="mono" style="color:var(--text-primary)">{o.username}{#if self} <span class="badge badge-gray">you</span>{/if}</td>
            <td>{#if o.source === 'pam'}<span class="badge badge-blue" title="Linux account on this server, checked through PAM and the access group">server</span>{:else}<span class="badge badge-gray" title="Vanguard-only account with its own password">local</span>{/if}</td>
            <td>
              <select class="input" style="width:auto;padding:0.2rem 0.4rem" value={o.role} disabled={self}
                onchange={(e) => update(o, { role: (e.currentTarget as HTMLSelectElement).value as Operator['role'] })}>
                <option value="operator">operator</option>
                <option value="admin">admin</option>
              </select>
            </td>
            <td>
              {#if idpLabel && (o.idp_email || mfa?.email_domain)}<span class="badge badge-blue">{idpLabel}</span>
              {:else if o.totp_enabled}<span class="badge badge-green">authenticator</span>
              {:else}<span class="badge badge-yellow">pending enrollment</span>{/if}
            </td>
            {#if idpLabel}
              <td class="mono" style="white-space:nowrap">
                {#if linking?.id === o.id}
                  <input class="input link-input" bind:value={linking.email} placeholder="name@example.com"
                    onkeydown={(e) => e.key === 'Enter' && saveLink(o)} />
                  <button class="btn btn-ghost" onclick={() => saveLink(o)}>Save</button>
                  <button class="btn btn-ghost" onclick={() => (linking = null)}>Cancel</button>
                {:else}
                  {#if o.idp_email}{o.idp_email}
                  {:else if mfa?.email_domain}<span class="dim" title="Default email domain from Settings">{o.username.toLowerCase()}@{mfa.email_domain}</span>
                  {:else}<span class="dim">not linked</span>{/if}
                  <button class="btn btn-ghost btn-sm" onclick={() => (linking = { id: o.id, email: o.idp_email })}>{o.idp_email ? 'Edit' : 'Link'}</button>
                {/if}
              </td>
            {/if}
            <td>{#if o.disabled}<span class="badge badge-red">disabled</span>{:else}<span class="badge badge-green">active</span>{/if}</td>
            <td>{ago(o.last_login_at)}</td>
            <td style="text-align:right;white-space:nowrap">
              {#if !self}
                {#if pending?.id === o.id}
                  <button class="btn btn-danger" onclick={() => confirm(o)}>Confirm {pending.action === 'delete' ? 'delete' : '2FA reset'}</button>
                  <button class="btn btn-ghost" onclick={() => (pending = null)}>Cancel</button>
                {:else}
                  <button class="btn btn-ghost" onclick={() => update(o, { disabled: !o.disabled })}>{o.disabled ? 'Enable' : 'Disable'}</button>
                  {#if o.totp_enabled}<button class="btn btn-ghost" onclick={() => (pending = { id: o.id, action: 'reset' })}>Reset 2FA</button>{/if}
                  <button class="btn btn-ghost btn-danger" onclick={() => (pending = { id: o.id, action: 'delete' })}>Delete</button>
                {/if}
              {/if}
            </td>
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
      <h2>Add operator</h2>
      {#if formError}<div class="alert alert-error" style="margin-bottom:0.875rem">{formError}</div>{/if}
      <div class="form-grid">
        <div class="field"><label for="o-user">Username</label><input id="o-user" class="input" bind:value={form.username} autocomplete="off" /></div>
        <div class="field">
          <label for="o-pass">Initial password</label>
          <input id="o-pass" type="password" class="input" bind:value={form.password} autocomplete="new-password" />
          <span class="hint">At least 12 characters. They can change it under Account.</span>
        </div>
        <div class="field">
          <label for="o-role">Role</label>
          <select id="o-role" class="input" bind:value={form.role}>
            <option value="operator">operator: view fleet, poll servers</option>
            <option value="admin">admin: also manage servers, operators and audit log</option>
          </select>
        </div>
      </div>
      <div class="modal-actions">
        <button class="btn" onclick={() => (open = false)}>Cancel</button>
        <button class="btn btn-primary" onclick={create} disabled={busy}>Create</button>
      </div>
    </div>
  </div>
{/if}

<style>
.link-input { width: 14rem; padding: 0.2rem 0.45rem; font-size: 0.8rem; display: inline-block; }
.dim { color: var(--text-tertiary); }
.btn-sm { padding: 0.15rem 0.45rem; font-size: 0.72rem; }
</style>
