<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type AppSettings } from '$lib/api';
  import { interval } from '$lib/format';

  let loading = $state(true);
  let saving = $state(false);
  let saved = $state(false);
  let error = $state('');
  let s = $state<AppSettings | null>(null);

  // Discovery
  const presets = [0, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080];
  let intervalMin = $state(360);
  let custom = $state(false);

  // 2FA
  let provider = $state<'local' | 'okta' | 'google'>('local');
  let publicUrl = $state('');
  let emailDomain = $state('');
  let oktaIssuer = $state('');
  let oktaClient = $state('');
  let oktaSecret = $state('');
  let googleClient = $state('');
  let googleSecret = $state('');
  let googleHd = $state('');
  let copied = $state(false);

  function fill(v: AppSettings) {
    s = v;
    intervalMin = v.discovery.interval_minutes;
    custom = !presets.includes(intervalMin);
    provider = v.mfa.provider;
    publicUrl = v.mfa.public_url;
    emailDomain = v.mfa.email_domain;
    oktaIssuer = v.mfa.okta.issuer;
    oktaClient = v.mfa.okta.client_id;
    googleClient = v.mfa.google.client_id;
    googleHd = v.mfa.google.hosted_domain ?? '';
    oktaSecret = ''; googleSecret = '';
  }

  onMount(async () => {
    try { fill(await api.get<AppSettings>('/api/settings')); }
    catch (e: any) { error = e.message; }
    finally { loading = false; }
  });

  async function save() {
    saving = true; saved = false; error = '';
    try {
      fill(await api.put<AppSettings>('/api/settings', {
        discovery: { interval_minutes: Number(intervalMin) || 0 },
        mfa: {
          provider, public_url: publicUrl, email_domain: emailDomain,
          okta: { issuer: oktaIssuer, client_id: oktaClient, client_secret: oktaSecret, hosted_domain: '' },
          google: { issuer: '', client_id: googleClient, client_secret: googleSecret, hosted_domain: googleHd },
        },
      }));
      saved = true;
      setTimeout(() => (saved = false), 3000);
    } catch (e: any) { error = e.message; }
    finally { saving = false; }
  }

  let callbackUrl = $derived(
    (publicUrl.trim().replace(/\/+$/, '') || window.location.origin) + '/api/auth/oidc/callback');

  async function copyCallback() {
    try { await navigator.clipboard.writeText(callbackUrl); copied = true; setTimeout(() => (copied = false), 1500); } catch { /* ignore */ }
  }

  const providers = [
    { id: 'local',  label: 'Authenticator app', desc: 'Vanguard’s own TOTP codes + recovery codes (default)' },
    { id: 'okta',   label: 'Okta',              desc: 'Sign in at your Okta org; its MFA policy applies' },
    { id: 'google', label: 'Google',            desc: 'Sign in with a Google / Workspace account' },
  ] as const;
</script>

<div class="settings-page">
  <div class="page-header">
    <div>
      <h1>Settings</h1>
      <p class="subtitle">Vanguard-wide options · changes apply immediately and are recorded in the audit log</p>
    </div>
    <div class="actions">
      <button class="btn btn-primary" onclick={save} disabled={saving || loading}
        style={saved ? 'background:var(--green);border-color:var(--green)' : ''}>
        {saving ? 'Saving…' : saved ? '✓ Saved' : 'Save settings'}
      </button>
    </div>
  </div>

  {#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}

  {#if loading}
    {#each [1, 2] as _}<div class="card skeleton" style="height:140px;margin-bottom:0.75rem"></div>{/each}
  {:else if s}
    <!-- Discovery -->
    <div class="card settings-section">
      <h2 class="section-title">Network discovery</h2>
      <div class="form-grid">
        <div class="form-row">
          <label for="s-int">Rerun saved discovery jobs every</label>
          {#if custom}
            <div style="display:flex;gap:0.5rem;align-items:center">
              <input id="s-int" class="search-input mono" type="number" min="15" max="10080" bind:value={intervalMin} style="width:7rem" />
              <span class="field-hint" style="margin:0">minutes</span>
              <button class="btn btn-ghost" onclick={() => { custom = false; intervalMin = s!.discovery.default_interval_minutes; }}>Presets</button>
            </div>
          {:else}
            <select id="s-int" class="search-input" bind:value={intervalMin}
              onchange={(e) => { if ((e.currentTarget as HTMLSelectElement).value === '-1') { custom = true; intervalMin = 90; } }}>
              {#each presets as p}
                <option value={p}>{p === 0 ? 'Never (manual runs only)' : interval(p)}{p === s.discovery.default_interval_minutes ? ' (default)' : ''}</option>
              {/each}
              <option value={-1}>Custom…</option>
            </select>
          {/if}
          <span class="field-hint">Applies to every job on <a href="#/bulk">Bulk Add → Network discovery</a>. 15 minutes to 7 days.</span>
        </div>
      </div>
    </div>

    <!-- 2FA -->
    <div class="card settings-section">
      <h2 class="section-title">Two-factor authentication</h2>
      <p class="section-text">After the password (or Linux account) check, operators finish signing in with:</p>
      <div class="provider-grid">
        {#each providers as p}
          <label class="provider" class:active={provider === p.id}>
            <input type="radio" name="provider" value={p.id} bind:group={provider} />
            <span class="p-label">{p.label}</span>
            <span class="p-desc">{p.desc}</span>
          </label>
        {/each}
      </div>

      {#if provider !== 'local'}
        <div class="form-grid" style="margin-top:1rem">
          {#if provider === 'okta'}
            <div class="form-row" style="grid-column:1/-1">
              <label for="o-iss">Okta issuer URL</label>
              <input id="o-iss" class="search-input mono" bind:value={oktaIssuer} placeholder="https://acme.okta.com/oauth2/default" />
              <span class="field-hint">Your org URL, or an authorization server (Security → API in the Okta admin console).</span>
            </div>
            <div class="form-row">
              <label for="o-cid">Client ID</label>
              <input id="o-cid" class="search-input mono" bind:value={oktaClient} autocomplete="off" />
            </div>
            <div class="form-row">
              <label for="o-sec">Client secret</label>
              <input id="o-sec" class="search-input mono" type="password" bind:value={oktaSecret} autocomplete="new-password"
                placeholder={s.mfa.okta.has_secret ? '•••••••• saved (leave blank to keep)' : ''} />
            </div>
          {:else}
            <div class="form-row">
              <label for="g-cid">OAuth client ID</label>
              <input id="g-cid" class="search-input mono" bind:value={googleClient} placeholder="…apps.googleusercontent.com" autocomplete="off" />
            </div>
            <div class="form-row">
              <label for="g-sec">Client secret</label>
              <input id="g-sec" class="search-input mono" type="password" bind:value={googleSecret} autocomplete="new-password"
                placeholder={s.mfa.google.has_secret ? '•••••••• saved (leave blank to keep)' : ''} />
            </div>
            <div class="form-row">
              <label for="g-hd">Workspace domain (optional)</label>
              <input id="g-hd" class="search-input mono" bind:value={googleHd} placeholder="example.com" />
              <span class="field-hint">Only accept accounts managed by this Google Workspace.</span>
            </div>
          {/if}

          <div class="form-row" style="grid-column:1/-1">
            <label for="cb">Redirect URI to register with {provider === 'okta' ? 'Okta (Sign-in redirect URI)' : 'Google (Authorized redirect URI)'}</label>
            <div style="display:flex;gap:0.5rem">
              <input id="cb" class="search-input mono" readonly value={callbackUrl} style="flex:1" />
              <button class="btn btn-ghost" onclick={copyCallback}>{copied ? '✓ Copied' : 'Copy'}</button>
            </div>
          </div>
          <div class="form-row">
            <label for="pub">Vanguard public URL (optional)</label>
            <input id="pub" class="search-input mono" bind:value={publicUrl} placeholder={window.location.origin} />
            <span class="field-hint">Set this if operators reach Vanguard by a different name than this browser.</span>
          </div>
          <div class="form-row">
            <label for="dom">Default email domain (optional)</label>
            <input id="dom" class="search-input mono" bind:value={emailDomain} placeholder="example.com" />
            <span class="field-hint">Operators without a linked email sign in as <code>username@domain</code>.</span>
          </div>
        </div>

        <div class="auth-info" style="margin-top:1rem">
          {#if s.mfa.provider === provider}
            <span class="badge {s.mfa_info.operators_on_idp ? 'badge-green' : 'badge-yellow'}">{s.mfa_info.operators_on_idp} of {s.mfa_info.operators}</span>
            <span class="info-text">operators use {provider === 'okta' ? 'Okta' : 'Google'}. The rest have no linked email and keep using
              authenticator codes; link them on the <a href="#/operators">Operators</a> page.</span>
          {:else}
            <span class="badge badge-blue">next</span>
            <span class="info-text">After saving, link each operator to their {provider === 'okta' ? 'Okta' : 'Google'} email on the
              <a href="#/operators">Operators</a> page (or set a default domain). Until then they keep using authenticator codes.</span>
          {/if}
        </div>
        <p class="field-hint" style="margin-top:0.75rem">Locked out? On the Vanguard host run <code>vanguard admin local-2fa</code> to switch back to authenticator codes.</p>
      {/if}
    </div>
  {/if}
</div>

<style>
/* Mirrors webux web/src/routes/Settings.svelte */
.settings-page { max-width: 800px; padding-bottom: 4rem; }
.settings-section { margin-bottom: 0.75rem; padding: 1.25rem; }
.section-title { font-size: 0.9rem; font-weight: 600; margin-bottom: 1rem; color: var(--text-primary); border-bottom: 1px solid var(--border-subtle); padding-bottom: 0.5rem; }
.section-text { font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 0.75rem; }
.form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.875rem; }
.form-row { display: flex; flex-direction: column; gap: 0.3rem; }
.form-row label { font-size: 0.75rem; color: var(--text-secondary); font-weight: 500; }
.field-hint { font-size: 0.7rem; color: var(--text-tertiary); margin-top: 0.2rem; }
.field-hint code { font-size: 0.68rem; }
.search-input {
  background: var(--bg-raised); border: 1px solid var(--border-default); border-radius: var(--r-md);
  color: var(--text-primary); font-size: 0.85rem; padding: 0.45rem 0.65rem; outline: none; width: 100%;
}
.search-input:focus { border-color: var(--accent); }
.search-input[readonly] { color: var(--text-secondary); }
.auth-info { display: flex; align-items: center; gap: 0.625rem; padding: 0.75rem; background: var(--bg-raised); border-radius: var(--r-md); }
.info-text { font-size: 0.8rem; color: var(--text-secondary); }
.provider-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.5rem; }
.provider {
  display: flex; flex-direction: column; gap: 0.25rem; padding: 0.75rem; cursor: pointer;
  background: var(--bg-raised); border: 1px solid var(--border-default); border-radius: var(--r-md);
  transition: border-color 0.12s, background 0.12s; position: relative;
}
.provider:hover { border-color: var(--accent); }
.provider.active { border-color: var(--accent); background: var(--accent-dim); }
.provider input { position: absolute; opacity: 0; pointer-events: none; }
.p-label { font-family: var(--font-mono); font-size: 0.85rem; font-weight: 600; color: var(--text-primary); }
.provider.active .p-label { color: var(--accent); }
.p-desc { font-size: 0.72rem; color: var(--text-tertiary); }
@media (max-width: 720px) { .form-grid, .provider-grid { grid-template-columns: 1fr; } }
</style>
