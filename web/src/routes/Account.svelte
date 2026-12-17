<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '$lib/api';
  import { dateTime } from '$lib/format';
  import { session } from '$lib/session.svelte';
  import RecoveryCodes from '$components/RecoveryCodes.svelte';

  let remaining = $state<number | null>(null);

  let pw = $state({ current: '', next: '', repeat: '' });
  let pwMsg = $state(''); let pwErr = $state('');

  let totp = $state('');
  let codes = $state<string[]>([]);
  let rcErr = $state('');

  onMount(async () => {
    const r = await api.get<{ recovery_codes_remaining: number }>('/api/me').catch(() => null);
    remaining = r?.recovery_codes_remaining ?? null;
  });

  async function changePassword() {
    pwMsg = ''; pwErr = '';
    if (pw.next !== pw.repeat) { pwErr = 'New passwords do not match'; return; }
    try {
      await api.post('/api/me/password', { current: pw.current, new: pw.next });
      pw = { current: '', next: '', repeat: '' };
      pwMsg = 'Password changed. Your other sessions were signed out.';
    } catch (e: any) { pwErr = e.message; }
  }

  async function regenerate() {
    rcErr = '';
    try {
      const r = await api.post<{ recovery_codes: string[] }>('/api/me/recovery-codes', { code: totp });
      codes = r.recovery_codes; remaining = codes.length; totp = '';
      sessionStorage.removeItem('vanguard_low_codes');
    } catch (e: any) { rcErr = e.message; }
  }
</script>

<div class="page-header">
  <div>
    <h1>Account</h1>
    <div class="subtitle">{session.operator?.username} · {session.operator?.role} · last sign-in {dateTime(session.operator?.last_login_at ?? 0)}</div>
  </div>
</div>

<div class="cols">
  {#if session.operator?.source === 'pam'}
  <div class="card">
    <h3>Password</h3>
    <p class="text">You sign in with your Linux account on this server (PAM), so your password is managed there.
      Change it on the host with <code>passwd</code>.</p>
  </div>
  {:else}
  <div class="card">
    <h3>Change password</h3>
    {#if pwErr}<div class="alert alert-error">{pwErr}</div>{/if}
    {#if pwMsg}<div class="alert alert-info">{pwMsg}</div>{/if}
    <div class="form-grid">
      <div class="field"><label for="p-cur">Current password</label><input id="p-cur" type="password" class="input" bind:value={pw.current} autocomplete="current-password" /></div>
      <div class="field"><label for="p-new">New password</label><input id="p-new" type="password" class="input" bind:value={pw.next} autocomplete="new-password" /><span class="hint">At least 12 characters.</span></div>
      <div class="field"><label for="p-rep">Repeat new password</label><input id="p-rep" type="password" class="input" bind:value={pw.repeat} autocomplete="new-password" /></div>
    </div>
    <button class="btn btn-primary" style="margin-top:1rem" onclick={changePassword}>Update password</button>
  </div>
  {/if}

  <div class="card">
    <h3>Two-factor authentication</h3>
    <p class="text"><span class="badge badge-green">enabled</span> Authenticator app (TOTP).
      {#if remaining !== null}{remaining} recovery code{remaining === 1 ? '' : 's'} left.{/if}</p>
    {#if codes.length}
      <RecoveryCodes {codes} />
    {:else}
      {#if rcErr}<div class="alert alert-error">{rcErr}</div>{/if}
      <div class="field">
        <label for="rc-code">Generate new recovery codes (replaces the old set)</label>
        <div style="display:flex;gap:0.5rem">
          <input id="rc-code" class="input" style="max-width:10rem" bind:value={totp} inputmode="numeric" maxlength="6" placeholder="code from app" />
          <button class="btn" onclick={regenerate}>Generate</button>
        </div>
      </div>
    {/if}
    <p class="text" style="margin-top:1rem">Lost your device? Another admin can reset your 2FA from Operators, or run
      <code>vanguard admin reset-2fa -username {session.operator?.username}</code> on the Vanguard host.</p>
  </div>
</div>

<style>
.cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 0.75rem; align-items: start; }
.card h3 { margin-bottom: 0.875rem; }
.card .alert { margin-bottom: 0.875rem; }
.text { font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 0.875rem; }
.text code { font-size: 0.75rem; }
</style>
