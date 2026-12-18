<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { api } from '$lib/api';
  import RecoveryCodes from '$components/RecoveryCodes.svelte';

  let { onLogin }: { onLogin: () => void } = $props();

  type Step = 'password' | 'verify' | 'enrol' | 'codes' | 'idp';
  type MFAState = { mfa_method?: string; needs_enrolment?: boolean; idp_name?: string; idp_email?: string };
  let step = $state<Step>('password');
  let setupRequired = $state(false);
  let pam = $state(false);

  let username = $state('');
  let password = $state('');
  let code = $state('');
  let error = $state('');
  let loading = $state(false);

  let enrol = $state<{ secret: string; qr: string; uri: string } | null>(null);
  let showSecret = $state(false);
  let recoveryCodes = $state<string[]>([]);
  let recoveryNote = $state('');

  let focusEl = $state<HTMLInputElement>();

  // External 2FA provider (Okta / Google)
  let idpName = $state('');
  let idpEmail = $state('');

  function nextStep(m: MFAState): Step {
    if (m.mfa_method && m.mfa_method !== 'totp') {
      idpName = m.idp_name ?? 'your identity provider';
      idpEmail = m.idp_email ?? '';
      return 'idp';
    }
    return m.needs_enrolment ? 'enrol' : 'verify';
  }

  /** ?oidc=ok / ?oidc_error=… left in the hash by the IdP callback. */
  function takeOIDCResult(): { ok: boolean; error: string } {
    const q = new URLSearchParams(window.location.hash.split('?')[1] ?? '');
    const res = { ok: q.get('oidc') === 'ok', error: q.get('oidc_error') ?? '' };
    if (res.ok || res.error) history.replaceState(null, '', window.location.pathname + '#/');
    return res;
  }

  async function goto(s: Step) {
    step = s; error = ''; code = '';
    if (s === 'enrol' && !enrol) await beginEnrol();
    await tick();
    focusEl?.focus();
  }

  onMount(async () => {
    try {
      const st = await api.get<MFAState & { stage: string; setup_required?: boolean; pam?: boolean; username?: string }>('/api/auth/state');
      setupRequired = !!st.setup_required;
      pam = !!st.pam;
      const oidc = takeOIDCResult();
      if (st.stage === 'password') {
        username = st.username ?? '';
        const next = nextStep(st);
        if (next === 'idp' && oidc.ok) { await completeIdP(); return; }
        await goto(next);
        if (oidc.error) error = oidc.error;
        return;
      }
      if (oidc.error) error = oidc.error + ' Sign in again.';
    } catch { /* fall through to password */ }
    focusEl?.focus();
  });

  async function submitPassword() {
    if (!username || !password) { error = 'Username and password are required'; return; }
    loading = true; error = '';
    try {
      const r = await api.post<MFAState>('/api/auth/login', { username, password });
      password = '';
      await goto(nextStep(r));
    } catch (e: any) { error = e.message; }
    finally { loading = false; }
  }

  async function submitCode() {
    if (!code.trim()) { error = 'Enter the code from your authenticator'; return; }
    loading = true; error = '';
    try {
      const r = await api.post<{ recovery_codes_remaining?: number }>('/api/auth/2fa/verify', { code });
      if (r.recovery_codes_remaining !== undefined && r.recovery_codes_remaining <= 3) {
        sessionStorage.setItem('vanguard_low_codes', String(r.recovery_codes_remaining));
      }
      onLogin();
    } catch (e: any) {
      error = e.message;
      if (e.status === 401 && /sign in again/.test(e.message)) { step = 'password'; }
      code = '';
    } finally { loading = false; }
  }

  async function beginEnrol() {
    loading = true; error = '';
    try {
      enrol = await api.post('/api/auth/2fa/enrol/begin');
    } catch (e: any) {
      error = e.message;
      if (e.status === 401) step = 'password';
    } finally { loading = false; }
  }

  async function confirmEnrol() {
    if (!/^\d{6}$/.test(code.trim())) { error = 'Enter the 6-digit code shown in your app'; return; }
    loading = true; error = '';
    try {
      const r = await api.post<{ recovery_codes: string[] }>('/api/auth/2fa/enrol/confirm', { code: code.trim() });
      recoveryCodes = r.recovery_codes;
      step = 'codes';
    } catch (e: any) {
      error = e.message;
      if (e.status === 401 && /sign in again/.test(e.message)) { step = 'password'; enrol = null; }
      code = '';
    } finally { loading = false; }
  }

  async function startIdP() {
    loading = true; error = '';
    try {
      const r = await api.post<{ url: string }>('/api/auth/oidc/start');
      window.location.href = r.url;
    } catch (e: any) {
      error = e.message; loading = false;
      if (e.status === 401) step = 'password';
    }
  }

  async function completeIdP() {
    step = 'idp'; loading = true; error = '';
    try {
      await api.post('/api/auth/oidc/complete');
      onLogin();
    } catch (e: any) {
      error = e.message;
      if (e.status === 401 && /sign in again/.test(e.message)) step = 'password';
    } finally { loading = false; }
  }

  function startOver() {
    api.post('/api/auth/logout').catch(() => {});
    enrol = null; step = 'password'; error = ''; code = '';
  }
</script>

<div class="login-wrap">
  <div class="login-box" class:wide={step === 'enrol' || step === 'codes'}>
    <div class="login-logo"><span class="logo-w">web</span><span class="logo-ux">ux</span></div>
    <div class="login-tagline">VANGUARD · FLEET CONTROL</div>

    {#if error}<div class="login-error">{error}</div>{/if}

    {#if step === 'password'}
      {#if setupRequired}
        <div class="setup-hint">
          No operators yet. On the Vanguard host run<br />
          <code>vanguard admin create -username &lt;name&gt;</code>
        </div>
      {/if}
      {#if pam}
        <p class="pam-hint">Sign in with your account on this server.</p>
      {/if}
      <div class="field">
        <label for="lf-user">Username</label>
        <input id="lf-user" class="lf-input" bind:this={focusEl} bind:value={username}
          autocomplete="username" onkeydown={(e) => e.key === 'Enter' && submitPassword()} />
      </div>
      <div class="field">
        <label for="lf-pass">Password</label>
        <input id="lf-pass" type="password" class="lf-input" bind:value={password} placeholder="••••••••••••"
          autocomplete="current-password" onkeydown={(e) => e.key === 'Enter' && submitPassword()} />
      </div>
      <button class="lf-btn" onclick={submitPassword} disabled={loading}>
        {loading ? 'Checking…' : 'Continue'}
      </button>

    {:else if step === 'verify'}
      <div class="step-title">Two-factor authentication</div>
      <p class="step-text">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
      <div class="field">
        <label for="lf-code">Code</label>
        <input id="lf-code" class="lf-input code-input" bind:this={focusEl} bind:value={code}
          inputmode="numeric" autocomplete="one-time-code" maxlength="11" placeholder="123456"
          onkeydown={(e) => e.key === 'Enter' && submitCode()} />
      </div>
      <button class="lf-btn" onclick={submitCode} disabled={loading}>{loading ? 'Verifying…' : 'Sign in'}</button>
      <button class="link-btn" onclick={startOver}>Use a different account</button>

    {:else if step === 'enrol'}
      <div class="step-title">Set up two-factor authentication</div>
      <p class="step-text">Vanguard requires 2FA for every operator. Scan this with an authenticator app (Aegis, 1Password, Google Authenticator…), then enter the code it shows.</p>
      {#if enrol}
        <img class="qr" src={enrol.qr} alt="TOTP QR code" width="200" height="200" />
        <button class="link-btn" onclick={() => (showSecret = !showSecret)}>
          {showSecret ? 'Hide' : "Can't scan? Show"} setup key
        </button>
        {#if showSecret}<code class="secret">{enrol.secret.match(/.{1,4}/g)?.join(' ')}</code>{/if}
        <div class="field">
          <label for="lf-enrol">Code from app</label>
          <input id="lf-enrol" class="lf-input code-input" bind:this={focusEl} bind:value={code}
            inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456"
            onkeydown={(e) => e.key === 'Enter' && confirmEnrol()} />
        </div>
        <button class="lf-btn" onclick={confirmEnrol} disabled={loading}>{loading ? 'Verifying…' : 'Enable 2FA'}</button>
      {:else if loading}
        <div class="skeleton" style="width:200px;height:200px;margin:0.5rem auto"></div>
      {/if}
      <button class="link-btn" onclick={startOver}>Cancel</button>

    {:else if step === 'idp'}
      <div class="step-title">Sign in with {idpName}</div>
      <p class="step-text">Finish signing in at {idpName}{#if idpEmail}{' '}as <strong class="idp-email">{idpEmail}</strong>{/if}.
        Vanguard checks that the account matches before letting you in.</p>
      <button class="lf-btn" onclick={startIdP} disabled={loading}>
        {loading ? 'Redirecting…' : `Continue with ${idpName}`}
      </button>
      <button class="link-btn" onclick={startOver}>Use a different account</button>

    {:else if step === 'codes'}
      <div class="step-title">2FA enabled</div>
      <div style="width:100%"><RecoveryCodes codes={recoveryCodes} /></div>
      <button class="lf-btn" style="margin-top:1rem" onclick={onLogin}>I've saved them, continue</button>
    {/if}

    <div class="login-hint">Access is logged · AGPL-3.0</div>
  </div>
</div>

<style>
/* Mirrors webux web/src/routes/Login.svelte, plus the 2FA steps. */
.login-wrap {
  position: fixed; inset: 0; display: flex; align-items: center; justify-content: center;
  background: var(--bg-base);
}
.login-box {
  width: 340px; background: var(--bg-panel); border: 1px solid var(--border-default);
  border-radius: var(--r-lg); padding: 2rem 1.75rem 1.5rem;
  display: flex; flex-direction: column; align-items: center;
}
.login-box.wide { width: 420px; }
.login-logo { font-family: var(--font-mono); font-size: 2rem; font-weight: 700; letter-spacing: -0.04em; margin-bottom: 0.2rem; }
.logo-w { color: var(--text-primary); }
.logo-ux { color: var(--accent); }
.login-tagline { font-family: var(--font-mono); font-size: 0.55rem; letter-spacing: 0.22em; color: var(--text-tertiary); margin-bottom: 1.75rem; }
.login-error {
  width: 100%; background: rgba(255,80,80,0.1); border: 1px solid var(--red); color: var(--red);
  border-radius: var(--r-md); padding: 0.5rem 0.75rem; font-size: 0.8rem; margin-bottom: 1rem; text-align: center;
}
.setup-hint {
  width: 100%; font-size: 0.75rem; color: var(--yellow); background: var(--yellow-dim);
  border: 1px solid var(--yellow); border-radius: var(--r-md); padding: 0.5rem 0.75rem;
  margin-bottom: 1rem; text-align: center;
}
.setup-hint code { font-size: 0.72rem; }
.pam-hint { width: 100%; font-size: 0.75rem; color: var(--text-tertiary); margin: -0.75rem 0 1rem; text-align: center; }
.step-title { font-weight: 600; font-size: 0.95rem; margin-bottom: 0.35rem; align-self: flex-start; }
.step-text { font-size: 0.8rem; color: var(--text-secondary); margin-bottom: 1rem; align-self: flex-start; }
.field { width: 100%; display: flex; flex-direction: column; gap: 0.3rem; margin-bottom: 0.875rem; }
.field label { font-size: 0.72rem; font-weight: 500; color: var(--text-secondary); }
.lf-input {
  width: 100%; background: var(--bg-raised); border: 1px solid var(--border-default);
  border-radius: var(--r-md); color: var(--text-primary); font-family: var(--font-mono);
  font-size: 0.9rem; padding: 0.55rem 0.75rem; outline: none; transition: border-color 0.15s;
}
.lf-input:focus { border-color: var(--accent); }
.code-input { font-size: 1.2rem; letter-spacing: 0.3em; text-align: center; }
.lf-btn {
  width: 100%; margin-top: 0.25rem; padding: 0.65rem; background: var(--accent); color: var(--bg-base);
  border: none; border-radius: var(--r-md); font-family: var(--font-mono); font-size: 0.9rem;
  font-weight: 600; cursor: pointer; transition: opacity 0.15s;
}
.lf-btn:hover { opacity: 0.88; }
.lf-btn:disabled { opacity: 0.5; cursor: not-allowed; }
.link-btn {
  background: none; border: none; color: var(--text-secondary); font-size: 0.75rem;
  margin-top: 0.75rem; cursor: pointer; font-family: var(--font-sans);
}
.link-btn:hover { color: var(--accent); }
.idp-email { color: var(--accent); font-family: var(--font-mono); font-weight: 500; word-break: break-all; }
.qr { border-radius: var(--r-md); background: #fff; padding: 6px; image-rendering: pixelated; }
.secret {
  display: block; margin: 0.5rem 0 0.25rem; font-size: 0.85rem; color: var(--accent);
  background: var(--bg-raised); padding: 0.35rem 0.6rem; border-radius: var(--r-sm); word-break: break-all;
}
.login-hint { margin-top: 1.25rem; font-size: 0.65rem; color: var(--text-tertiary); text-align: center; }
</style>
