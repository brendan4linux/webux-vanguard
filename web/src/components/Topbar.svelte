<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type FleetNode } from '$lib/api';
  import { session, fleet, noteFleet } from '$lib/session.svelte';

  async function refresh() {
    try { noteFleet(await api.get<FleetNode[]>('/api/nodes')); }
    catch { /* session handling is global */ }
  }

  onMount(() => {
    refresh();
    const t = setInterval(refresh, 30_000);
    return () => clearInterval(t);
  });

  async function logout() {
    await api.post('/api/auth/logout').catch(() => {});
    window.location.hash = '#/';
    window.location.reload();
  }
</script>

<header class="topbar">
  <div class="topbar-left">
    <span class="fleet-pill">
      <span class="dot {fleet.total && fleet.online === fleet.total ? 'dot-green' : fleet.online ? 'dot-yellow' : 'dot-gray'}"></span>
      <span class="mono fleet-text">{fleet.online}/{fleet.total} servers online</span>
    </span>
  </div>

  <div class="topbar-right">
    {#if session.operator}
      <div class="user-pill">
        <span class="user-icon">◉</span>
        <span class="mono user-name">{session.operator.username}</span>
        <span class="badge {session.operator.role === 'admin' ? 'badge-purple' : 'badge-blue'}">{session.operator.role}</span>
        <button class="logout-btn" onclick={logout} title="Sign out">⏻</button>
      </div>
    {/if}
  </div>
</header>

<style>
/* Mirrors webux web/src/components/Topbar.svelte */
.topbar {
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 1.25rem; height: 48px; flex-shrink: 0;
  background: var(--bg-panel); border-bottom: 1px solid var(--border-subtle);
}
.topbar-left, .topbar-right { display: flex; align-items: center; gap: 0.875rem; }
.fleet-pill, .user-pill {
  display: flex; align-items: center; gap: 0.4rem;
  background: var(--bg-raised); border: 1px solid var(--border-subtle);
  border-radius: var(--r-md); padding: 0.2rem 0.55rem;
}
.user-pill { padding: 0.2rem 0.2rem 0.2rem 0.55rem; gap: 0.35rem; }
.fleet-text, .user-name { font-size: 0.72rem; color: var(--nav-item); }
.user-icon { font-size: 0.65rem; color: var(--accent); }
.logout-btn {
  background: none; border: none; padding: 0.15rem 0.4rem; cursor: pointer;
  color: var(--text-tertiary); font-size: 0.78rem; border-radius: var(--r-sm); line-height: 1;
  transition: color 0.15s, background 0.15s;
}
.logout-btn:hover { color: var(--red); background: var(--bg-hover); }
</style>
