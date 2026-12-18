<script lang="ts">
  // Side panel that drives one server's Webux from Vanguard, without signing
  // in to it: pages are Webux's own, their API calls go through Vanguard
  // (as the signed-in operator). Some sections continue in the server's own
  // Webux in a new tab, signed in through a one-time link.
  import type { FleetNode } from '$lib/api';
  import { statusDot } from '$lib/format';
  import { setNode, openInWebux } from './nodeapi';
  import { openTerminal } from './terminals.svelte';
  import Services from './pages/Services.svelte';
  import Disks from './pages/Disks.svelte';
  import Users from './pages/Users.svelte';
  import Ports from './pages/Ports.svelte';
  import Network from './pages/Network.svelte';
  import Firewall from './pages/Firewall.svelte';
  import ServiceMap from './pages/ServiceMap.svelte';
  import Containers from './pages/Containers.svelte';
  import Databases from './pages/Databases.svelte';
  import Webservers from './pages/Webservers.svelte';
  import Packages from './pages/Packages.svelte';
  import Files from './pages/Files.svelte';
  import Cron from './pages/Cron.svelte';

  let { node, onclose }: { node: FleetNode; onclose: () => void } = $props();

  type Section =
    | { id: string; icon: string; label: string; page: any }
    | { id: string; icon: string; label: string; link: string }
    | { id: string; icon: string; label: string; terminal: true };

  // Same order and icons as Webux's sidebar.
  const sections: Section[] = [
    { id: 'services',   icon: '⚙', label: 'Services',        page: Services },
    { id: 'disks',      icon: '◫', label: 'Disks',           page: Disks },
    { id: 'users',      icon: '◉', label: 'Users',           page: Users },
    { id: 'logs',       icon: '≡', label: 'Logs',            link: '#/logs' },
    { id: 'ports',      icon: '◎', label: 'Ports & Sockets', page: Ports },
    { id: 'network',    icon: '⟁', label: 'Interfaces',      page: Network },
    { id: 'firewall',   icon: '⬡', label: 'Firewall',        page: Firewall },
    { id: 'servicemap', icon: '◎', label: 'Service Map',     page: ServiceMap },
    { id: 'containers', icon: '▣', label: 'Containers',      page: Containers },
    { id: 'databases',  icon: '⬠', label: 'Databases',       page: Databases },
    { id: 'webservers', icon: '◫', label: 'Webservers',      page: Webservers },
    { id: 'packages',   icon: '◫', label: 'Packages',        page: Packages },
    { id: 'files',      icon: '◱', label: 'Files',           page: Files },
    { id: 'cron',       icon: '◷', label: 'Cron',            page: Cron },
    { id: 'ansible',    icon: '▶', label: 'Ansible',         link: '#/ansible' },
    { id: 'puppet',     icon: '◆', label: 'Puppet',          link: '#/puppet' },
    { id: 'migration',  icon: '⇨', label: 'Migration',       link: '#/migration' },
    { id: 'terminal',   icon: '▮', label: 'Terminal',        terminal: true },
  ];

  let active = $state(sessionStorage.getItem('vanguard_control_tab') ?? 'services');
  let error = $state('');

  // Pages read the node from nodeapi; set it before they mount.
  $effect.pre(() => { setNode(node.id); });

  let current = $derived(sections.find(s => s.id === active && 'page' in s) ?? sections[0]);

  function pick(s: Section) {
    error = '';
    if ('link' in s) {
      openInWebux(s.link, node.id).catch((e: any) => (error = `${s.label}: ${e.message}`));
      return;
    }
    if ('terminal' in s) { openTerminal(node.id, node.name); return; }
    active = s.id;
    sessionStorage.setItem('vanguard_control_tab', s.id);
  }

  function onkey(e: KeyboardEvent) {
    if (e.key !== 'Escape') return;
    // Leave Escape to a page's own dialog when one is open.
    if (document.querySelector('.control-body .modal-overlay, .control-body [role="dialog"]')) return;
    onclose();
  }
</script>

<svelte:window onkeydown={onkey} />

<div class="control-backdrop" role="presentation" onclick={onclose}></div>
<aside class="control-panel" aria-label="Control {node.name}">
  <header class="control-head">
    <span class="dot {statusDot[node.status]}"></span>
    <div class="head-text">
      <div class="head-name mono">{node.name}</div>
      <div class="head-sub mono">
        {node.info?.hostname ?? new URL(node.url).host}
        {#if node.info?.distro}· {node.info.distro}{/if}
        · acting as you through Vanguard
      </div>
    </div>
    <button class="btn" onclick={() => openTerminal(node.id, node.name)} title="Open a terminal on this server">▮ Terminal</button>
    <button class="btn" title="Open this server's full Webux in a new tab, signed in as you"
      onclick={() => openInWebux('', node.id).catch((e: any) => (error = e.message))}>Webux ↗</button>
    <button class="btn btn-ghost close" title="Close (Esc)" onclick={onclose}>✕</button>
  </header>

  <div class="control-main">
    <nav class="control-nav">
      {#each sections as s (s.id)}
        <button class="nav-item" class:active={'page' in s && current.id === s.id} onclick={() => pick(s)}
          title={'link' in s ? `Opens ${s.label} in this server's Webux` : 'terminal' in s ? 'Opens a terminal window' : s.label}>
          <span class="nav-icon" aria-hidden="true">{s.icon}</span>
          <span class="nav-label">{s.label}</span>
          {#if 'link' in s}<span class="nav-ext">↗</span>{/if}
        </button>
      {/each}
    </nav>

    <div class="control-body">
      {#if error}<div class="alert alert-error" style="margin-bottom:0.75rem">{error}</div>{/if}
      {#if node.status !== 'online'}
        <div class="alert alert-warn" style="margin-bottom:0.75rem">
          {node.name} is {node.status}{node.last_error ? `: ${node.last_error}` : ''}. Calls below may fail.
        </div>
      {/if}
      {#key `${node.id}:${current.id}`}
        {#if 'page' in current}
          {@const Page = current.page}
          <Page />
        {/if}
      {/key}
    </div>
  </div>
</aside>

<style>
.control-backdrop { position: fixed; inset: 0; z-index: 40; background: rgba(5, 7, 12, 0.55); }
.control-panel {
  position: fixed; top: 0; right: 0; bottom: 0; z-index: 41;
  width: min(1280px, 94vw);
  display: flex; flex-direction: column;
  background: var(--bg-base);
  border-left: 1px solid var(--border-default);
  box-shadow: -24px 0 60px rgba(0, 0, 0, 0.45);
  animation: slide-in 0.18s ease-out;
}
@keyframes slide-in { from { translate: 40px 0; opacity: 0; } to { translate: 0 0; opacity: 1; } }

.control-head {
  display: flex; align-items: center; gap: 0.6rem;
  height: 52px; padding: 0 0.9rem 0 1.1rem; flex-shrink: 0;
  background: var(--bg-panel); border-bottom: 1px solid var(--border-subtle);
}
.head-text { flex: 1; min-width: 0; }
.head-name { font-weight: 600; color: var(--text-primary); font-size: 0.92rem; }
.head-sub { font-size: 0.68rem; color: var(--text-tertiary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.close { padding: 0.25rem 0.55rem; }

.control-main { flex: 1; min-height: 0; display: flex; }
.control-nav {
  width: 190px; flex-shrink: 0; overflow-y: auto;
  padding: 0.6rem 0.5rem; background: var(--bg-panel); border-right: 1px solid var(--border-subtle);
  display: flex; flex-direction: column; gap: 1px;
}
.control-nav .nav-item {
  display: flex; align-items: center; gap: 0.6rem; width: 100%;
  padding: 0.42rem 0.6rem; border: none; border-radius: var(--r-md);
  background: none; color: var(--text-secondary); cursor: pointer;
  font-family: var(--font-sans); font-size: 0.82rem; text-align: left;
}
.control-nav .nav-item:hover { background: var(--bg-hover); color: var(--text-primary); }
.control-nav .nav-item.active { background: var(--accent-dim, rgba(46,216,152,0.1)); color: var(--accent); }
.nav-icon { width: 1rem; text-align: center; font-size: 0.8rem; opacity: 0.85; }
.nav-label { flex: 1; }
.nav-ext { font-size: 0.7rem; color: var(--text-tertiary); }

.control-body { flex: 1; min-width: 0; overflow: auto; padding: 1.1rem 1.4rem 2rem; }
/* Webux pages are built for a full window; tighten them for the panel. */
.control-body :global(.page-header) { margin-bottom: 0.9rem; }
.control-body :global(.page-header h1) { font-size: 1.15rem; }
/* Vanguard's global .modal has its own padding; Webux page dialogs pad their parts. */
.control-body :global(.modal-overlay .modal) { padding: 0; width: auto; }
.control-body :global([class*="-page "]) { padding-bottom: 1rem !important; max-width: none !important; }
</style>
