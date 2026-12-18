<script lang="ts">
  import './app.css';
  import './vanguard.css';
  import { onMount } from 'svelte';
  import Sidebar from '$components/Sidebar.svelte';
  import Topbar from '$components/Topbar.svelte';
  import Login from './routes/Login.svelte';
  import Fleet from './routes/Fleet.svelte';
  import Nodes from './routes/Nodes.svelte';
  import Operators from './routes/Operators.svelte';
  import Audit from './routes/Audit.svelte';
  import Account from './routes/Account.svelte';
  import BulkAdd from './routes/BulkAdd.svelte';
  import Credentials from './routes/Credentials.svelte';
  import Settings from './routes/Settings.svelte';
  import NotFound from './routes/NotFound.svelte';
  import TerminalWindows from './control/TerminalWindows.svelte';
  import { closeAllTerminals } from './control/terminals.svelte';
  import { api, SESSION_LOST, type Operator } from '$lib/api';
  import { session } from '$lib/session.svelte';

  let hash = $state(window.location.hash || '#/');
  let checking = $state(true);

  window.addEventListener('hashchange', () => { hash = window.location.hash || '#/'; });
  window.addEventListener(SESSION_LOST, () => { session.operator = null; closeAllTerminals(); });

  async function checkAuth() {
    try {
      const s = await api.get<{ stage: string; operator?: Operator }>('/api/auth/state');
      session.operator = s.stage === 'full' && s.operator ? s.operator : null;
    } catch { session.operator = null; }
    finally { checking = false; }
  }

  onMount(checkAuth);

  const routes: Record<string, any> = {
    '#/':          Fleet,
    '#/nodes':     Nodes,
    '#/operators': Operators,
    '#/audit':     Audit,
    '#/account':   Account,
    '#/bulk':      BulkAdd,
    '#/credentials': Credentials,
    '#/settings':  Settings,
  };
  let CurrentPage = $derived(routes[hash.split('?')[0]] ?? NotFound);
</script>

{#if checking}
  <div style="display:flex;align-items:center;justify-content:center;height:100vh;width:100%;background:var(--bg-base);color:var(--text-tertiary)">Loading…</div>
{:else if !session.operator}
  <Login onLogin={checkAuth} />
{:else}
<div class="app-shell">
  <Sidebar currentHash={hash} />
  <div class="main-area">
    <Topbar />
    <div class="page-content">
      <CurrentPage />
    </div>
  </div>
</div>
<TerminalWindows />
{/if}
