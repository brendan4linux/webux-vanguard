<script lang="ts">
  import { isAdmin } from '$lib/session.svelte';

  let { currentHash }: { currentHash: string } = $props();

  let navGroups = $derived([
    {
      label: 'Fleet',
      items: [
        { href: '#/',      icon: '⬛', label: 'Overview' },
        { href: '#/nodes', icon: '◫', label: 'Servers' },
        ...(isAdmin() ? [
          { href: '#/bulk',        icon: '⇨', label: 'Bulk Add' },
          { href: '#/credentials', icon: '◆', label: 'Credentials' },
        ] : []),
      ],
    },
    ...(isAdmin() ? [{
      label: 'Security',
      items: [
        { href: '#/operators', icon: '◉', label: 'Operators' },
        { href: '#/audit',     icon: '≡', label: 'Audit Log' },
        { href: '#/settings',  icon: '⚙', label: 'Settings' },
      ],
    }] : []),
  ]);
</script>

<nav class="sidebar">
  <div class="logo">
    <span class="logo-word">web</span><span class="logo-accent">ux</span>
    <span class="logo-tag">VANGUARD</span>
  </div>

  {#each navGroups as group}
    <div class="nav-group">
      <span class="nav-group-label">{group.label}</span>
      {#each group.items as item}
        <a href={item.href} class="nav-item" class:active={currentHash === item.href}>
          <span class="nav-icon" aria-hidden="true">{item.icon}</span>
          <span class="nav-label">{item.label}</span>
        </a>
      {/each}
    </div>
  {/each}

  <div class="sidebar-footer">
    <a href="#/account" class="nav-item" class:active={currentHash === '#/account'}>
      <span class="nav-icon" aria-hidden="true">◈</span>
      <span class="nav-label">Account</span>
    </a>
    <div class="version-tag">vanguard dev</div>
  </div>
</nav>

<style>
/* Mirrors webux web/src/components/Sidebar.svelte */
.sidebar { display: flex; flex-direction: column; height: 100%; overflow-y: auto; overflow-x: hidden; }

.logo {
  padding: 0 1rem; height: 52px; display: flex; align-items: center;
  border-bottom: 1px solid var(--border-subtle); flex-shrink: 0;
}
.logo-word, .logo-accent {
  font-family: var(--font-mono); font-size: 1.45rem; font-weight: 700; letter-spacing: -0.03em;
}
.logo-word { color: var(--text-primary); }
.logo-accent { color: var(--accent); }
.logo-tag {
  margin-left: 0.5rem; padding: 0.05rem 0.35rem;
  font-family: var(--font-mono); font-size: 0.55rem; letter-spacing: 0.18em;
  color: var(--accent); border: 1px solid var(--accent); border-radius: var(--r-sm);
  background: var(--accent-dim);
}

.nav-group { padding: 0.75rem 0 0.25rem; flex-shrink: 0; }
.nav-group-label {
  display: block; font-size: 0.65rem; font-weight: 500; color: var(--text-tertiary);
  text-transform: uppercase; letter-spacing: 0.1em; padding: 0 0.875rem 0.375rem;
}
.nav-item {
  display: flex; align-items: center; gap: 0.5rem; padding: 0.45rem 0.875rem;
  color: var(--nav-item); font-size: 0.9rem; font-family: var(--font-mono);
  text-decoration: none; transition: color 0.12s, background 0.12s; position: relative;
}
.nav-item:hover { color: var(--nav-item-hover); background: var(--accent-dim); }
.nav-item.active { color: var(--accent); background: var(--accent-dim); font-weight: 500; }
.nav-item.active::before {
  content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 2px;
  background: var(--accent); border-radius: 0 2px 2px 0;
}
.nav-icon { font-size: 0.75rem; width: 14px; text-align: center; flex-shrink: 0; opacity: 0.6; }
.nav-item:hover .nav-icon, .nav-item.active .nav-icon { opacity: 1; }
.nav-label { flex: 1; }

.sidebar-footer { margin-top: auto; padding: 0.5rem 0; border-top: 1px solid var(--border-subtle); flex-shrink: 0; }
.version-tag {
  font-family: var(--font-mono); font-size: 0.6rem; color: var(--text-tertiary);
  padding: 0.375rem 0.875rem; letter-spacing: 0.08em;
}
</style>
