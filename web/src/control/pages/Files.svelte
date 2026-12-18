<script lang="ts">
  // Vanguard Control panel: a read-only look at the server's top-level
  // folders. Opening a folder (or a file's folder) continues in the server's
  // own Webux Files page, in a new tab, signed in as you.
  import { onMount } from 'svelte';
  import { api, openInWebux } from '../nodeapi';

  interface Entry {
    name:string; path:string; is_dir:boolean; size:number;
    mode:string; mode_octal:string; owner:string; group:string;
    mod_time:string; mime_type:string; is_symlink:boolean;
    symlink_target?:string;
  }

  let entries: Entry[] = $state([]);
  let currentPath = $state('/');
  let loading = $state(false);
  let error = $state('');

  async function browse(path: string) {
    loading = true; error = '';
    try {
      const res = await api.get<any>(`/api/files?path=${encodeURIComponent(path)}`);
      entries = res.entries ?? [];
      currentPath = res.path ?? path;
    } catch(e: any) { error = e.message; }
    finally { loading = false; }
  }

  function open(entry: Entry) {
    const dir = entry.is_dir ? entry.path : (entry.path.split('/').slice(0, -1).join('/') || '/');
    openInWebux(`#/files?path=${encodeURIComponent(dir)}`).catch((e: any) => error = e.message);
  }

  function fmtSize(b: number) {
    if (b > 1e9) return (b/1e9).toFixed(1)+'GB';
    if (b > 1e6) return (b/1e6).toFixed(1)+'MB';
    if (b > 1e3) return (b/1e3).toFixed(1)+'KB';
    return b+'B';
  }

  function fileIcon(entry: Entry) {
    if (entry.is_dir) return '📁';
    if (entry.is_symlink) return '🔗';
    const ext = entry.name.split('.').pop()?.toLowerCase() ?? '';
    if (['json','yaml','yml','toml','xml'].includes(ext)) return '⚙';
    if (['sh','bash','zsh','fish'].includes(ext)) return '▶';
    if (['log','txt'].includes(ext)) return '📋';
    return '📄';
  }

  onMount(() => browse('/'));
</script>

<div class="files-page">
  <div class="page-header">
    <div>
      <h1>Files</h1>
      <p class="subtitle mono">{currentPath} · opening a folder continues in this server's Webux ↗</p>
    </div>
    <div class="actions">
      <button class="btn" onclick={() => browse(currentPath)} disabled={loading}>⟳ Refresh</button>
    </div>
  </div>

  {#if error}<div class="alert alert-error" style="margin-bottom:0.75rem">{error}</div>{/if}

  <div class="card" style="padding:0;overflow-x:auto">
    <table class="data-table files-table">
      <thead>
        <tr><th>Name</th><th>Size</th><th>Mode</th><th>Owner</th><th>Modified</th><th></th></tr>
      </thead>
      <tbody>
        {#if loading}
          {#each [1,2,3,4,5] as _}
            <tr>{#each [1,2,3,4,5,6] as _}<td><div class="skeleton" style="height:13px;width:80%"></div></td>{/each}</tr>
          {/each}
        {:else if entries.length === 0}
          <tr><td colspan="6" style="text-align:center;padding:2rem;color:var(--text-tertiary)">Empty directory</td></tr>
        {:else}
          {#each entries as entry (entry.path)}
            <tr class="file-row" onclick={() => open(entry)}
              title={entry.is_dir ? `Open ${entry.path} in this server's Webux` : `Open ${entry.name}'s folder in this server's Webux`}>
              <td>
                <span style="margin-right:0.375rem">{fileIcon(entry)}</span>
                <span class="mono" style="font-weight:{entry.is_dir?'600':'400'}">{entry.name}</span>
                {#if entry.symlink_target}
                  <span style="font-size:0.68rem;color:var(--text-tertiary)"> → {entry.symlink_target}</span>
                {/if}
              </td>
              <td class="mono" style="font-size:0.72rem;color:var(--text-tertiary)">
                {entry.is_dir ? '—' : fmtSize(entry.size)}
              </td>
              <td class="mono" style="font-size:0.72rem">{entry.mode_octal}</td>
              <td style="font-size:0.75rem;color:var(--text-secondary)">{entry.owner}:{entry.group}</td>
              <td style="font-size:0.72rem;color:var(--text-tertiary)">
                {new Date(entry.mod_time).toLocaleString()}
              </td>
              <td class="open-cell">↗</td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<style>
.files-page { max-width:1200px; }
.files-table { font-size:0.8rem; }
.file-row { cursor:pointer; }
.file-row:hover { background:var(--bg-hover); }
.open-cell { text-align:right; color:var(--text-tertiary); }
.file-row:hover .open-cell { color:var(--accent); }
</style>
