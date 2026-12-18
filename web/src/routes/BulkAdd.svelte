<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { api, upload, type Candidate, type Credential, type DiscoveryJob, type FleetNode } from '$lib/api';
  import { ago, fingerprint, interval, until } from '$lib/format';
  import { noteFleet } from '$lib/session.svelte';

  type Mode = 'discover' | 'import';
  let mode = $state<Mode>('discover');

  let creds = $state<Credential[]>([]);
  let credentialId = $state<number | null>(null);

  // Discovery
  let targets = $state('');
  let ports = $state('8989');
  let scanning = $state(false);
  let scanInfo = $state('');

  // Import
  let file = $state<File | null>(null);
  let parsing = $state(false);

  // Shared review table
  type Row = Candidate & { selected: boolean };
  let rows = $state<Row[]>([]);
  let extraTags = $state('');
  let trusted = $state(false);
  let error = $state('');
  let enrolling = $state(false);
  let result = $state<{ created: number; failed: { name: string; error: string }[] } | null>(null);

  // Saved discovery jobs (rerun every Settings → discovery interval)
  let jobs = $state<DiscoveryJob[]>([]);
  let jobInterval = $state(360);
  let saveOpen = $state(false);
  let jobName = $state('');
  let savingJob = $state(false);
  let jobError = $state('');
  let deleting = $state<number | null>(null);
  let reviewing = $state<number | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function loadJobs() {
    clearTimeout(timer);
    try {
      const r = await api.get<{ jobs: DiscoveryJob[]; interval_minutes: number }>('/api/discovery/jobs');
      // A job that just finished while its results are on screen: refresh them.
      const finished = jobs.filter(j => j.running && r.jobs.some(n => n.id === j.id && !n.running)).map(j => j.id);
      jobs = r.jobs; jobInterval = r.interval_minutes;
      if (reviewing !== null && finished.includes(reviewing)) review(jobs.find(j => j.id === reviewing)!);
    } catch { /* keep the last list */ }
    timer = setTimeout(loadJobs, jobs.some(j => j.running) ? 3000 : 60000);
  }

  onMount(async () => {
    loadJobs();
    creds = await api.get<Credential[]>('/api/credentials').catch(() => []);
    if (creds.length === 1) credentialId = creds[0].id;
  });
  onDestroy(() => clearTimeout(timer));

  function portList() { return ports.split(/[\s,]+/).filter(Boolean).map(Number); }

  async function saveJob() {
    jobError = ''; savingJob = true;
    try {
      const j = await api.post<DiscoveryJob>('/api/discovery/jobs', { name: jobName, targets, ports: portList() });
      saveOpen = false; jobName = '';
      reviewing = j.id;
      await loadJobs();
    } catch (e: any) { jobError = e.message; }
    finally { savingJob = false; }
  }

  async function runJob(j: DiscoveryJob) {
    jobError = '';
    try { await api.post(`/api/discovery/jobs/${j.id}/run`); reviewing = j.id; }
    catch (e: any) { jobError = e.message; }
    await loadJobs();
  }

  async function toggleJob(j: DiscoveryJob) {
    jobError = '';
    try { await api.put(`/api/discovery/jobs/${j.id}`, { enabled: !j.enabled }); }
    catch (e: any) { jobError = e.message; }
    await loadJobs();
  }

  async function deleteJob(j: DiscoveryJob) {
    jobError = ''; deleting = null;
    try { await api.delete(`/api/discovery/jobs/${j.id}`); if (reviewing === j.id) { reviewing = null; rows = []; scanInfo = ''; } }
    catch (e: any) { jobError = e.message; }
    await loadJobs();
  }

  async function review(j: DiscoveryJob) {
    error = '';
    try {
      const full = await api.get<DiscoveryJob>(`/api/discovery/jobs/${j.id}`);
      reviewing = j.id;
      load(full.results ?? []);
      const webux = rows.filter(x => x.is_webux).length;
      scanInfo = `Results of “${full.name}” from ${ago(full.last_run_at)}: ${rows.length} responding, ${webux} look like Webux, ${full.new} not enrolled yet.`;
      document.getElementById('review')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e: any) { error = e.message; }
  }

  const selectable = (c: Candidate) => !c.error && !c.existing && !!c.cert;

  function load(cands: Candidate[]) {
    rows = cands
      .map(c => ({ ...c, tags: c.tags ?? [], selected: selectable(c) && (mode === 'import' || c.is_webux) }))
      .sort((a, b) => Number(b.is_webux) - Number(a.is_webux) || a.url.localeCompare(b.url, undefined, { numeric: true }));
    trusted = false; result = null;
  }

  async function scan() {
    error = ''; scanInfo = ''; scanning = true; rows = []; reviewing = null;
    try {
      const p = portList();
      const r = await api.post<{ candidates: Candidate[]; scanned: number; seconds: number; partial: boolean }>(
        '/api/nodes/discover', { targets, ports: p });
      load(r.candidates ?? []);
      const webux = rows.filter(x => x.is_webux).length;
      scanInfo = `Checked ${r.scanned} address/port pairs in ${r.seconds.toFixed(1)}s: ${rows.length} responding, ${webux} look like Webux.`
        + (r.partial ? ' The scan hit its time limit; narrow the range to see everything.' : '');
    } catch (e: any) { error = e.message; }
    finally { scanning = false; }
  }

  async function parse() {
    if (!file) return;
    error = ''; parsing = true; rows = [];
    try {
      const r = await upload<{ candidates: Candidate[] }>('/api/nodes/import/parse', file);
      load(r.candidates);
    } catch (e: any) { error = e.message; }
    finally { parsing = false; }
  }

  function template() {
    const csv = 'name,address,port,tags,notes,fingerprint\nweb-01,10.0.0.5,8989,prod;web,Rack A,\ndb-01,db-01.example.lan,,prod;db,,\n';
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    a.download = 'vanguard-servers-template.csv';
    a.click();
    URL.revokeObjectURL(a.href);
  }

  let chosen = $derived(rows.filter(r => r.selected));
  let allSelectable = $derived(rows.filter(selectable));

  function toggleAll(on: boolean) { for (const r of rows) if (selectable(r)) r.selected = on; }

  async function enrol() {
    error = '';
    if (!credentialId) { error = 'Choose the shared credential these servers use.'; return; }
    if (!trusted) { error = 'Confirm that you trust the certificates listed.'; return; }
    const names = chosen.map(c => c.name.trim().toLowerCase());
    const dup = names.find((n, i) => names.indexOf(n) !== i);
    if (dup) { error = `Two selected servers are both named "${dup}". Rename one.`; return; }
    const add = extraTags.split(/[\s,;]+/).map(t => t.trim().toLowerCase()).filter(Boolean);
    enrolling = true;
    try {
      const r = await api.post<{ created: number; results: { name: string; error?: string; node?: FleetNode }[] }>('/api/nodes/bulk', {
        credential_id: credentialId,
        nodes: chosen.map(c => ({
          name: c.name, url: c.url, fingerprint: c.cert!.fingerprint,
          tags: [...new Set([...c.tags, ...add])], notes: c.notes ?? '',
        })),
      });
      result = { created: r.created, failed: r.results.filter(x => x.error).map(x => ({ name: x.name, error: x.error! })) };
      const ok = new Set(r.results.filter(x => x.node).map(x => x.node!.url));
      rows = rows.map(x => (ok.has(x.url) ? { ...x, selected: false, existing: x.name } : x));
      trusted = false;
      api.get<FleetNode[]>('/api/nodes').then(noteFleet).catch(() => {});
    } catch (e: any) { error = e.message; }
    finally { enrolling = false; }
  }
</script>

<div class="page-header">
  <div>
    <h1>Bulk add servers</h1>
    <div class="subtitle">find Webux servers on the network or import a list, then enroll them with one shared credential</div>
  </div>
</div>

<div class="tabs">
  <button class:active={mode === 'discover'} onclick={() => { mode = 'discover'; rows = []; error = ''; }}>◎ Network discovery</button>
  <button class:active={mode === 'import'} onclick={() => { mode = 'import'; rows = []; error = ''; }}>⇪ Import CSV / Excel</button>
</div>

<div class="card" style="margin-bottom:1rem">
  {#if mode === 'discover'}
    <div class="row">
      <div class="field" style="flex:1">
        <label for="d-targets">Addresses</label>
        <input id="d-targets" class="input" bind:value={targets} placeholder="10.0.0.0/24, 10.0.1.10-10.0.1.40"
          onkeydown={(e) => e.key === 'Enter' && scan()} />
      </div>
      <div class="field" style="width:9rem">
        <label for="d-ports">Ports</label>
        <input id="d-ports" class="input" bind:value={ports} />
      </div>
      <button class="btn btn-primary" style="align-self:flex-end" onclick={scan} disabled={scanning || !targets.trim()}>
        {scanning ? 'Scanning…' : 'Scan'}
      </button>
      <button class="btn" style="align-self:flex-end" onclick={() => { saveOpen = !saveOpen; jobError = ''; }} disabled={!targets.trim()}
        title="Save this range as a job that reruns every {interval(jobInterval)}">◷ Save as job</button>
    </div>
    {#if saveOpen}
      <div class="row save-row">
        <div class="field" style="flex:1">
          <label for="d-jobname">Job name</label>
          <input id="d-jobname" class="input" bind:value={jobName} placeholder="e.g. Office LAN"
            onkeydown={(e) => e.key === 'Enter' && saveJob()} />
        </div>
        <button class="btn btn-primary" style="align-self:flex-end" onclick={saveJob} disabled={savingJob || !jobName.trim()}>
          {savingJob ? 'Saving…' : 'Save and run now'}
        </button>
        <button class="btn btn-ghost" style="align-self:flex-end" onclick={() => (saveOpen = false)}>Cancel</button>
      </div>
      <p class="hint">Scans <code>{targets}</code> on port{portList().length === 1 ? '' : 's'} {portList().join(', ') || '8989'}
        {jobInterval ? `every ${interval(jobInterval)}` : 'when you run it (scheduled runs are off in Settings)'}. New servers are listed for you to review; nothing is enrolled automatically.</p>
    {/if}
    <p class="hint">IPv4 ranges up to a /22 (1,022 hosts). The scan only opens a TLS connection and loads the login page;
      no token is sent until you enroll a server.</p>
    {#if scanInfo}<p class="hint" style="color:var(--text-secondary)">{scanInfo}</p>{/if}
  {:else}
    <div class="row">
      <div class="field" style="flex:1">
        <label for="i-file">Spreadsheet (.csv or .xlsx, first sheet)</label>
        <input id="i-file" class="input" type="file" accept=".csv,.xlsx,text/csv"
          onchange={(e) => (file = (e.currentTarget as HTMLInputElement).files?.[0] ?? null)} />
      </div>
      <button class="btn btn-primary" style="align-self:flex-end" onclick={parse} disabled={!file || parsing}>
        {parsing ? 'Checking servers…' : 'Read file'}
      </button>
    </div>
    <p class="hint">Needs a header row with an <code>address</code> (or url / ip / host) column. Optional: name, port (default 8989),
      tags, notes, fingerprint. If a fingerprint is given it must match the server.
      <button class="linkish" onclick={template}>Download a template</button>. Old .xls files: save as .xlsx first.</p>
  {/if}
</div>

{#if mode === 'discover' && (jobs.length || jobError)}
  <div class="card jobs-card" style="padding:0;margin-bottom:1rem">
    <div class="jobs-head">
      <div>
        <span class="jobs-title">Saved discovery jobs</span>
        <span class="hint" style="margin:0 0 0 0.5rem">
          {#if jobInterval}rerun every {interval(jobInterval)}{:else}scheduled runs off{/if} · <a href="#/settings">change in Settings</a>
        </span>
      </div>
    </div>
    {#if jobError}<div class="alert alert-error" style="margin:0 1rem 0.75rem">{jobError}</div>{/if}
    {#if jobs.length}
      <table class="data-table">
        <thead><tr><th>Name</th><th>Addresses</th><th>Last run</th><th>Found</th><th>Next run</th><th></th></tr></thead>
        <tbody>
          {#each jobs as j (j.id)}
            <tr class:selected={reviewing === j.id} class:dim={!j.enabled}>
              <td style="color:var(--text-primary);font-weight:500">{j.name}</td>
              <td class="mono">{j.targets}<div class="hint" style="margin:0">port{j.ports.length === 1 ? '' : 's'} {j.ports.join(', ')}</div></td>
              <td>
                {#if j.running}<span class="badge badge-blue"><span class="spin">◌</span> scanning…</span>
                {:else if !j.last_run_at}<span class="badge badge-gray">never</span>
                {:else if j.last_status === 'error'}<span class="badge badge-red" title={j.last_error}>failed</span> <span class="hint">{ago(j.last_run_at)}</span>
                {:else}
                  <span class="badge {j.last_status === 'partial' ? 'badge-yellow' : 'badge-green'}" title="{j.last_scanned} address/port pairs in {j.last_seconds.toFixed(1)}s">{j.last_status === 'partial' ? 'partial' : 'ok'}</span>
                  <span class="hint">{ago(j.last_run_at)}</span>
                {/if}
              </td>
              <td>
                {#if j.last_run_at}
                  <span class="mono">{j.last_webux} Webux</span>
                  {#if j.new}<span class="badge badge-green" style="margin-left:0.3rem">{j.new} new</span>{/if}
                {:else}—{/if}
              </td>
              <td>{#if !j.enabled}<span class="badge badge-gray">paused</span>{:else if j.next_run_at}{until(j.next_run_at)}{:else}<span class="hint">manual</span>{/if}</td>
              <td style="text-align:right;white-space:nowrap">
                {#if deleting === j.id}
                  <button class="btn btn-danger" onclick={() => deleteJob(j)}>Confirm delete</button>
                  <button class="btn btn-ghost" onclick={() => (deleting = null)}>Cancel</button>
                {:else}
                  <button class="btn btn-ghost" onclick={() => review(j)} disabled={!j.last_run_at || j.running}>Review</button>
                  <button class="btn btn-ghost" onclick={() => runJob(j)} disabled={j.running}>Run now</button>
                  <button class="btn btn-ghost" onclick={() => toggleJob(j)}>{j.enabled ? 'Pause' : 'Resume'}</button>
                  <button class="btn btn-ghost btn-danger" onclick={() => (deleting = j.id)}>Delete</button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>
{/if}

{#if error}<div class="alert alert-error" style="margin-bottom:1rem">{error}</div>{/if}
{#if result}
  <div class="alert {result.failed.length ? 'alert-warn' : 'alert-info'}" style="margin-bottom:1rem">
    Enrolled {result.created} server{result.created === 1 ? '' : 's'}. They are being polled now; see <a href="#/">the fleet overview</a>.
    {#each result.failed as f}<div>{f.name}: {f.error}</div>{/each}
  </div>
{/if}

{#if rows.length}
  <div id="review" class="card" style="padding:0;margin-bottom:1rem;scroll-margin-top:1rem">
    <table class="data-table">
      <thead>
        <tr>
          <th><input type="checkbox" aria-label="Select all"
            checked={allSelectable.length > 0 && allSelectable.every(r => r.selected)}
            onchange={(e) => toggleAll((e.currentTarget as HTMLInputElement).checked)} /></th>
          <th>Name</th><th>Address</th><th>Webux?</th><th>Certificate (SHA-256)</th><th>Tags</th><th>Status</th>
        </tr>
      </thead>
      <tbody>
        {#each rows as r (r.url + (r.line ?? ''))}
          <tr class:dim={!selectable(r)}>
            <td><input type="checkbox" bind:checked={r.selected} disabled={!selectable(r)} aria-label="Select {r.url}" /></td>
            <td><input class="input name-input" bind:value={r.name} disabled={!selectable(r)} /></td>
            <td class="mono">{r.url}{#if r.line}<div class="hint">line {r.line}</div>{/if}</td>
            <td>{#if r.cert}{#if r.is_webux}<span class="badge badge-green">yes</span>{:else}<span class="badge badge-yellow">unknown</span>{/if}{/if}</td>
            <td>
              {#if r.cert}
                <div class="fp" title={fingerprint(r.cert.fingerprint)}>{fingerprint(r.cert.fingerprint).slice(0, 23)}…</div>
                <div class="hint">{r.cert.self_signed ? 'self-signed' : r.cert.issuer} · expires {new Date(r.cert.not_after).toLocaleDateString()}</div>
              {/if}
            </td>
            <td>{#each r.tags as t}<span class="badge badge-blue" style="margin-right:0.2rem">{t}</span>{/each}</td>
            <td>
              {#if r.existing}<span class="badge badge-gray">enrolled as {r.existing}</span>
              {:else if r.error}<span class="badge badge-red" title={r.error}>{r.error.length > 40 ? r.error.slice(0, 40) + '…' : r.error}</span>
              {:else if !r.is_webux}<span class="badge badge-yellow" title="This server answered, but its page doesn't look like Webux">not Webux?</span>
              {:else}<span class="badge badge-green">ready</span>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>

  <div class="card enrol">
    <div class="row">
      <div class="field" style="flex:1">
        <label for="b-cred">Shared credential</label>
        {#if creds.length}
          <select id="b-cred" class="input" bind:value={credentialId}>
            <option value={null} disabled>Choose…</option>
            {#each creds as c}<option value={c.id}>{c.name} ({c.node_count} servers)</option>{/each}
          </select>
        {:else}
          <div class="hint">No shared credentials yet. <a href="#/credentials">Add your fleet token</a> first.</div>
        {/if}
      </div>
      <div class="field" style="flex:1">
        <label for="b-tags">Add tags to all</label>
        <input id="b-tags" class="input" bind:value={extraTags} placeholder="e.g. site-a, imported" />
      </div>
    </div>
    <label class="check">
      <input type="checkbox" bind:checked={trusted} />
      I trust these {chosen.length} certificate{chosen.length === 1 ? '' : 's'}: they will be pinned, and the shared token will be sent to these servers.
    </label>
    <div style="display:flex;justify-content:flex-end;margin-top:0.75rem">
      <button class="btn btn-primary" onclick={enrol} disabled={enrolling || chosen.length === 0}>
        {enrolling ? 'Enrolling…' : `Enroll ${chosen.length} server${chosen.length === 1 ? '' : 's'}`}
      </button>
    </div>
  </div>
{/if}

<style>
.tabs { display: flex; gap: 0.25rem; margin-bottom: 0.75rem; border-bottom: 1px solid var(--border-subtle); }
.tabs button {
  background: none; border: none; border-bottom: 2px solid transparent; padding: 0.5rem 0.9rem;
  color: var(--text-secondary); font-family: var(--font-mono); font-size: 0.85rem; cursor: pointer;
}
.tabs button:hover { color: var(--accent); }
.tabs button.active { color: var(--accent); border-bottom-color: var(--accent); }
.row { display: flex; gap: 0.75rem; flex-wrap: wrap; }
.hint { font-size: 0.75rem; color: var(--text-tertiary); margin-top: 0.5rem; }
.hint code { font-size: 0.72rem; }
.linkish { background: none; border: none; color: var(--accent); cursor: pointer; font-size: inherit; padding: 0; }
.name-input { padding: 0.25rem 0.45rem; font-size: 0.8rem; min-width: 9rem; }
tr.dim td { opacity: 0.55; }
tr.selected td { background: var(--accent-dim); }
.save-row { margin-top: 0.75rem; padding-top: 0.75rem; border-top: 1px dashed var(--border-subtle); }
.jobs-head { display: flex; align-items: center; justify-content: space-between; padding: 0.85rem 1rem 0.6rem; }
.jobs-title { font-weight: 600; font-size: 0.9rem; color: var(--text-primary); }
.spin { display: inline-block; animation: spin 1s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
.check { display: flex; align-items: center; gap: 0.45rem; font-size: 0.82rem; color: var(--text-primary); margin-top: 0.875rem; cursor: pointer; }
</style>
