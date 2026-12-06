<script lang="ts">
  let { codes }: { codes: string[] } = $props();
  let copied = $state(false);

  async function copy() {
    await navigator.clipboard.writeText(codes.join('\n'));
    copied = true;
    setTimeout(() => (copied = false), 2000);
  }

  function download() {
    const blob = new Blob([`Webux Vanguard recovery codes\nEach code works once.\n\n${codes.join('\n')}\n`], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'vanguard-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(a.href);
  }
</script>

<div class="alert alert-warn">
  Save these recovery codes somewhere safe. Each works once if you lose your authenticator.
  They will not be shown again.
</div>
<div class="codes-grid" style="margin-top:0.75rem">
  {#each codes as c}<span>{c}</span>{/each}
</div>
<div style="display:flex;gap:0.5rem;margin-top:0.6rem">
  <button class="btn" onclick={copy}>{copied ? 'Copied' : 'Copy'}</button>
  <button class="btn" onclick={download}>Download .txt</button>
</div>
