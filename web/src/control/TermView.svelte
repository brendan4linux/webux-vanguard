<script lang="ts">
  // One xterm.js terminal bridged through Vanguard to a node's Webux shell.
  // Mirrors webux web/src/routes/Terminal.svelte (theme, framing).
  import { onMount, onDestroy } from 'svelte';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import '@xterm/xterm/css/xterm.css';

  let { nodeId, visible, onstatus }: {
    nodeId: number;
    visible: boolean;
    onstatus?: (connected: boolean) => void;
  } = $props();

  let container: HTMLDivElement;
  let term: Terminal | null = null;
  let fit: FitAddon | null = null;
  let ro: ResizeObserver | null = null;
  const ws = { current: null as WebSocket | null };
  let connected = $state(false);

  function setConnected(v: boolean) { connected = v; onstatus?.(v); }

  function sendResize() {
    if (ws.current?.readyState === WebSocket.OPEN && term) {
      ws.current.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    }
  }

  export function connect() {
    if (ws.current) return;
    term?.writeln('\x1b[90mConnecting…\x1b[0m');
    const sock = new WebSocket(`wss://${location.host}/api/nodes/${nodeId}/terminal`);
    sock.binaryType = 'arraybuffer';
    ws.current = sock;
    sock.onopen = () => { setConnected(true); sendResize(); };
    sock.onmessage = (e) => {
      if (!term) return;
      term.write(e.data instanceof ArrayBuffer ? new Uint8Array(e.data) : e.data);
    };
    sock.onclose = () => {
      if (ws.current === sock) ws.current = null;
      setConnected(false);
      term?.writeln('\r\n\x1b[33m[disconnected — press Reconnect to start a new session]\x1b[0m');
    };
    sock.onerror = () => { /* onclose follows */ };
  }

  export function disconnect() {
    ws.current?.close();
    ws.current = null;
  }

  export function focus() { term?.focus(); }

  function refit() {
    if (!fit || !visible || !container?.offsetWidth) return;
    try { fit.fit(); sendResize(); } catch { /* not laid out yet */ }
  }

  $effect(() => {
    if (visible) requestAnimationFrame(() => { refit(); term?.focus(); });
  });

  onMount(() => {
    term = new Terminal({
      theme: {
        background: '#0a0d14', foreground: '#dde4f5', cursor: '#2ed898', cursorAccent: '#0a0d14',
        black: '#1a2238', brightBlack: '#424e6e', red: '#e05c6a', brightRed: '#ff7b86',
        green: '#2ed898', brightGreen: '#4ee8a8', yellow: '#e0c44e', brightYellow: '#f5d76e',
        blue: '#4e8de0', brightBlue: '#6ea8ff', magenta: '#8b72e0', brightMagenta: '#aa94ff',
        cyan: '#2ed8c8', brightCyan: '#4ef5e0', white: '#dde4f5', brightWhite: '#ffffff',
      },
      fontFamily: '"IBM Plex Mono", "Cascadia Code", "Fira Code", monospace',
      fontSize: 13,
      lineHeight: 1.3,
      cursorBlink: true,
      cursorStyle: 'bar',
      scrollback: 5000,
    });
    fit = new FitAddon();
    term.loadAddon(fit);
    term.open(container);
    term.onData((d) => {
      if (ws.current?.readyState === WebSocket.OPEN) ws.current.send(d);
    });
    ro = new ResizeObserver(() => refit());
    ro.observe(container);
    refit();
    connect();
  });

  onDestroy(() => {
    ro?.disconnect();
    disconnect();
    term?.dispose();
    term = null;
  });
</script>

<div class="term-host" bind:this={container}></div>
{#if !connected}
  <button class="btn reconnect" onclick={() => { term?.clear(); connect(); }}>↻ Reconnect</button>
{/if}

<style>
.term-host { position: absolute; inset: 0.4rem 0.2rem 0.2rem 0.6rem; }
.term-host :global(.xterm) { height: 100%; }
.term-host :global(.xterm-viewport) { background: transparent !important; }
.reconnect { position: absolute; right: 1rem; bottom: 1rem; z-index: 2; font-size: 0.75rem; }
</style>
