import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import path from 'path';

export default defineConfig({
  plugins: [svelte()],
  resolve: {
    alias: {
      '$lib': path.resolve('./src/lib'),
      '$components': path.resolve('./src/components'),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5173,
    // Dev: proxy the API to a local Vanguard (self-signed TLS on :9443).
    proxy: {
      '/api': { target: 'https://localhost:9443', changeOrigin: true, secure: false },
    },
  },
});
