// vite.config.ts
// Builds a self-contained, zero-CDN static bundle compatible with:
// - GitHub Pages project subpaths (https://<user>.github.io/<repo>/)
// - Dedicated custom subdomains (https://decrypt.yourdomain.com/)
// - Local offline loopback servers (http://127.0.0.1:8080)

import { defineConfig } from 'vite';

const PREVIEW_SECURITY_HEADERS: Record<string, string> = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; media-src blob:; worker-src 'self' blob:; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none';",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

export default defineConfig({
  base: './',
  worker: {
    format: 'es',
  },
  build: {
    rollupOptions: {
      input: {
        main: 'index.html',
        security: 'security.html',
      },
    },
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
    assetsInlineLimit: 0,
    modulePreload: {
      polyfill: false,
    },
  },
  server: {
    host: '127.0.0.1',
    strictPort: true,
  },
  preview: {
    host: '127.0.0.1',
    strictPort: true,
    headers: PREVIEW_SECURITY_HEADERS,
  },
});