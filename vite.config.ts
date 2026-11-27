import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig(({ mode }) => ({
  // Primary Cloud Run production build uses root '/'; optional '--mode gh-pages' uses repo subpath.
  base: mode === 'gh-pages' ? '/CloakPII/' : '/',
  plugins: [react(), tailwindcss()],
  worker: {
    format: 'es',
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
}));
