import { defineConfig } from 'vite'

export default defineConfig({
  root: 'web',
  build: { outDir: 'dist', emptyOutDir: true },
  server: {
    // `wrangler dev`（8787）の /api に中継する
    proxy: { '/api': 'http://127.0.0.1:8787' },
  },
})
