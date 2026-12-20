import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  build: {
    outDir: '../src/intranet_inspection/web/static',
    emptyOutDir: true,
    license: { fileName: 'licenses.txt' },
    rollupOptions: { output: { entryFileNames: 'dashboard.js', assetFileNames: '[name][extname]' } },
  },
  base: '/assets/',
})
