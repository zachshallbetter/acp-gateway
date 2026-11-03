import {defineConfig} from 'vite'

export default defineConfig({
  root: 'console',
  base: '/console/',
  build: {
    outDir: '../public/console',
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/notice': 'http://127.0.0.1:8080',
      '/console/api': 'http://127.0.0.1:8080',
      '/console/auth': 'http://127.0.0.1:8080',
    },
  },
})
