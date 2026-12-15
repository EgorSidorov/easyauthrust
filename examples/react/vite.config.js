import { defineConfig } from 'vite'

const target = process.env.AUTH_TARGET || 'http://127.0.0.1:8080'
export default defineConfig({
  server: {
    host: 'localhost',
    port: 5173,
    strictPort: true,
    proxy: {
      '^/auth/(?!internal(?:/|$))': { target, rewrite: (path) => path.slice(5) },
      '/api/': { target },
    },
  },
})
