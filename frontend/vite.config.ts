import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // Forward API calls to zk-server (`cargo run -p zk-server`) in dev, so
    // the browser sees a single origin and no CORS is involved.
    proxy: {
      '/api': process.env.ZK_SERVER_URL ?? 'http://127.0.0.1:8080',
    },
  },
})
