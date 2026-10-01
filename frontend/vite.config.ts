import react from '@vitejs/plugin-react'
import basicSsl from '@vitejs/plugin-basic-ssl'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig(({ mode }) => ({
  // `npm run dev:lan` serves over HTTPS with a self-signed cert so phones on
  // the LAN get camera access for QR scanning (FR-7a) — browsers only expose
  // the camera on secure origins.
  plugins: [react(), ...(mode === 'lan' ? [basicSsl()] : [])],
  server: {
    // `cap sync` copies each build into the native projects; don't let the
    // dev server treat those copies as source changes and reload the page.
    watch: {
      ignored: ['**/android/**', '**/ios/**'],
    },
    // Forward API calls to zk-server (`cargo run -p zk-server`) in dev, so
    // the browser sees a single origin and no CORS is involved.
    proxy: {
      '/api': process.env.ZK_SERVER_URL ?? 'http://127.0.0.1:8080',
    },
  },
}))
