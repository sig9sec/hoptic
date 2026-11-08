import { defineConfig } from "vite";

// `npm run dev` serves the UI from Vite and proxies the backend, so the UI
// can be iterated on without rebuilding the Rust binary. The production
// build is embedded into hoptic by rust-embed.
export default defineConfig({
  server: {
    proxy: {
      "/api": "http://127.0.0.1:7700",
      "/ws": { target: "ws://127.0.0.1:7700", ws: true },
    },
  },
  build: {
    target: "es2022",
  },
});
