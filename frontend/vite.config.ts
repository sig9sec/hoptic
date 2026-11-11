import { cpSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";

// maplibre v6 spawns its worker from `./maplibre-gl-worker.mjs` relative to
// the importing bundle, computed with a runtime-built URL that bundlers
// cannot rewrite. hoptic serves the worker itself, so the file is copied
// next to the build output (or read from node_modules in dev) and map.ts
// points maplibre at it with setWorkerUrl().
const workerSource = fileURLToPath(
  new URL("./node_modules/maplibre-gl/dist/maplibre-gl-worker.mjs", import.meta.url),
);

function maplibreWorker(): Plugin {
  return {
    name: "hoptic-maplibre-worker",
    apply: "build",
    closeBundle() {
      cpSync(workerSource, fileURLToPath(new URL("./dist/maplibre-gl-worker.mjs", import.meta.url)));
    },
  };
}

function maplibreWorkerDev(): Plugin {
  return {
    name: "hoptic-maplibre-worker-dev",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use("/maplibre-gl-worker.mjs", (_req, res) => {
        res.setHeader("content-type", "text/javascript; charset=utf-8");
        res.end(readFileSync(workerSource));
      });
    },
  };
}

// `npm run dev` serves the UI from Vite and proxies the backend, so the UI
// can be iterated on without rebuilding the Rust binary. The production
// build is embedded into hoptic by rust-embed.
export default defineConfig({
  plugins: [maplibreWorker(), maplibreWorkerDev()],
  server: {
    proxy: {
      "/api": "http://127.0.0.1:7700",
      "/basemap": "http://127.0.0.1:7700",
      "/ws": { target: "ws://127.0.0.1:7700", ws: true },
    },
  },
  build: {
    target: "es2022",
  },
});
