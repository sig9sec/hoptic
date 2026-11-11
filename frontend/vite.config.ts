import { cpSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";

// Assets that must exist as real files next to the build output, copied from
// npm packages so the repo does not vendor them:
// - maplibre v6 spawns its worker from `./maplibre-gl-worker.mjs` relative to
//   the importing bundle, computed with a runtime-built URL that bundlers
//   cannot rewrite; map.ts points maplibre at it with setWorkerUrl().
// - country flags (flag-icons, MIT) are loaded per ISO code as
//   `/flags/<code>.svg`, so only the flags actually shown are ever fetched.
const staticAssets: Array<{ from: string; to: string }> = [
  {
    from: "./node_modules/maplibre-gl/dist/maplibre-gl-worker.mjs",
    to: "./dist/maplibre-gl-worker.mjs",
  },
];

function copyStaticAssets(): Plugin {
  return {
    name: "hoptic-copy-static-assets",
    apply: "build",
    closeBundle() {
      for (const asset of staticAssets) {
        cpSync(
          fileURLToPath(new URL(asset.from, import.meta.url)),
          fileURLToPath(new URL(asset.to, import.meta.url)),
        );
      }
      cpSync(
        fileURLToPath(new URL("./node_modules/flag-icons/flags/4x3", import.meta.url)),
        fileURLToPath(new URL("./dist/flags", import.meta.url)),
        { recursive: true },
      );
    },
  };
}

// In dev mode the same files are served straight from node_modules.
function staticAssetsDev(): Plugin {
  return {
    name: "hoptic-static-assets-dev",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use("/maplibre-gl-worker.mjs", (_req, res) => {
        res.setHeader("content-type", "text/javascript; charset=utf-8");
        res.end(
          readFileSync(
            fileURLToPath(
              new URL("./node_modules/maplibre-gl/dist/maplibre-gl-worker.mjs", import.meta.url),
            ),
          ),
        );
      });
      server.middlewares.use("/flags", (req, res, next) => {
        const code = req.url?.replace(/^\/+/, "").replace(/\.svg$/, "");
        if (!code || !/^[a-z]{2}$/.test(code)) {
          next();
          return;
        }
        res.setHeader("content-type", "image/svg+xml");
        res.end(
          readFileSync(
            fileURLToPath(
              new URL(`./node_modules/flag-icons/flags/4x3/${code}.svg`, import.meta.url),
            ),
          ),
        );
      });
    },
  };
}

// `npm run dev` serves the UI from Vite and proxies the backend, so the UI
// can be iterated on without rebuilding the Rust binary. The production
// build is embedded into hoptic by rust-embed.
export default defineConfig({
  plugins: [copyStaticAssets(), staticAssetsDev()],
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
