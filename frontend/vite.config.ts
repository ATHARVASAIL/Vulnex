import { readFileSync } from "node:fs";

import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const { version } = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as { version: string };

const apiTarget = process.env.VITE_DEV_API_PROXY ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: { "/api": { target: apiTarget, changeOrigin: false } },
  },
  build: {
    // Vite 8 bundles with Rolldown; group vendors explicitly (priority wins).
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "react", test: /[\\/]node_modules[\\/](react|react-dom|react-router|scheduler)[\\/]/, priority: 20 },
            // Modules shared by Recharts and React Flow stay in vendor (claimed first: higher priority),
            // otherwise the graph group pulls them in recursively and vendor would import the graph chunk.
            { name: "shared", test: /[\\/]node_modules[\\/](d3-(interpolate|color|timer|ease)|use-sync-external-store)[\\/]/, priority: 16 },
            // React Flow and its d3 helpers load only with the relationship map (lazy import).
            { name: "graph", test: /[\\/]node_modules[\\/](@xyflow|zustand|classcat|d3-(zoom|drag|selection|transition|dispatch))[\\/]/, priority: 15 },
            { name: "vendor", test: /[\\/]node_modules[\\/]/, priority: 10 },
          ],
        },
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    // Browser journeys in e2e/ run with Playwright, not Vitest.
    include: ["src/**/*.test.{ts,tsx}"],
    css: false,
  },
});
