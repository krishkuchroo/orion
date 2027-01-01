import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The build lands inside the Python package, so `orion ui` serves it with no Node at run time.
// The graph library and the code highlighter are imported lazily and so land in their own chunks.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "../orion/ui/static", emptyOutDir: true, chunkSizeWarningLimit: 1500 },
  server: { port: 5173, proxy: { "/api": "http://127.0.0.1:7700" } },
  preview: { port: 4173 },
  test: { environment: "jsdom", include: ["src/**/*.test.{ts,tsx}"], restoreMocks: true },
});
