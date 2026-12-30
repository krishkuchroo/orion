import { defineConfig } from "@playwright/test";

// End-to-end tests run against the fixtures build of the app: no server, graph or model is needed.
export default defineConfig({
  testDir: "e2e",
  timeout: 30_000,
  fullyParallel: true,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:4173",
    viewport: { width: 1440, height: 900 },
    // PW_EXECUTABLE runs the tests in a browser that is already on the machine, so nothing is downloaded.
    launchOptions: process.env.PW_EXECUTABLE ? { executablePath: process.env.PW_EXECUTABLE } : {},
  },
  webServer: {
    command: "VITE_FIXTURES=1 npx vite --port 4173 --strictPort --host 127.0.0.1",
    url: "http://127.0.0.1:4173",
    reuseExistingServer: true,
    timeout: 60_000,
  },
});
