import { defineConfig } from "@playwright/test";

// Runs against the real local stack: database, API, worker, relay and practice agents.
export default defineConfig({
  testDir: "e2e", fullyParallel: true, workers: 3, timeout: 45_000, reporter: "list",
  use: { baseURL: "http://127.0.0.1:8100", channel: process.env.PG_BROWSER ?? "msedge", screenshot: "only-on-failure" },
});
