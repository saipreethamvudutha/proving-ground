import { defineConfig } from "@playwright/test";

// Started by scripts/e2e.py, which provides a clean database, API and worker.
if (!process.env.PG_BASE) throw new Error("Run scripts/e2e.py instead, so tests never touch real data");
const use = { baseURL: process.env.PG_BASE, channel: process.env.PG_BROWSER ?? "msedge", screenshot: "only-on-failure" as const };
export default defineConfig({
  testDir: "e2e", fullyParallel: true, workers: 4, timeout: 60_000, reporter: "list", use,
  projects: [
    { name: "empty", testMatch: "empty.spec.ts" },
    { name: "data", testMatch: "data.setup.ts", dependencies: ["empty"], timeout: 170_000 },
    { name: "app", testMatch: /(app|own|accounts|alarms|traffic)\.spec\.ts/, dependencies: ["data"] },
    { name: "stop", testMatch: "stop.spec.ts", dependencies: ["app"] },
    ...(process.env.PG_PRACTICE_PASSWORD ? [{ name: "signon", testMatch: "signon.spec.ts" }] : []),
  ],
});
