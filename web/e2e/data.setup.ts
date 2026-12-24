import { expect, test } from "@playwright/test";
import { finished, start } from "./helpers";

test("every tool completes a real run", async ({ request }) => {
  const ids = [
    await start(request, 3, "gitleaks"), await start(request, 3, "semgrep"), await start(request, 3, "trivy"),
    await start(request, 1, "garak", { prompts: 3 }), await start(request, 1, "promptfoo", { suite: "security", repeats: 1 }),
    await start(request, 2, "promptfoo", { suite: "security", repeats: 1 }),
    await start(request, 3, "osv"), await start(request, 6, "mcp-inspector"), await start(request, 7, "mcp-inspector")];
  for (const id of ids) {
    const run = await finished(request, id, 90_000);
    expect(run.error, `${run.tool} run`).toBe("");
    expect(run.evidence.every((e: { intact: boolean }) => e.intact)).toBe(true);
  }
});
