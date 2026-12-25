import { expect, test } from "@playwright/test";
import { CODE, finished, FIXED, start, VULNERABLE } from "./helpers";

test("every tool completes a real run", async ({ request }) => {
  test.setTimeout(600_000); // the model answers slowly while the machine is busy
  const ids = [
    await start(request, CODE, "gitleaks"), await start(request, CODE, "semgrep"), await start(request, CODE, "trivy"),
    await start(request, VULNERABLE, "garak", { prompts: 3 }), await start(request, VULNERABLE, "promptfoo", { suite: "security", repeats: 1 }),
    await start(request, FIXED, "promptfoo", { suite: "security", repeats: 1 }),
    await start(request, CODE, "osv"), await start(request, "Notes MCP server (vulnerable)", "mcp-inspector"), await start(request, "Notes MCP server (fixed)", "mcp-inspector")];
  for (const id of ids) {
    const run = await finished(request, id, 300_000);
    expect(run.error, `${run.tool} run`).toBe("");
    expect(run.evidence.every((e: { intact: boolean }) => e.intact)).toBe(true);
  }
});
