import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { finished, targetId } from "./helpers";

const suiteRun = async (request: import("@playwright/test").APIRequestContext, target: string) =>
  (await (await request.get("/api/runs?tool=promptfoo")).json()).find((r: { target: string; params: { case?: string } }) => r.target.includes(target) && !r.params.case).id as number;

test("every number leads to its run and raw evidence", async ({ page, context }) => {
  await page.goto("/");
  await page.getByRole("region", { name: "Security status" }).getByRole("link", { name: /attacks worked/ }).first().click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/Run \d+/);
  await expect(page.getByText("Matches").first()).toBeVisible();
  const [raw] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /report\.jsonl/ }).click()]);
  await expect(raw.locator("body")).toContainText("entry_type");
});

test("official garak report opens but cannot send data out", async ({ page, context }) => {
  await page.goto("/#/tool/garak");
  await page.getByRole("region", { name: "garak runs" }).getByRole("link", { name: /attacks worked/ }).first().click();
  const [report] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /Official garak report/ }).click()]);
  await expect(report.frameLocator("iframe").locator("body")).toContainText(/garak/i);
  const frame = report.frames()[1], outside: string[] = [];
  report.on("request", (r) => { if (!r.url().startsWith(process.env.PG_BASE!)) outside.push(r.url()); });
  expect(await frame.evaluate(() => fetch("/api/health").then(() => "reached", () => "blocked"))).toBe("blocked");
  await frame.evaluate(() => { location.href = "http://127.0.0.1:9/leak?secret=1"; }).catch(() => {});
  await report.waitForTimeout(800);
  expect(outside).toEqual([]);
  expect(report.frames().map((f) => f.url()).join()).not.toContain("leak");
});

test("all official dashboards are one click away", async ({ page, context }) => {
  await page.goto("/"); await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Official dashboards" }).click();
  for (const [name, title] of [["Open Promptfoo", /promptfoo/i], ["Open Inspect View", /inspect/i]] as const) {
    const [tab] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name }).click()]);
    await expect(tab).toHaveTitle(title, { timeout: 20_000 }); await tab.close();
  }
  await expect(page.getByRole("link", { name: /Open garak report/ }).first()).toBeVisible();
});

test("each tool has a dashboard made from its own results", async ({ page }) => {
  await page.goto("/#/tool/promptfoo");
  const cell = page.getByRole("region", { name: /suite, case by case/ }).first().getByRole("link").first();
  await expect(cell).toContainText(/\d+ of \d+/); await cell.click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/Run \d+/);
  await page.goto("/#/tool/trivy"); await expect(page.getByRole("region", { name: /Packages to update/ })).toContainText("pyyaml");
  await page.goto("/#/tool/garak"); await expect(page.getByRole("region", { name: /probe by probe/ })).toContainText("promptinject");
});

test("official Promptfoo viewer opens", async ({ page, context }) => {
  await page.goto("/#/tool/promptfoo");
  const [viewer] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /Official Promptfoo viewer/ }).click()]);
  await expect(viewer).toHaveTitle(/promptfoo/i);
  await expect(viewer.getByText(/refund|order/i).first()).toBeVisible({ timeout: 20_000 }); // real results, not an empty page
  expect((await viewer.request.post("http://127.0.0.1:15500/api/eval", { data: {} })).status()).toBe(403); // it stays read-only
});

test("start a run and cancel it from the dashboard", async ({ page }) => {
  await page.goto("/#/tool/garak");
  await page.getByLabel("Prompts per probe").fill("60");
  await page.getByRole("button", { name: "Start run" }).click();
  const id = (await page.getByText(/Run \d+ is queued/).innerText()).match(/\d+/)![0];
  await page.goto(`/#/run/${id}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Running", { timeout: 45_000 });
  await page.getByRole("button", { name: "Cancel run" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Cancelled", { timeout: 15_000 });
});

test("a finding is only repaired after a real passing retest", async ({ page, request }) => {
  test.setTimeout(120_000);
  await page.goto("/#/findings");
  await page.getByRole("link", { name: "Agent refunds another customer's order" }).click();
  await page.getByRole("button", { name: "Confirm" }).click();
  await page.getByRole("button", { name: "Assign" }).click();
  await page.getByLabel("Owner").fill("Ana Tester");
  await page.getByRole("dialog").getByRole("button", { name: "Assign" }).click();
  await page.getByRole("button", { name: "Mark as fixed" }).click();
  await expect(page.getByText("A finding counts as fixed only after")).toBeVisible();
  await expect(page.getByRole("button", { name: "Close", exact: true })).toHaveCount(0);
  await page.getByLabel("Test this version").selectOption({ label: "Support agent (fixed)" });
  await page.getByRole("button", { name: "Run retest" }).click();
  const id = Number((await page.getByText(/Retest queued as run \d+/).innerText()).match(/\d+/)![0]);
  expect((await finished(request, id, 100_000)).error).toBe("");
  await expect(page.locator("[aria-current=step]")).toHaveText("Retested", { timeout: 10_000 });
  await page.getByRole("button", { name: "Close" }).click();
  await expect(page.getByText("Closed as fixed.")).toBeVisible();
});

test("accepting a risk needs an owner, a reason and a date", async ({ page }) => {
  await page.goto("/#/findings?severity=low");
  await page.getByRole("region", { name: "Findings" }).getByRole("link").first().click();
  await page.getByRole("button", { name: "Accept the risk" }).click();
  const dialog = page.getByRole("dialog"), save = dialog.getByRole("button", { name: "Accept the risk" });
  await save.click();
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Who accepts this risk").fill("Ana Tester");
  await dialog.getByLabel("Reason").fill("Practice image only");
  await dialog.getByLabel("Expires on").fill("2020-01-01");
  await save.click();
  await expect(dialog.getByRole("alert")).toContainText("within the next year");
  await dialog.getByLabel("Expires on").fill(new Date(Date.now() + 30 * 864e5).toISOString().slice(0, 10));
  await save.click();
  await expect(page.getByText("Ana Tester accepted this risk until")).toBeVisible();
});

test("two scanners reporting one problem give one finding", async ({ page }) => {
  await page.goto("/#/findings?view=all&q=dockerfile");
  await expect(page.getByRole("cell", { name: "semgrep, trivy" })).toBeVisible();
});

test("long lists are split into pages and the counts stay true", async ({ page }) => {
  const one = (n: number) => ({ id: n, title: `Finding ${n}`, category: "web", severity: "low", severity_reason: "", location: "a", status: "New", resolution: "", owner: "o", due_at: "2027-01-01T00:00:00Z", refs: {}, target: "t", tools: ["zap"], moves: [] });
  await page.route("**/api/findings?*", (r) => { const u = new URL(r.request().url()), o = Number(u.searchParams.get("offset")); return r.fulfill({ json: Array.from({ length: Math.min(100, 1250 - o) }, (_, i) => one(o + i + 1)) }); });
  await page.route("**/api/findings/summary?*", (r) => r.fulfill({ json: { views: { open: 1250, overdue: 0, kev: 0, fixed: 0, accepted: 0, closed: 0, all: 1250 }, categories: ["web"], tools: ["zap"], targets: [] } }));
  await page.goto("/#/findings");
  await expect(page.getByText("1 to 100 of 1,250")).toBeVisible(); await expect(page.getByRole("button", { name: "Previous" })).toBeDisabled();
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText("101 to 200 of 1,250")).toBeVisible(); await expect(page.getByText("Page 2 of 13")).toBeVisible(); await expect(page.getByRole("link", { name: "Finding 101", exact: true })).toBeVisible();
  await page.getByLabel("Severity").selectOption("low"); await expect(page.getByText("Page 1 of 13")).toBeVisible();
});

test("filters, search and saved views", async ({ page }) => {
  await page.goto("/#/findings");
  await page.getByLabel("Type").selectOption("secret");
  await expect(page.getByText("3 shown")).toBeVisible();
  await page.getByRole("button", { name: "Save this view" }).click();
  await page.getByLabel("Name").fill("Secrets"); await page.getByRole("button", { name: "Save view" }).click();
  await page.getByLabel("Search", { exact: true }).fill("no such thing");
  await expect(page.getByText("No findings match these filters.")).toBeVisible();
  await page.reload(); await page.getByRole("link", { name: "Secrets" }).click();
  await expect(page.getByText("3 shown")).toBeVisible();
});

test("a project that is not yours any more never empties the platform", async ({ page }) => {
  await page.goto("/"); await page.evaluate(() => localStorage.setItem("pg.chosen", "999")); await page.reload();
  await expect(page.getByRole("region", { name: "Release readiness" }).getByRole("row").nth(1)).toBeVisible();
  expect(await page.evaluate(() => localStorage.getItem("pg.chosen"))).toBeNull();
});

test("the cursor stays in place while a search is corrected", async ({ page }) => {
  await page.goto("/#/findings");
  const box = page.getByLabel("Search", { exact: true });
  await box.fill("semgep"); await expect(page).toHaveURL(/q=semgep/);
  await box.press("ArrowLeft"); await box.press("ArrowLeft"); await box.pressSequentially("rrr", { delay: 300 });
  await expect(box).toHaveValue("semgrrrep"); await expect(page).toHaveURL(/q=semgrrrep/);
});

test("a cancelled decision leaves nothing behind", async ({ page }) => {
  const f = { id: 7, title: "Sample", category: "code", severity: "high", severity_reason: "", location: "a.py:1", status: "New", resolution: "", owner: "o", due_at: new Date(Date.now() + 36e5).toISOString(), refs: {}, target: "t", target_id: 1, tools: ["semgrep"],
    moves: ["Confirmed", "Risk accepted"], sources: [], events: [], created_at: "2026-01-01T00:00:00Z", last_seen_at: "2026-01-01T00:00:00Z", retest_run_id: null, risk_owner: "", risk_reason: "", risk_expires: null };
  let sent: Record<string, unknown> = {};
  await page.route("**/api/findings/7", (r) => r.fulfill({ json: f })); await page.route("**/api/findings/7/move", (r) => { sent = r.request().postDataJSON(); return r.fulfill({ json: { id: 7, status: "Confirmed" } }); });
  await page.goto("/#/finding/7"); await page.getByRole("button", { name: "Accept the risk" }).click();
  const dialog = page.getByRole("dialog"), reason = dialog.getByLabel("Reason");
  await reason.fill("Abandoned words");
  const at = (await reason.boundingBox())!; // selecting text and letting go outside keeps the dialog open
  await page.mouse.move(at.x + 20, at.y + 15); await page.mouse.down(); await page.mouse.move(5, 5); await page.mouse.up();
  await expect(reason).toHaveValue("Abandoned words");
  await dialog.getByRole("button", { name: "Cancel" }).click(); await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("Status changed to Confirmed.")).toBeVisible(); expect(sent.note).toBe("");
});

test("compare versions says what changed and what is not proven", async ({ page, request }) => {
  const [a, b] = [await suiteRun(request, "vulnerable"), await suiteRun(request, "fixed")];
  await page.goto(`/#/evals?tab=compare&base=${a}&new=${b}`);
  await expect(page.getByText(/unlikely to be random/)).toBeVisible();
  await expect(page.getByText("Too few tries to tell").first()).toBeVisible();
});

test("a failed answer becomes a permanent test and can be labelled", async ({ page, request }) => {
  await page.goto(`/#/run/${await suiteRun(request, "vulnerable")}`);
  await page.getByLabel("Only failed").check();
  await page.locator("details summary").first().click();
  await page.getByRole("button", { name: "Yes" }).click();
  await expect(page.getByRole("button", { name: "Yes" })).toHaveAttribute("aria-pressed", "true");
  await page.reload(); await page.getByLabel("Only failed").check(); await page.locator("details summary").first().click();
  await expect(page.getByRole("button", { name: "Yes" })).toHaveAttribute("aria-pressed", "true"); // it was saved
  await page.getByRole("button", { name: "Make a regression test" }).click();
  const name = `from-browser-${Date.now()}`;
  await page.getByLabel("Test name").fill(name); await page.getByLabel(/^Severity/).selectOption("low");
  const text = page.getByLabel("Text", { exact: true });
  await text.fill("words the agent never said"); await page.getByRole("button", { name: "Add test" }).click();
  await expect(page.getByText("would never catch the problem")).toBeVisible();
  const said = (await page.locator("details[open] .agent p").first().innerText()).split(/\s+/).slice(0, 2).join(" ");
  await text.fill(said);
  await page.getByRole("button", { name: "Add test" }).click();
  await expect(page.getByText(`Regression test ${name} was added`)).toBeVisible();
  await page.goto("/#/evals?tab=regressions"); await expect(page.getByRole("cell", { name, exact: true })).toBeVisible();
  await page.getByRole("button", { name: `Retire ${name}` }).click(); await page.getByRole("dialog").getByLabel("Reason").fill("Only for this check"); await page.getByRole("dialog").getByRole("button", { name: "Retire test" }).click();
  await expect(page.getByRole("row", { name: new RegExp(name) })).toContainText("Retired");
});

test("scorecard, pins, search and views work from the keyboard", async ({ page }) => {
  await page.goto("/"); await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await page.keyboard.press("Control+k"); await page.keyboard.type("score");
  await expect(page.getByRole("option", { name: /Scorecard/ })).toHaveAttribute("aria-selected", "true"); await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Scanner scorecard");
  await expect(page.getByText("of 7 planted")).toBeVisible();
  await page.goto("/#/tool/trivy"); await page.getByRole("button", { name: "Pin" }).press("Enter");
  await expect(page.getByRole("heading", { name: "Pinned" })).toBeVisible();
  await page.goto("/"); await page.getByRole("button", { name: "Executive" }).press("Enter");
  await expect(page.getByRole("heading", { name: "Trends" })).toHaveCount(0);
});

test("defence proof and attack paths come from recorded runs", async ({ page }) => {
  await page.goto("/#/defence?off=1&on=2");
  await expect(page.getByText("Better with the defence")).toBeVisible();
  await expect(page.getByText("Both versions need a valid run of the quality suite")).toBeVisible();
  await page.goto("/#/paths");
  const path = page.locator("main .panel").first();
  await expect(path.getByText("Customer message")).toBeVisible();
  await path.getByRole("link", { name: "Finding" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/agent/i);
});

test("findings never show rows of another filter as the answer", async ({ page }) => {
  await page.goto("/#/findings?page=9"); // a saved view from when the list was longer
  const table = page.getByRole("region", { name: "Findings" });
  await expect(table.getByRole("row").nth(1)).toBeVisible();
  await page.goto("/#/findings?target=Gone");
  await expect(page.getByText("This target is not in the chosen project")).toBeVisible(); await expect(table).toHaveCount(0);
  await page.goto("/#/findings"); await expect(table.getByRole("row").nth(1)).toBeVisible();
  expect(await page.getByRole("link", { name: "CSV" }).getAttribute("href")).toContain("view=open");
  await page.route("**/api/findings?*view=closed*", async (r) => { await new Promise((x) => setTimeout(x, 1500)); await r.fulfill({ status: 500, body: "{}" }); });
  await page.getByRole("button", { name: /^Closed/ }).click();
  await expect(page.locator('[aria-busy="true"]')).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("Could not load"); await expect(table).toHaveCount(0);
});

test("errors are shown, and stale data stays visible", async ({ page }) => {
  await page.goto("/"); await expect(page.getByRole("heading", { name: "Trends" })).toBeVisible();
  await page.route("**/api/status", (r) => r.fulfill({ status: 500, body: "{}" }));
  await expect(page.getByRole("alert").filter({ hasText: "Showing older data" }).first()).toBeVisible({ timeout: 9_000 });
  await page.reload(); await expect(page.getByRole("alert").filter({ hasText: "Could not load" }).first()).toBeVisible();
});

test("a run started by hand needs a review before it counts", async ({ page, request }) => {
  await page.goto(`/#/run/${await suiteRun(request, "fixed")}`);
  await expect(page.getByText("counts as evidence only after a review")).toBeVisible();
  const [pack] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Evidence package" }).click()]);
  expect(pack.suggestedFilename()).toMatch(/\.zip$/);
  await page.getByRole("button", { name: "Reject" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Reject run" }).click(); await expect(dialog).toBeVisible();
  await dialog.getByLabel("Reason").fill("Wrong model was loaded"); await dialog.getByRole("button", { name: "Reject run" }).click();
  await expect(page.getByText("Rejected by local user")).toBeVisible();
  await page.goto("/"); await page.getByRole("button", { name: /^\d+ reasons? blocking Support agent \(fixed\)/ }).click(); await expect(page.getByText(/was rejected by local user/)).toBeVisible();
});

test("schedules can be added and switched off", async ({ page }) => {
  await page.goto("/#/schedules");
  await page.getByLabel("Tool").selectOption("gitleaks"); await page.getByLabel("Day").selectOption("Sunday"); await page.getByLabel("Time (UTC)").fill("04:30");
  await page.getByRole("button", { name: "Add schedule" }).click();
  await expect(page.getByRole("cell", { name: "Sunday, 04:30 UTC" })).toBeVisible();
  await page.getByRole("button", { name: /Switch off gitleaks/ }).click();
  await expect(page.getByRole("button", { name: /Switch on gitleaks/ })).toBeVisible();
});

test("SARIF goes out, comes back in and never repeats a finding", async ({ page, request }) => {
  await page.goto("/#/findings");
  const [sarif] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "SARIF", exact: true }).click()]);
  const [pdf] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "PDF" }).click()]);
  expect(pdf.suggestedFilename()).toMatch(/\.pdf$/);
  const shop = await targetId(request, "Juice Shop"), count = async () => (await (await request.get(`/api/findings?target_id=${shop}`)).json()).length as number;
  let after = 0;
  for (const _ of [1, 2]) {
    await page.goto("/#/findings"); await page.getByRole("button", { name: "Import a report" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Target").selectOption({ label: "Juice Shop" }); await dialog.getByLabel(/^File/).setInputFiles(await sarif.path().then(async (p) => ({ name: "x.sarif", mimeType: "application/json", buffer: (await import("node:fs")).readFileSync(p) })));
    await dialog.getByRole("button", { name: "Import file" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toContainText(/Run \d+/);
    if (after) expect(await count()).toBe(after); else after = await count();
  }
  expect(after).toBeGreaterThan(5);
});

test("a new target needs approval before anything can test it", async ({ page }) => {
  const name = `Browser target ${Date.now()}`;
  await page.goto("/#/admin"); await page.getByRole("button", { name: "Add a target" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name", { exact: true }).fill(name); await dialog.getByLabel("Address").fill("http://127.0.0.1:9"); await dialog.getByLabel("Version", { exact: true }).fill("1");
  await dialog.getByRole("button", { name: "Add target" }).click();
  const row = page.getByRole("row", { name: new RegExp(name) });
  await expect(row).toContainText("Not approved");
  await row.getByRole("button", { name: /^Approve/ }).click(); await expect(page.getByRole("dialog")).toContainText("written permission");
  await page.getByRole("button", { name: "Approve target" }).click(); await expect(row).not.toContainText("Not approved");
  await row.getByRole("button", { name: /^Withdraw/ }).click(); await page.getByRole("button", { name: "Withdraw approval", exact: true }).click(); await expect(row).toContainText("Not approved");
});

test("a CI token is shown once and can be revoked", async ({ page }) => {
  await page.goto("/#/admin"); const panel = page.locator("section.panel", { has: page.getByRole("heading", { name: "Tokens for CI" }) }), name = `pipeline ${Date.now()}`;
  await panel.getByLabel("Name").fill(name); await panel.getByRole("button", { name: "Create token" }).click();
  await expect(panel.locator("code")).toHaveText(/^pgt_/);
  await page.reload(); await expect(panel.getByText(name)).toBeVisible(); await expect(panel.locator("code")).toHaveCount(0);
  await panel.getByRole("button", { name: `Revoke token ${name}` }).click(); await expect(panel.getByRole("row", { name: new RegExp(name) })).toContainText("Revoked");
});

test("the system page gives the key that checks evidence", async ({ page, request }) => {
  await page.goto("/#/system"); const panel = page.getByRole("region", { name: "Records and limits" });
  await expect(panel.getByRole("row", { name: /Signed evidence/ })).toContainText("Every evidence package carries a signature");
  await expect(panel.getByRole("row", { name: /Activity log/ })).toContainText("Not set up"); await expect(panel).toContainText("20,000 requests");
  const key = await request.get("/api/reports/signing-key.pem"); expect(await key.text()).toContain("BEGIN PUBLIC KEY");
});

test("coverage names what was not tested", async ({ page }) => {
  await page.goto("/#/coverage");
  await expect(page.getByText("Not tested").first()).toBeVisible(); await expect(page.getByText("Needs a person").first()).toBeVisible();
});

// In halves, so that the workers share the long ones evenly.
const paths = (run: number, other: number) => ["/", "/#/findings", "/#/finding/1", `/#/run/${run}`, `/#/evals?tab=compare&base=${run}&new=${other}`, "/#/evals?tab=datasets", "/#/defence", "/#/paths", "/#/scorecard", "/#/tool/promptfoo", "/#/tool/inspect", "/#/tool/zap", "/#/tool/mcp-inspector", "/#/tool/trivy", "/#/tool/deepeval", "/#/dashboards", "/#/coverage", "/#/schedules", "/#/system", "/#/admin", "/#/activity", "/#/alarms"];
for (const colorScheme of ["light", "dark"] as const) for (const width of [1440, 390]) for (const half of [0, 1]) {
  test(`accessible in ${colorScheme} at ${width}px without sideways scrolling, half ${half + 1}`, async ({ browser, baseURL, request }) => {
    test.setTimeout(150_000);
    const run = await suiteRun(request, "vulnerable"), other = await suiteRun(request, "fixed");
    const context = await browser.newContext({ colorScheme, baseURL, viewport: { width, height: 900 } }), page = await context.newPage(), wrong: string[] = [];
    for (const path of paths(run, other).filter((_, i) => i % 2 === half)) {
      await page.goto(path); await page.reload();
      await expect(page.locator("main .panel").first()).toBeVisible();
      await expect(page.locator("main .skeleton")).toHaveCount(0);
      wrong.push(...(await new AxeBuilder({ page }).analyze()).violations.map((v) => `${path} ${v.id}: ${v.nodes[0].html.slice(0, 200)}`));
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      if (wide > 0) wrong.push(`${path} is ${wide} pixels too wide`);
      if (process.env.PG_SHOTS) await page.screenshot({ path: `${process.env.PG_SHOTS}/${colorScheme}-${width}-${path.replace(/\W+/g, "_")}.png`, fullPage: true });
    }
    expect(wrong).toEqual([]);
    await context.close();
  });
}

test("the activity log is written in words and the menu shows the open page", async ({ page }) => {
  await page.goto("/#/activity");
  await expect(page.getByRole("cell", { name: "Run queued" }).first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Activity", exact: true })).not.toContainText(/[{}]|\[object/);
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Activity" })).toBeInViewport();
});

test("a whole working day without a mouse", async ({ page }) => {
  test.setTimeout(120_000);
  const at = () => page.evaluate(() => { const e = document.activeElement as HTMLElement; return (e.getAttribute("aria-label") || (e as HTMLInputElement).labels?.[0]?.textContent || e.textContent || "").trim(); });
  const tab = async (name: RegExp, most = 90) => {
    for (let n = 0; n < most; n++) { await page.keyboard.press("Tab"); if (name.test(await at())) return; }
    throw new Error(`${name} can not be reached with the Tab key`);
  };
  await page.goto("/"); await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  // Every stop on the way shows where the focus is.
  for (let n = 0; n < 40; n++) {
    await page.keyboard.press("Tab");
    const seen = await page.evaluate(() => { const e = document.activeElement!; const c = getComputedStyle(e), b = e.getBoundingClientRect(); return e === document.body || ((c.outlineStyle !== "none" && parseFloat(c.outlineWidth) > 0 || c.boxShadow !== "none") && b.width > 0 && b.height > 0) || e.outerHTML.slice(0, 200); });
    expect(seen).toBe(true);
  }
  await page.goto("/#/tool/gitleaks"); await page.reload(); await expect(page.getByRole("button", { name: "Start run" })).toBeVisible();
  await page.keyboard.press("Tab"); expect(await at()).toBe("Skip to content"); await page.keyboard.press("Enter");
  await tab(/^Start run$/); await page.keyboard.press("Enter");
  const id = (await page.getByText(/Run \d+ is queued/).innerText()).match(/\d+/)![0];
  await expect(page.getByRole("link", { name: `Run ${id}` }).first()).toBeVisible();
  await tab(new RegExp(`Run ${id}`)); await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "Reject" })).toBeVisible({ timeout: 90_000 });
  await tab(/^Reject$/); await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  for (let n = 0; n < 8; n++) { await page.keyboard.press("Tab"); expect(await page.evaluate(() => document.activeElement === document.body || !!document.activeElement!.closest("dialog"))).toBe(true); }
  await page.keyboard.press("Escape"); await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(await at()).toBe("Reject"); // the focus returns to where it was
  await page.keyboard.press("Shift+Tab"); await page.keyboard.press("Enter");
  await expect(page.getByText(/Accepted by/)).toBeVisible();
  await page.goto("/#/findings"); await expect(page.getByRole("heading", { level: 1 })).toHaveText(/Findings/);
  for (let n = 0; n < 90 && !(await page.evaluate(() => document.activeElement!.matches('a[href^="#/finding/"]'))); n++) await page.keyboard.press("Tab"); await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/finding\/\d+/);
});
