import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { finished, start } from "./helpers";

const suiteRun = async (request: import("@playwright/test").APIRequestContext, target: string) =>
  (await (await request.get("/api/runs?tool=promptfoo")).json()).find((r: { target: string; params: { case?: string } }) => r.target.includes(target) && !r.params.case).id as number;

test("every number leads to its run and raw evidence", async ({ page, context }) => {
  await page.goto("/");
  await page.getByRole("region", { name: "Security status" }).getByRole("link", { name: /attacks worked/ }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/Run \d+/);
  await expect(page.getByText("Matches").first()).toBeVisible();
  const [raw] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /report\.jsonl/ }).click()]);
  await expect(raw.locator("body")).toContainText("entry_type");
});

test("official garak report opens but cannot send data out", async ({ page, context }) => {
  await page.goto("/#/tool/garak");
  await page.getByRole("region", { name: "garak runs" }).getByRole("link", { name: /Run \d+/ }).first().click();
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

test("official Promptfoo viewer opens", async ({ page, context }) => {
  await page.goto("/#/tool/promptfoo");
  const [viewer] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /Official Promptfoo viewer/ }).click()]);
  await expect(viewer).toHaveTitle(/promptfoo/i);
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
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Agent");
});

test("errors are shown, and stale data stays visible", async ({ page }) => {
  await page.goto("/"); await expect(page.getByRole("heading", { name: "Trends" })).toBeVisible();
  await page.route("**/api/status", (r) => r.fulfill({ status: 500, body: "{}" }));
  await expect(page.getByRole("alert").first()).toContainText("Showing older data", { timeout: 9_000 });
  await page.reload(); await expect(page.getByRole("alert").first()).toContainText("Could not load");
});

for (const colorScheme of ["light", "dark"] as const) for (const width of [1440, 390]) {
  test(`accessible in ${colorScheme} at ${width}px without sideways scrolling`, async ({ browser, baseURL, request }) => {
    const run = await suiteRun(request, "vulnerable"), other = await suiteRun(request, "fixed");
    const context = await browser.newContext({ colorScheme, baseURL, viewport: { width, height: 900 } }), page = await context.newPage();
    for (const path of ["/", "/#/findings", "/#/finding/1", `/#/run/${run}`, `/#/evals?tab=compare&base=${run}&new=${other}`, "/#/evals?tab=datasets", "/#/defence", "/#/paths", "/#/scorecard", "/#/tool/promptfoo", "/#/tool/inspect", "/#/activity"]) {
      await page.goto(path); await page.reload();
      await expect(page.locator("main .panel").first()).toBeVisible();
      await expect(page.locator("main .skeleton")).toHaveCount(0);
      expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${path} ${v.id}: ${v.nodes[0].html.slice(0, 200)}`)).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), path).toBeLessThanOrEqual(0);
    }
    await context.close();
  });
}
