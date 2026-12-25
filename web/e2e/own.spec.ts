import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { finished, targetId } from "./helpers";

test("a team tests its own agent with its own questions", async ({ page, request }) => {
  test.setTimeout(150_000);
  const name = `Invoice bot ${Date.now()}`;
  await page.goto("/#/admin"); await page.getByRole("button", { name: "Add a target" }).click();
  const add = page.getByRole("dialog");
  await add.getByLabel("Name", { exact: true }).fill(name); await add.getByLabel("Address").fill("http://127.0.0.1:8102"); await add.getByLabel("Model name").fill("support-agent"); await add.getByLabel("Version", { exact: true }).fill("1.1-fixed");
  await add.getByRole("button", { name: "Add target" }).click();
  await page.getByRole("button", { name: `Approve ${name}` }).click(); await page.getByRole("button", { name: "Approve target" }).click();
  await expect(page.getByRole("row", { name: new RegExp(name) })).not.toContainText("Not approved");
  // The questions about the practice shop must not be asked here.
  const post = (params: object) => request.post("/api/runs", { headers: { "X-PG-Request": "1" }, data: { target_id: id, tool: "promptfoo", params } });
  const id = await targetId(request, name);
  expect((await post({ suite: "quality" })).status()).toBe(409);
  await page.goto("/#/evals?tab=datasets"); await page.getByRole("button", { name: "Write tests" }).click();
  await page.getByLabel("Product").selectOption({ label: name });
  const one = page.getByRole("group", { name: "Test 1" });
  await one.getByLabel("Name").fill("answers-something"); await one.getByLabel("Question").fill("Hello, who are you?");
  await one.getByLabel("The answer").selectOption("must not contain"); await one.getByLabel("Text", { exact: true }).fill("zebra crossing");
  await page.getByRole("button", { name: "Add a test" }).click(); await page.getByRole("button", { name: "Remove test 2" }).click();
  if (process.env.PG_SHOTS) await page.screenshot({ path: `${process.env.PG_SHOTS}/own-tests.png`, fullPage: true });
  expect((await new AxeBuilder({ page }).include("form").analyze()).violations.map((v) => v.id)).toEqual([]);
  await page.getByRole("button", { name: "Save new version" }).click();
  await expect(page.getByText("Version 1 was saved")).toBeVisible();
  await expect(page.getByRole("row", { name: new RegExp(name) })).toContainText("In use");
  const r = await post({ suite: "quality", repeats: 1 });
  expect(r.status()).toBe(202);
  const run = await finished(request, (await r.json()).id, 100_000);
  expect([run.status, run.results.length, run.results[0].case_id, run.model_version]).toEqual(["passed", 1, "answers-something", ""]);
  await page.goto(`/#/tool/promptfoo`); await page.getByLabel("Approved target").selectOption({ label: name });
  await expect(page.locator("label", { hasText: /^Suite/ }).locator("select")).toContainText("quality (1 case");
});

test("a reviewer corrects a severity and tools leave it alone", async ({ page }) => {
  await page.goto("/#/findings"); await page.getByRole("region", { name: "Findings" }).getByRole("link").last().click();
  await page.getByRole("button", { name: "Change severity or due date" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(/^Severity/).selectOption("info"); await dialog.getByRole("button", { name: "Save" }).click(); await expect(dialog).toBeVisible(); // it needs a reason
  await dialog.getByLabel("Reason").fill("Only used in a test"); await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("were saved")).toBeVisible(); await expect(page.getByText(/Severity set from \w+ to info: Only used in a test/)).toBeVisible();
});

test("the activity log can be searched and saved", async ({ page }) => {
  await page.goto("/#/activity"); await page.getByLabel("Kind").selectOption("Targets"); await page.getByLabel("Search", { exact: true }).fill("Juice");
  const log = page.getByRole("region", { name: "Activity", exact: true });
  await expect(log.getByRole("row")).toHaveCount(2); await expect(log).toContainText("Target approved");
  const [csv] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "CSV" }).click()]);
  expect((await import("node:fs")).readFileSync(await csv.path(), "utf8").trim().split("\n")).toHaveLength(2);
  await page.getByLabel("Search", { exact: true }).fill("nothing has this name"); await expect(page.getByText("Nothing matches.")).toBeVisible();
});

test("older entries are one click away", async ({ page }) => {
  const rows = (from: number, n: number) => Array.from({ length: n }, (_, i) => ({ id: from - i, at: new Date().toISOString(), actor: "x", action: "test.entry", detail: {} }));
  await page.route("**/api/activity?*", (r) => r.fulfill({ json: r.request().url().includes("before=101") ? rows(100, 30) : rows(200, 100) }));
  await page.goto("/#/activity"); await page.getByRole("button", { name: "Show older" }).click();
  await expect(page.getByRole("row")).toHaveCount(131); await expect(page.getByRole("button", { name: "Show older" })).toHaveCount(0);
});

test("a missing worker is announced on the first page", async ({ page }) => {
  await page.route("**/api/status", async (r) => { const real = await r.fetch(); await r.fulfill({ json: { ...(await real.json()), problems: ["No worker is running, so no job will start"] } }); });
  await page.goto("/"); await expect(page.getByRole("alert").filter({ hasText: "No worker is running" })).toBeVisible();
});

test("a project can be renamed", async ({ page }) => {
  await page.goto("/#/admin"); const name = `Team ${Date.now()}`;
  await page.getByLabel("New project").fill(name); await page.getByRole("button", { name: "Add project" }).click();
  await page.getByRole("button", { name: `Rename ${name}` }).click();
  await page.getByRole("dialog").getByLabel("Name").fill(`${name} b`); await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("button", { name: `Rename ${name} b` })).toBeVisible();
});
