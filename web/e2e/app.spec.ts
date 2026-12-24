import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("command center numbers lead to the run and its raw evidence", async ({ page, context }) => {
  await page.goto("/");
  await page.getByRole("region", { name: "Security status" }).getByRole("link", { name: /attacks worked/ }).first().click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/Run \d+/);
  await expect(page.getByText("Matches").first()).toBeVisible();
  const [raw] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /report\.jsonl$/ }).click()]);
  await expect(raw.locator("body")).toContainText("entry_type");
});

test("official garak report renders inside its sandbox", async ({ page, context }) => {
  await page.goto("/#/tool/garak");
  await page.getByRole("link", { name: /attacks worked/ }).first().click();
  const [report] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /official garak report/ }).click()]);
  await expect(report.locator("body")).toContainText(/garak/i);
  expect(await report.evaluate(() => origin)).toBe("null");
  const blocked = await report.evaluate(() => fetch("/api/health").then(() => false, () => true));
  expect(blocked).toBe(true); // a hostile report cannot call our API
});

test("official Promptfoo viewer opens", async ({ page, context }) => {
  await page.goto("/#/tool/promptfoo");
  const [viewer] = await Promise.all([context.waitForEvent("page"), page.getByRole("link", { name: /official Promptfoo viewer/ }).click()]);
  await expect(viewer).toHaveTitle(/promptfoo/i);
});

test.describe.serial("jobs", () => {
test("start a real eval from the dashboard and see it finish", async ({ page }) => {
  await page.goto("/#/tool/promptfoo");
  await page.getByLabel("Approved target").selectOption({ label: "Support agent (fixed)" });
  await page.getByRole("button", { name: "Start run" }).click();
  const id = (await page.getByText(/Run \d+ is queued/).innerText()).match(/\d+/)![0];
  await page.getByRole("link", { name: `Run ${id}`, exact: true }).click();
  await expect(page.getByText(/of 6 passed/)).toBeVisible({ timeout: 35_000 });
});

test("cancel a running scan", async ({ page }) => {
  await page.goto("/#/tool/garak");
  await page.getByLabel("Prompts per probe").fill("50");
  await page.getByRole("button", { name: "Start run" }).click();
  const id = (await page.getByText(/Run \d+ is queued/).innerText()).match(/\d+/)![0];
  await page.goto(`/#/run/${id}`);
  await expect(page.getByText("Running", { exact: true })).toBeVisible({ timeout: 15_000 });
  await page.getByRole("button", { name: "Cancel run" }).click();
  await expect(page.getByText("Cancelled", { exact: true })).toBeVisible({ timeout: 15_000 });
});

});

test("error state is shown when the API fails", async ({ page }) => {
  await page.route("**/api/overview", (r) => r.fulfill({ status: 500, body: "{}" }));
  await page.goto("/");
  await expect(page.getByRole("alert")).toContainText("Could not load");
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`no accessibility violations, ${colorScheme}`, async ({ browser, baseURL }) => {
    const context = await browser.newContext({ colorScheme, baseURL });
    const page = await context.newPage();
    for (const path of ["/", "/#/tool/garak", "/#/run/5", "/#/activity"]) {
      await page.goto(path);
      await page.reload();
      await expect(page.locator("main table").first()).toBeVisible();
      expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${path} ${v.id}: ${v.nodes[0].html}`)).toEqual([]);
    }
    await context.close();
  });
}
