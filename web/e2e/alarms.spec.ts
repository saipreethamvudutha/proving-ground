import { expect, test } from "@playwright/test";
import { finished, FIXED, start } from "./helpers";

test("a planted key raises an alarm, and a person writes down what it was", async ({ page, playwright, baseURL }) => {
  await page.goto("/#/alarms");
  await page.getByLabel("Name").fill("Old settings");
  await page.getByLabel("Where you will put it").fill("Private wiki");
  await page.getByRole("button", { name: "Make a key" }).click();
  const key = (await page.locator("code").innerText()).trim();
  const stranger = await playwright.request.newContext({ baseURL, extraHTTPHeaders: { Authorization: `Bearer ${key}` } });
  expect((await stranger.get("/api/runs")).status()).toBe(401);
  await stranger.dispose();
  const row = page.getByRole("region", { name: "Alarms", exact: true }).getByRole("row", { name: /planted key Old settings/ });
  await expect(row).toContainText("the API of the platform", { timeout: 15_000 });
  await row.getByRole("button").click();
  await page.getByLabel("What did you find?").fill("Our own test");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(row).toContainText("Our own test", { timeout: 15_000 });
  await expect(page.locator("body")).not.toContainText("undefined");
});

test("the alarm drill passes with real sandboxes", async ({ page, request }) => {
  test.setTimeout(240_000);
  const id = await start(request, FIXED, "drill"), run = await finished(request, id, 200_000);
  expect([run.status, run.error, run.summary.passed]).toEqual(["passed", "", 6]);
  await page.goto("/#/tool/drill");
  await expect(page.getByText("in a result file").first()).toBeVisible();
});
