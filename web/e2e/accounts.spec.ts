import { expect, test } from "@playwright/test";
import { finished } from "./helpers";

test("an API is tested with an account from the browser, and its open door is a finding", async ({ page, request }) => {
  test.setTimeout(240_000);
  await page.goto("/#/tool/schemathesis");
  await page.getByLabel("Approved target").selectOption({ label: "Bookshop API (vulnerable)" });
  await page.getByLabel("Test as").selectOption("signed-in");
  await page.getByLabel("Calls per operation").fill("10");
  await page.getByRole("button", { name: "Start run" }).click();
  const id = Number(/Run (\d+) is queued/.exec(await page.getByText(/Run \d+ is queued/).innerText())![1]);
  const run = await finished(request, id, 200_000);
  expect(run.error).toBe("");
  expect(run.params.suite).toBe("signed-in");
  await page.goto("/#/findings");
  await expect(page.getByText("API accepts requests without authentication: GET /orders/export (with an account)").first()).toBeVisible();
  await page.goto("/#/tool/mcp-inspector");
  await expect(page.getByLabel("Test as")).toHaveCount(0);
  await page.goto("/#/tool/zap");
  await expect(page.getByLabel("Test as").locator("option")).toHaveText(["Visitor without an account", "Test account"]);
});
