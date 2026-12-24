import { expect, test } from "@playwright/test";

test("a new install explains every empty page", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("The quality suite has never run")).toHaveCount(3);
  await expect(page.getByText("Nothing is running. Open a tool to start a run.")).toBeVisible();
  await expect(page.getByText("No open findings.")).toBeVisible();
  await page.goto("/#/findings"); await expect(page.getByText("No findings match these filters.")).toBeVisible();
  await page.goto("/#/evals?tab=baselines"); await expect(page.getByText("No baseline is approved.")).toBeVisible();
  await page.goto("/#/scorecard"); await expect(page.getByRole("link", { name: "Run gitleaks on Sample shop code" })).toBeVisible();
});
