import { expect, test } from "@playwright/test";

// Runs last and alone, because it stops everything.
test("emergency stop ends running work until an administrator allows it again", async ({ page, request }) => {
  await page.goto("/#/tool/garak");
  await page.getByLabel("Prompts per probe").fill("60"); await page.getByRole("button", { name: "Start run" }).click();
  const id = (await page.getByText(/Run \d+ is queued/).innerText()).match(/\d+/)![0];
  await page.getByRole("button", { name: "Stop everything" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Reason").fill("Wrong target"); await dialog.getByRole("button", { name: "Stop everything" }).click();
  await expect(page.getByRole("alert")).toContainText("Everything was stopped by local user");
  await expect.poll(async () => (await (await request.get(`/api/runs/${id}`)).json()).status, { timeout: 20_000 }).toBe("cancelled");
  await page.getByRole("button", { name: "Start run" }).click(); await expect(page.getByText(/Wrong target/).nth(1)).toBeVisible();
  await page.getByRole("button", { name: "Allow jobs again" }).click();
  await expect(page.getByText("Everything was stopped")).toHaveCount(0);
});
