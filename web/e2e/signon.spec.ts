import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

// Started by scripts/check_signon.py --browser, against the real local Keycloak.
test("sign in, see only what the role allows, sign out", async ({ page }) => {
  await page.goto("/"); await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
  expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id)).toEqual([]);
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.locator("#username").fill("auditor"); await page.locator("#password").fill(process.env.PG_PRACTICE_PASSWORD!); await page.locator("#kc-login").click();
  await expect(page.getByText("Auditor Practice")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Command center");
  await expect(page.getByRole("link", { name: "Administration" })).toHaveCount(0); await expect(page.getByRole("button", { name: "Stop everything" })).toHaveCount(0);
  await page.goto("/#/tool/promptfoo"); await expect(page.getByRole("heading", { level: 1 })).toContainText("Promptfoo"); await expect(page.getByRole("button", { name: "Start run" })).toHaveCount(0);
  await page.goto("/#/admin"); await expect(page.getByRole("heading", { level: 1 })).toHaveText("Page not found");
  await page.getByRole("button", { name: "Sign out" }).click(); await page.waitForURL(/8180/);
  await page.goto("/"); await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
});
