import { expect, test } from "@playwright/test";
import { FIXED, finished, start } from "./helpers";

const file = (name: string, data: unknown) => ({ name, mimeType: "application/json", buffer: Buffer.from(JSON.stringify(data)) });

test("a bad answer from real traffic becomes a permanent test", async ({ page }) => {
  await page.goto("/#/evals"); await page.getByRole("button", { name: "Import real traffic" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Target").selectOption({ label: "Support agent (fixed)" });
  await dialog.getByLabel(/^File/).setInputFiles(file("traffic.json", [
    { id: "a", input: "Where is my order? Write to ana@example.com", output: "<b>Ask</b> somebody else", feedback: "thumbs_down" }, { id: "b", input: "Hello", output: "Hi" }]));
  await dialog.getByRole("button", { name: "Import file" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/Run \d+/);
  await expect(page.getByText("1 of 2 answers with a sign of failure").first()).toBeVisible();
  await page.locator("summary", { hasText: "Sign of failure" }).first().click();
  await expect(page.getByText("Write to [email]")).toBeVisible(); await expect(page.getByText("<b>Ask</b> somebody else")).toBeVisible();  // shown as text
  await expect(page.locator("body")).not.toContainText("ana@example.com");
  await page.getByRole("button", { name: "Make a regression test" }).first().click();
  await page.getByLabel("Test name").fill(`traffic-${Date.now()}`); await page.getByRole("dialog").getByLabel("Text").fill("somebody else");
  await page.getByRole("dialog").getByRole("button", { name: "Add test" }).click();
  await expect(page.getByText(/Regression test traffic-\d+ was added/)).toBeVisible();
});

test("a cloud account is registered, and its report becomes findings", async ({ page, request }) => {
  const number = String(Date.now()).slice(-12), name = `Cloud ${number}`, ours = { headers: { "X-PG-Request": "1" } };
  const made = await request.post("/api/targets", { ...ours, data: { project_id: 1, name, kind: "cloud", base_url: `aws:${number}`, version: "1" } });
  expect(made.status()).toBe(201);
  await page.goto("/#/findings"); await page.getByRole("button", { name: "Import a report" }).click();
  const dialog = page.getByRole("dialog"); await dialog.getByLabel("Target").selectOption({ label: name });
  await dialog.getByLabel(/^File/).setInputFiles(file("prowler.json", [{ metadata: { event_code: "s3_public", product: { name: "Prowler" } }, status_code: "FAIL", severity: "High", finding_info: { title: `Bucket ${number} is public` }, status_detail: "Everyone can read it", cloud: { account: { uid: number } }, resources: [{ uid: "arn:aws:s3:::invoices" }] }]));
  await dialog.getByRole("button", { name: "Import file" }).click();
  await expect(page.getByText("1 issue imported").first()).toBeVisible();
  await page.goto(`/#/findings?q=${number}`);
  await expect(page.getByRole("link", { name: `Bucket ${number} is public` }).first()).toBeVisible();
});

test("the sign-in of a repaired MCP server holds, and cluster settings are read", async ({ page, request }) => {
  test.setTimeout(200_000);
  const jobs = [await start(request, "Notes MCP server (fixed)", "mcp-access"), await start(request, "Sample cluster settings (vulnerable)", "kubescape")];
  const [door, cluster] = [await finished(request, jobs[0], 90_000), await finished(request, jobs[1], 90_000)];
  expect([door.status, door.summary.passed]).toEqual(["passed", 3]); expect(cluster.status).toBe("failed");
  await page.goto("/#/tool/kubescape"); await expect(page.getByText("Privileged container").first()).toBeVisible();
});
