import { expect, type APIRequestContext } from "@playwright/test";

export const FAST = "Support agent (vulnerable)";
export async function start(api: APIRequestContext, target_id: number, tool: string, params = {}) {
  const r = await api.post("/api/runs", { headers: { "X-PG-Request": "1" }, data: { target_id, tool, params } });
  expect(r.status(), await r.text()).toBe(202);
  return (await r.json()).id as number;
}
export async function finished(api: APIRequestContext, id: number, timeout = 60_000) {
  await expect.poll(async () => (await (await api.get(`/api/runs/${id}`)).json()).status, { timeout, intervals: [700] }).toMatch(/passed|failed|error|cancelled/);
  return (await api.get(`/api/runs/${id}`)).json();
}
