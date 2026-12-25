import { expect, type APIRequestContext } from "@playwright/test";

export const VULNERABLE = "Support agent (vulnerable)", FIXED = "Support agent (fixed)", CODE = "Sample shop code";
export async function targetId(api: APIRequestContext, name: string) {
  return (await (await api.get("/api/targets")).json()).find((t: { name: string }) => t.name === name).id as number;
}
export async function start(api: APIRequestContext, target: string, tool: string, params = {}) {
  const target_id = await targetId(api, target);
  const r = await api.post("/api/runs", { headers: { "X-PG-Request": "1" }, data: { target_id, tool, params } });
  expect(r.status(), await r.text()).toBe(202);
  return (await r.json()).id as number;
}
export async function finished(api: APIRequestContext, id: number, timeout = 60_000) {
  const { tool } = await (await api.get(`/api/runs/${id}`)).json();
  await expect.poll(async () => (await (await api.get(`/api/runs/${id}`)).json()).status, { message: `run ${id} of ${tool}`, timeout, intervals: [700] }).toMatch(/passed|failed|error|cancelled/);
  return (await api.get(`/api/runs/${id}`)).json();
}
