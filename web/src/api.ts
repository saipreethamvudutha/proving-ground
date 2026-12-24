import { useCallback, useEffect, useState } from "react";

export type Status = "queued" | "running" | "passed" | "failed" | "error" | "cancelled";
export interface Run {
  id: number; tool: string; category: "eval" | "security"; trigger: string; status: Status;
  summary: { passed?: number; total?: number; tokens?: number; median_latency_ms?: number; attack_successes?: number };
  progress: string; error: string; tool_version: string; dataset_version: string; target_version: string;
  attempts: number; cancel_requested: boolean; created_at: string; started_at: string | null;
  finished_at: string | null; target: string; target_id: number; timeout_s: number;
}
export interface Result { id: number; case_id: string; passed: boolean; evidence_id: number; detail: Record<string, unknown> }
export interface EvidenceFile { id: number; name: string; sha256: string; size: number; intact: boolean }
export interface RunDetail extends Run { results: Result[]; evidence: EvidenceFile[] }
export interface Tool { name: string; title: string; category: "eval" | "security"; official_ui: string | null; ui_url: string | null; ui_running: boolean; installed: boolean; version: string; message: string }
export interface Target { id: number; name: string; kind: string; base_url: string; version: string; approved: boolean }
export interface Overview { live: Run[]; eval: Run[]; security: Run[] }
export interface ActivityRow { id: number; at: string; actor: string; action: string; detail: Record<string, unknown> }

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init);
  if (!r.ok) {
    const body = await r.json().catch(() => null);
    throw new Error(typeof body?.detail === "string" ? body.detail : `The server answered ${r.status}`);
  }
  return r.json();
}

export const post = <T,>(path: string, body: unknown = {}) =>
  call<T>(path, { method: "POST", headers: { "Content-Type": "application/json", "X-PG-Request": "1" }, body: JSON.stringify(body) });

export function useApi<T>(path: string, everyMs = 0) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setData(await call<T>(path)); setError(""); }
    catch (e) { setError(e instanceof Error ? e.message : "The request failed"); }
  }, [path]);
  useEffect(() => {
    setData(undefined);
    void load();
    if (!everyMs) return;
    const t = setInterval(() => { if (!document.hidden) void load(); }, everyMs);
    return () => clearInterval(t);
  }, [load, everyMs]);
  return { data, error, reload: load };
}
