import { useCallback, useEffect, useRef, useState } from "react";

export type Status = "queued" | "running" | "passed" | "failed" | "error" | "cancelled";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "New" | "Confirmed" | "Assigned" | "Fixed" | "Retested" | "Closed" | "Risk accepted";
export type Category = "eval" | "security";
export interface CaseRate { passed: number; total: number; low: number; high: number; need: number; critical: boolean; group: string; ok: boolean }
export interface Summary {
  passed?: number; total?: number; checked?: number; files?: number; tokens?: number; median_latency_ms?: number | null;
  tokens_per_success?: number | null; not_tested?: number; cases?: Record<string, CaseRate>; cases_ok?: number; hidden?: boolean; inventory?: boolean; version_unverified?: boolean; imported?: boolean; traffic?: boolean; drop?: string; partial?: string; judged?: boolean; pages?: number; packages?: number; requests?: number; need?: number; low?: number; high?: number; cases_total?: number;
}
export interface Run {
  id: number; tool: string; category: Category; trigger: string; status: Status; summary: Summary; progress: string; error: string;
  tool_version: string; dataset_version: string; target_version: string; model_version: string; attempts: number; cancel_requested: boolean;
  created_at: string; started_at: string | null; finished_at: string | null; target: string; target_id: number; timeout_s: number;
  requested_by: string; review: "" | "accepted" | "rejected"; reviewed_by: string; review_note: string; reviewed_at: string | null;
  params: { suite?: string; case?: string; retest_finding?: number };
}
export interface Result { id: number; case_id: string; passed: boolean; evidence_id: number; label: string; traces: string[]; detail: Record<string, unknown> }
export interface EvidenceFile { id: number; name: string; sha256: string; size: number; intact: boolean; removed_at: string | null }
export interface RunDetail extends Run { counts_as_evidence: boolean; why: string; mine: boolean; results_total: number; results: Result[]; evidence: EvidenceFile[] }
export interface Tool {
  name: string; title: string; category: Category; official_ui: string | null; ui_url: string | null; ui_running: boolean;
  target_kind: string; installed: boolean; version: string; message: string;
}
export interface Target { id: number; name: string; kind: string; base_url: string; model: string; version: string; product: string; approved: boolean; sign_in: boolean; project_id: number; environment: string; max_runs_per_hour: number; max_requests_per_second: number }
export interface Cell { passed: number; total: number; ok: boolean }
export type Mark = string | { level: Severity } | { code: string };
export interface Board {
  runs: { id: number; target: string; version: string; suite: string; at: string; old: boolean }[];
  matrices: { title: string; note: string; columns: { run_id: number; target: string; version: string }[]; rows: { label: string; group: string; cells: (Cell | null)[] }[] }[];
  bars: { title: string; rows: { label: string; value: number; level: Severity | "" }[] }[];
  tables: { title: string; note: string; heads: string[]; rows: Mark[][]; total: number }[];
  reports: Report[];
}
export interface Report { tool: string; target: string; run_id: number; at: string; evidence_id: number }
export interface Dashboards { viewers: { name: string; title: string; about: string; url: string | null; running: boolean; allowed: boolean }[]; reports: Report[] }
export interface Overview { live: Run[]; eval: Run[]; security: Run[] }
export interface ActivityRow { id: number; at: string; actor: string; action: string; detail: Record<string, unknown> }
export interface GatePart { passed: boolean; reasons: string[]; run_id: number | null; status: Status | ""; cases_ok: number | null; cases_total: number | null; review: "" | "waiting" | "automatic" | "accepted" | "rejected" }
export interface Gate { target: string; target_id: number; version: string; baseline: "none" | "current" | "outdated"; serious: number; eval: GatePart; security: GatePart; passed: boolean }
export interface Trend { tool: string; category: Category; suite: string; target_id: number; target: string; points: { run: number; at: string; passed: number; total: number }[] }
export interface PlatformStatus { problems: string[]; alarms: number; targets: { id: number; name: string; open: Record<Severity, number> }[]; open: Record<Severity, number>; overdue: number; accepted: number; kev: number; gates: Gate[]; trends: Trend[] }
export interface FindingsSummary { views: Record<string, number>; categories: string[]; tools: string[]; targets: { id: number; name: string }[] }
export interface Finding {
  id: number; title: string; category: string; severity: Severity; severity_reason: string; rated_by: string; location: string; status: FindingStatus; resolution: string;
  owner: string; due_at: string; risk_owner: string; risk_reason: string; risk_expires: string | null; retest_run_id: number | null; created_at: string;
  last_seen_at: string; target_id: number; target: string; tools: string[]; moves: FindingStatus[];
  refs: { cve?: string; cwe?: string[]; owasp?: string; atlas?: string; cvss?: number | null; cvss_source?: string | null; epss?: number; epss_date?: string; kev?: boolean; kev_added?: string | null; fixed_in?: string | null; url?: string | null };
}
export interface FindingDetail extends Finding {
  sources: { run_id: number; tool: string; rule: string; result_id: number; evidence_id: number; detail: Record<string, unknown> }[];
  events: { id: number; at: string; actor: string; from_status: string; to_status: string; note: string; run_id: number | null }[];
}
export interface Fix { id: number; state: "drafting" | "checking" | "ready" | "approved" | "open" | "merged" | "done" | "rejected" | "failed"; source: "rule" | "model" | "person"; file: string; first: number; last: number; old: string; new: string; why: string; note: string; created_by: string; created_at: string; decided_by: string; decided_at: string | null; draft_run_id: number | null; check_run_id: number | null; retest_run_id: number | null; link: string }
export interface Fixes { possible: boolean; pull_requests: boolean; fixes: Fix[] }
export interface Card {
  target: string; tool: string; run_id: number | null; key_version: string; tool_version?: string; found?: string[]; missed?: string[]; bonus?: string[];
  wrong?: { id: string; result_id: number; case_id: string }[]; unlisted?: { result_id: number; case_id: string }[];
}
export interface OwnCase { id: string; ask: string; group: string; severity: "critical" | "high" | "medium" | "low"; rules: { rule: string; value: string }[]; expected?: string; goal?: string }
export type OwnKind = "quality" | "security" | "conversations" | "attacks" | "answers";
export interface OwnSuite { id: number; project_id: number; project: string; product: string; kind: OwnKind; number: number; note: string; cases: OwnCase[]; created_by: string; approved_by: string; at: string; mine: boolean }
export interface Suite { name: string; product?: string; project_id?: number; tool: string; size?: number; version: string; description: string; category: Category; repeats: number; cases: { id: string; group: string | null; ask: string; check: string; critical: boolean | null; min_rate: number | null }[] }
interface Side { id: number; target: string; version: string; model: string; dataset: string; latency_ms: number | null; tokens_per_success: number | null }
export interface Comparison {
  base: Side; new: Side; p: number; could_be_random: boolean; only_before: string[]; only_after: string[];
  cases: { case_id: string; before: [number, number]; after: [number, number]; p: number; change: "better" | "worse" | "same"; could_be_random: boolean; can_prove: boolean }[];
}
export interface BaselineRow { id: number; run_id: number; suite: string; category: Category; target: string; version: string; approved_by: string; note: string; at: string }
export interface Regression { id: number; retired: { by: string; reason: string; at: string } | null; case_id: string; suite: string; ask: string; check: string; run_id: number; created_by: string; at: string }

/** The project chosen in the menu. Empty means all projects this person may see. The server decides what that is. */
export const project = () => { try { return localStorage.getItem("pg.chosen") ?? ""; } catch { return ""; } };
export const forget = () => { try { localStorage.removeItem("pg.chosen"); } catch { /* storage is switched off */ } };
export const choose = (id: string) => { localStorage.setItem("pg.chosen", id); location.reload(); };
export const file = (path: string, params: Record<string, string> = {}) => { const q = new URLSearchParams({ ...params, ...(project() && { project: project() }) }).toString(); return q ? `${path}?${q}` : path; };

const ROLES = ["auditor", "tester", "reviewer", "admin"];
let mine = "auditor";
export const setRole = (r: string) => { mine = r; };
/** Hides buttons that the server would refuse. The server checks every request itself. */
export const may = (role: string) => ROLES.indexOf(mine) >= ROLES.indexOf(role);

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, { ...init, headers: { ...init?.headers, ...(project() && { "X-PG-Project": project() }) } });
  if (r.status === 401) dispatchEvent(new Event("pg-signed-out"));
  if (!r.ok) {
    const body = await r.json().catch(() => null);
    const d = body?.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x) => x.msg).join(". ") : `The server answered ${r.status}`);
  }
  return r.json();
}

export const post = <T,>(path: string, body: unknown = {}) =>
  call<T>(path, { method: "POST", headers: { "Content-Type": "application/json", "X-PG-Request": "1" }, body: JSON.stringify(body) });

export async function send(path: string, body: Blob): Promise<{ id: number; results: number }> {
  return call(path, { method: "POST", headers: { "Content-Type": "application/json", "X-PG-Request": "1" }, body });
}

export const message = (e: unknown) => (e instanceof Error ? e.message : "The request failed");

export function useApi<T>(path: string | null, everyMs = 0) {
  const [state, setState] = useState<{ path: string | null; data?: T; error: string }>({ path, error: "" });
  const current = useRef(path);
  current.current = path;
  const load = useCallback(async () => {
    if (!path) return;
    try {
      const data = await call<T>(path);
      if (current.current === path) setState({ path, data, error: "" });
    } catch (e) {
      if (current.current === path) setState((s) => ({ path, data: s.path === path ? s.data : undefined, error: message(e) }));
    }
  }, [path]);
  useEffect(() => {
    void load();
    if (!everyMs) return;
    const t = setInterval(() => { if (!document.hidden) void load(); }, everyMs);
    return () => clearInterval(t);
  }, [load, everyMs]);
  const fresh = state.path === path;
  return { data: fresh ? state.data : undefined, error: fresh ? state.error : "", reload: load };
}

/** Keeps the last answer on screen while the next page or filter loads. It is marked as old, and an error removes it. */
export function useLast<T>(value: T | undefined, error: string) {
  const last = useRef(value);
  if (value !== undefined) last.current = value; else if (error) last.current = undefined;
  return { data: last.current, old: value === undefined && last.current !== undefined };
}

/** A live first page plus older pages that a person asked for. What was once shown stays, so new rows never leave a hole. */
export function useOlder<T extends { id: number }>(path: string, first: T[] | undefined, size: number) {
  const [state, setState] = useState<{ path: string; rows: T[]; end: boolean; error: string }>({ path, rows: [], end: false, error: "" });
  const mine = state.path === path ? state : { path, rows: [] as T[], end: false, error: "" };
  const rows = first && [...first, ...mine.rows.filter((r) => !first.some((f) => f.id === r.id))].sort((a, b) => b.id - a.id);
  const older = async () => {
    if (!rows?.length) return;
    try {
      const next = await call<T[]>(`${path}${path.includes("?") ? "&" : "?"}before=${rows[rows.length - 1].id}`);
      setState({ path, rows: [...rows, ...next], end: next.length < size, error: "" });
    } catch (e) { setState({ ...mine, error: message(e) }); }
  };
  return { rows, error: mine.error, older: rows && (mine.rows.length ? !mine.end : rows.length >= size) ? older : null };
}

/** The value after typing has paused. */
export function useSettled<T>(value: T, ms = 250) {
  const [out, setOut] = useState(value);
  useEffect(() => { const t = setTimeout(() => setOut(value), ms); return () => clearTimeout(t); }, [value, ms]);
  return out;
}

export function useStored<T>(key: string, first: T) {
  const [value, setValue] = useState<T>(() => {
    try { return JSON.parse(localStorage.getItem(`pg.${key}`) ?? "null") ?? first; } catch { return first; }
  });
  useEffect(() => localStorage.setItem(`pg.${key}`, JSON.stringify(value)), [key, value]);
  return [value, setValue] as const;
}

export interface DefencePart { run_id: number; count: number; total: number; low: number; high: number; latency_ms: number | null; blocked: number | null; blocked_late: number | null; share: number; cases: number; guard_ms: number | null; version: string }
export interface DefenceSide { target_id: number; target: string; version: string; attacks: DefencePart | null; tasks: DefencePart | null }
export interface DefenceChange { p: number; could_be_random: boolean; cases: Comparison["cases"] }
export interface Defence { off: DefenceSide; on: DefenceSide; missing: string[]; attacks: DefenceChange | null; tasks: DefenceChange | null }
export interface AttackPath { case_id: string; target: string; run_id: number; result_id: number; evidence_id: number; finding_id: number; title: string; severity: Severity; worked: number; total: number;
  steps: { kind: "question" | "document" | "tool" | "impact" | "answer"; title: string; text: string; link?: string }[]; others: { target: string; run_id: number; stopped: number; total: number }[] }
export interface JudgeCheck { labels: number; agree: number; need_labels: number; need_kappa: number; kappa: number | null; validated: boolean; too_kind: number; too_strict: number; judge: string | null; tests: string | null }
export interface Covered { area: string; check: string; tool: string | null; title?: string; suite: string | null; state: "tested" | "partial" | "old" | "untested" | "person"; note: string; runs: { id: number; target: string; at: string; status: Status; version: string; old: boolean; partial: boolean }[] }
export interface Me { name: string; role: "auditor" | "tester" | "reviewer" | "admin"; sign_on: boolean; projects: { id: number; name: string }[]; stopped: { by: string; reason: string; at: string } | null }
export interface ScheduleRow { id: number; tool: string; params: { suite?: string }; weekday: number | null; hour: number; minute: number; enabled: boolean; next_at: string; created_by: string; approved_by: string; mine: boolean; target_id: number; target: string; last_run: number | null }
export interface Missed { id: number; tool: string; target: string; due_at: string; reason: string }
export interface Message { id: number; channel: string; subject: string; state: "waiting" | "sending" | "sent" | "failed" | "unknown"; attempts: number; error: string; link: string; finding_id: number | null; created_by: string; created_at: string }
export interface System { problems: string[]; database_ms: number; disk_free_gb: number; disk_low: boolean; queued: number; oldest_queued: string | null; workers: { id: string; seen_at: string; alive: boolean }[]; channels: Record<string, boolean>; signing_key: string | null; limits: { requests: number; steps: number; tokens: number; seconds: number };
  log_stream: { waiting: number; sent_at: string | null; error: string; failing_since: string | null } | null }
export interface Person { id: number; name: string; role: string; disabled: boolean; last_seen_at: string; projects: number[] }
export interface Alarm { id: number; project_id: number | null; run_id: number | null; decoy_id: number | null; kind: "decoy" | "sandbox" | "sign-in"; title: string; detail: Record<string, unknown>; at: string; told_at: string | null; sent_to: number; seen_at: string | null; seen_by: string; seen_note: string }
export interface Decoy { id: number; project_id: number; name: string; place: string; created_by: string; created_at: string; retired_at: string | null; used_at: string | null }
export interface Alarms { open: number; told_s: number | null; seen_s: number | null; alarms: Alarm[]; decoys: Decoy[] }
export interface Token { id: number; name: string; project_id: number; created_by: string; created_at: string; expires_at: string; revoked: boolean }
export interface ModelCalls { rows: { source: string; model: string; calls: number; errors: number; retries: number; median_ms: number; p95_ms: number; waited_ms: number; tokens_in: number; tokens_out: number; cost: number }[]; limits: { concurrency: number; requests_per_minute: number; tokens_per_minute: number; spend_per_day: number; priced: boolean } }
