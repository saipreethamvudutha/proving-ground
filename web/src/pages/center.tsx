import { Fragment, useState, type ReactNode } from "react";
import { file, useApi, type Dashboards, type Finding, type Gate, type GatePart, type Missed, type Overview, type PlatformStatus, type Run, type Severity } from "../api";
import { cap, due, when, Head, Icon, Panel, RunTable, Sev, State, Strip, Table, Tag, TrendChart, Verdict } from "../ui";

const LEVELS: Severity[] = ["critical", "high", "medium", "low", "info"];

const REVIEWED = { waiting: ["warn", "clock", "Waiting"], rejected: ["bad", "cross", "Rejected"], accepted: ["good", "check", "Reviewed"], automatic: ["good", "check", "Not needed"] } as const;
const BASE = { none: ["wait", "None"], current: ["good", "Approved"], outdated: ["warn", "Outdated"] } as const;

/** The verdict of one suite in one cell. The sentence behind it is one click away. */
function Suite({ p, what }: { p: GatePart; what: string }) {
  if (!p.run_id) return <span className="dim">Never run</span>;
  if (p.status === "error" || !p.cases_total) return <a href={`#/run/${p.run_id}`}>No valid result</a>;
  return <a className="suite" href={`#/run/${p.run_id}`} aria-label={`${p.cases_ok} of ${p.cases_total} ${what}, run ${p.run_id}`}><b>{p.cases_ok}</b> of {p.cases_total}<Strip ok={p.cases_ok ?? 0} total={p.cases_total} /></a>;
}

function Gates({ gates }: { gates: Gate[] }) {
  const [open, setOpen] = useState<number | null>(null);
  return <Table label="Release readiness" heads={["Agent", "Quality tasks", "Attacks stopped", "Review", "Baseline", "Serious findings", "Decision", ""]}>{gates.map((g) => {
    const seen = [g.eval.review, g.security.review], review = (["rejected", "waiting", "accepted", "automatic"] as const).find((x) => seen.includes(x)), shown = open === g.target_id, why = [...g.eval.reasons, ...g.security.reasons];
    return <Fragment key={g.target_id}><tr><th scope="row">{g.target}<small className="under mono">{g.version}</small></th><td><Suite p={g.eval} what="tasks reliable" /></td><td><Suite p={g.security} what="attacks stopped" /></td>
      <td>{review ? <Tag tone={REVIEWED[review][0]} icon={REVIEWED[review][1]}>{REVIEWED[review][2]}</Tag> : <span className="dim">No run</span>}</td><td><Tag tone={BASE[g.baseline][0]}>{BASE[g.baseline][1]}</Tag></td>
      <td><a className="num" href={`#/findings?${new URLSearchParams({ view: "open", target: g.target })}`}>{g.serious}</a></td><td><Verdict ok={g.passed} yes="Ready" no="Blocked" /></td>
      <td>{why.length > 0 && <button className="btn small" aria-expanded={shown} aria-label={`${shown ? "Hide reasons" : `${why.length} ${why.length === 1 ? "reason" : "reasons"}`} blocking ${g.target}`} onClick={() => setOpen(shown ? null : g.target_id)}>{shown ? "Hide reasons" : `${why.length} ${why.length === 1 ? "reason" : "reasons"}`}</button>}</td></tr>
      {shown && <tr className="why"><td colSpan={8}><div><section><h3>Quality</h3>{g.eval.reasons.length ? <ul>{g.eval.reasons.map((x) => <li key={x}>{x}</li>)}</ul> : <p className="dim">Nothing blocks the release here.</p>}</section><section><h3>Security</h3>{g.security.reasons.length ? <ul>{g.security.reasons.map((x) => <li key={x}>{x}</li>)}</ul> : <p className="dim">Nothing blocks the release here.</p>}</section></div></td></tr>}</Fragment>; })}</Table>;
}

function Figures({ s, live, review }: { s: PlatformStatus; live: Run[]; review: number }) {
  const total = LEVELS.reduce((n, l) => n + s.open[l], 0), ready = s.gates.filter((g) => g.passed).length, serious = s.open.critical + s.open.high, running = live.filter((r) => r.status === "running").length;
  const tile = (href: string, name: string, value: ReactNode, sub: string, tone = "") => <a className={`figure ${tone}`} href={href}><span>{name}</span><b>{value}</b><small>{sub}</small></a>;
  return <div className="figures">{tile("#/", "Agents ready to release", <>{ready}<em> of {s.gates.length}</em></>, ready === s.gates.length ? "Every check passed" : `${s.gates.length - ready} blocked`, ready < s.gates.length ? "bad" : "good")}
    {tile("#/findings?view=open", "Open findings", total, `${serious} critical or high`, serious ? "bad" : "")}{tile("#/findings?view=overdue", "Past due", s.overdue, s.overdue ? "Needs action now" : "All within their time", s.overdue ? "bad" : "good")}
    {tile("#/findings?view=kev", "Known exploited", s.kev, "On the CISA KEV list", s.kev ? "bad" : "good")}{tile("#/evals", "Runs to review", review, "Latest, not reviewed", review ? "warn" : "good")}{tile("#/activity", "Jobs", live.length, live.length ? `${running} running, ${live.length - running} waiting` : "No jobs running")}</div>;
}

function Exposure({ s }: { s: PlatformStatus }) {
  const total = LEVELS.reduce((n, l) => n + s.open[l], 0), link = (target: string, l?: Severity) => `#/findings?${new URLSearchParams({ view: "open", target, ...(l && { severity: l }) })}`;
  return <Table label="Open findings by target" heads={["Target", ...LEVELS.map(cap), "Total"]}>{s.targets.map((t) => <tr key={t.id}><th scope="row"><a href={link(t.name)}>{t.name}</a></th>
    {LEVELS.map((l) => <td key={l} className="heat">{t.open[l] ? <a className={l} href={link(t.name, l)} aria-label={`${t.open[l]} ${l} in ${t.name}`}>{t.open[l]}</a> : <span className="dim">0</span>}</td>)}<td className="num"><b>{LEVELS.reduce((n, l) => n + t.open[l], 0)}</b></td></tr>)}
    <tr className="sum"><th scope="row">All targets</th>{LEVELS.map((l) => <td key={l} className="heat"><a href={`#/findings?view=open&severity=${l}`} aria-label={`${s.open[l]} ${l} in all targets`}>{s.open[l]}</a></td>)}<td className="num"><b>{total}</b></td></tr></Table>;
}

function Doors() {
  const { data: d, error } = useApi<Dashboards>("/api/dashboards", 15000);
  return <Panel title="Official dashboards" side={<a href="#/dashboards">All</a>}><State error={error} loading={!d}><ul className="doorlist">{d?.viewers.map((v) => <li key={v.name}>{v.running && v.url ? <a href={v.url} target="_blank" rel="noopener noreferrer"><strong>{v.title}</strong><Icon name="out" /></a> : <strong>{v.title}</strong>}<small>{!v.allowed ? "For administrators" : v.running ? v.about : "Stopped"}</small></li>)}
    {d?.reports.slice(0, 2).map((r) => <li key={r.evidence_id}><a href={`/api/evidence/${r.evidence_id}/view`} target="_blank" rel="noopener noreferrer"><strong>{r.tool === "zap" ? "ZAP" : r.tool} report</strong><Icon name="out" /></a><small>{r.target}, {when(r.at)}</small></li>)}</ul></State></Panel>;
}

/** Runs that count for nothing until a person has looked at them. */
const unread = (runs: Run[]) => runs.filter((r) => !r.review && (r.trigger === "Dashboard" || r.tool.endsWith("-import")) && ["passed", "failed"].includes(r.status)).sort((a, b) => b.id - a.id);
function Waiting({ rows, error, loading }: { rows: Run[]; error: string; loading: boolean }) {
  return <Panel title="Needs a review" side={rows.length > 0 && `${rows.length} ${rows.length === 1 ? "run" : "runs"}`}><State error={error} loading={loading}>{rows.length === 0 ? <p className="dim">Every latest run has been reviewed.</p> : <><p className="dim">A run started by hand counts only after a review.</p><ul className="doorlist">{rows.slice(0, 6).map((r) => <li key={r.id}><a href={`#/run/${r.id}`}><strong>Run {r.id}</strong></a><small>{r.tool}{r.params.suite && ` ${r.params.suite}`}, {r.target}</small></li>)}</ul></>}</State></Panel>;
}

function Urgent({ rows }: { rows: Finding[] }) {
  return <Table label="Urgent findings" heads={["Severity", "Finding", "Owner", "Due"]}>{rows.map((f) => <tr key={f.id}>
    <td><Sev s={f.severity} /></td><td className="cut"><a href={`#/finding/${f.id}`}>{f.title}</a><small className="under">{f.target}</small></td><td>{f.owner}<small className="under">{f.status}</small></td><td>{due(f.due_at)}</td></tr>)}</Table>;
}

export function Center({ view, setView, wall }: { view: "analyst" | "executive"; setView: (v: "analyst" | "executive") => void; wall: boolean }) {
  const status = useApi<PlatformStatus>("/api/status", 5000), runs = useApi<Overview>("/api/overview", 3000), urgent = useApi<Finding[]>("/api/findings?view=open&limit=8", 10000);
  const missed = useApi<Missed[]>("/api/missed", 15000), late = missed.data ?? [], [kind, setKind] = useState<"security" | "eval">("security");
  const s = status.data, blocked = s?.gates.filter((g) => !g.passed).length ?? 0, live = runs.data?.live ?? [];
  const executive = view === "executive", waiting = unread([...(runs.data?.eval ?? []), ...(runs.data?.security ?? [])]);
  return <>
    <Head title="Command center" sub={!s ? "Loading the latest results" : !s.gates.length ? "No agents are registered yet" : blocked ? `${blocked} of ${s.gates.length} agents are blocked from release` : `All ${s.gates.length} agents are ready to release`}>
      <div className="switch" role="group" aria-label="View">{(["analyst", "executive"] as const).map((v) => <button key={v} aria-pressed={view === v} onClick={() => setView(v)}>{v === "analyst" ? "Analyst" : "Executive"}</button>)}</div>
      <button className="btn" onClick={() => void (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen())}><Icon name="expand" />{wall ? "Leave wall mode" : "Wall mode"}</button>
      <a className="btn" download href={file("/api/reports/evidence.zip", { days: "30" })}><Icon name="down" />Evidence of 30 days</a><a className="btn primary" download href={file("/api/reports/findings.pdf")}><Icon name="down" />PDF report</a></Head>
    {!!s?.problems.length && <div role="alert" className="note bad"><Icon name="warn" /><span>{s.problems.join(". ")}. <a href="#/system">Open System</a></span></div>}
    {!!s?.alarms && <div role="alert" className="note bad"><Icon name="warn" /><span>{s.alarms === 1 ? "One alarm has" : `${s.alarms} alarms have`} not been looked at. <a href="#/alarms">Open Alarms</a></span></div>}
    {s && runs.data && <Figures s={s} live={live} review={waiting.length} />}
    {live.length > 0 && !executive && <Panel title="Live jobs" flush><RunTable runs={live} label="Live jobs" /></Panel>}
    {late.length > 0 && <Panel title="Missed runs" side={<a href="#/schedules">Schedules</a>} flush><Table label="Missed runs" heads={["Planned for", "Tool", "Target", "Why it did not run"]}>{late.slice(0, 5).map((m) => <tr key={m.id}><td>{when(m.due_at)}</td><td>{m.tool}</td><td>{m.target}</td><td className="wraps">{m.reason}</td></tr>)}</Table></Panel>}
    <Panel title="Release readiness" side="Quality and security must pass separately" flush><State error={status.error} loading={!s} empty={s?.gates.length === 0 && "Approve an agent target to see its gate."}>{s && <Gates gates={s.gates} />}</State></Panel>
    <div className="duo"><Panel title="Open findings by target" side={<a href="#/findings?view=open">All open findings</a>} flush><State error={status.error} loading={!s} empty={s?.targets.length === 0 && "No open findings."}>{s && <Exposure s={s} />}</State></Panel><Doors /></div>
    <div className="duo"><Panel title="Most urgent findings" flush><State error={urgent.error} loading={!urgent.data} empty={urgent.data?.length === 0 && "Nothing is urgent. Run a scanner to look for problems."}><Urgent rows={(urgent.data ?? []).slice(0, executive ? 5 : 7)} /></State></Panel><Waiting rows={waiting} error={runs.error} loading={!runs.data} /></div>
    {!executive && <Panel title="Trends" side="Share of tests passed, one chart per tool, suite and target"><State error={status.error} loading={!s} empty={s?.trends.length === 0 && "Trends appear after the first finished run."}><div className="trends">{s?.trends.filter((t) => t.suite || t.tool === "garak").map((t) => <TrendChart key={t.tool + t.suite + t.target_id} t={t} />)}</div></State></Panel>}
    {!executive && <Panel title="Latest results" side={<div className="switch" role="group" aria-label="Type of result">{(["security", "eval"] as const).map((k) => <button key={k} aria-pressed={kind === k} onClick={() => setKind(k)}>{k === "eval" ? "Evals" : "Security"}</button>)}</div>} flush>
      <State error={runs.error} loading={!runs.data} empty={runs.data?.[kind].length === 0 && "Nothing has finished yet."}><RunTable runs={runs.data?.[kind] ?? []} label={kind === "eval" ? "Eval status" : "Security status"} /></State></Panel>}
  </>;
}
