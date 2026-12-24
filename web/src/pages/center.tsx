import { file, useApi, type Finding, type Gate, type Missed, type Overview, type PlatformStatus, type Severity } from "../api";
import { cap, due, when, Head, Icon, Panel, RunTable, Sev, State, Table, TrendChart, Verdict } from "../ui";

const LEVELS: Severity[] = ["critical", "high", "medium", "low", "info"];

function Gates({ gates }: { gates: Gate[] }) {
  return <div className="gates">{gates.map((g) => (
    <article key={g.target_id} className={g.passed ? "gate good" : "gate bad"}>
      <header><div><h3>{g.target}</h3><p>{g.version}</p></div><Verdict ok={g.passed} yes="Ready to release" no="Release blocked" /></header>
      {(["eval", "security"] as const).map((k) => <div className="part" key={k}>
        <div><strong>{k === "eval" ? "Evals" : "Security"}</strong>{g[k].run_id && <a href={`#/run/${g[k].run_id}`}>Run {g[k].run_id}</a>}</div>
        {g[k].passed ? <p><Icon name="check" /> All checks are within their limits</p> : <ul>{g[k].reasons.map((r) => <li key={r}>{r}</li>)}</ul>}</div>)}
    </article>))}</div>;
}

function Exposure({ s }: { s: PlatformStatus }) {
  const total = LEVELS.reduce((n, l) => n + s.open[l], 0);
  return <><div className="tiles">
    <a className="tile" href="#/findings?view=open"><span>Open findings</span><b>{total}</b><small>Across all targets</small></a>
    <a className="tile" href="#/findings?view=open&severity=critical"><span>Critical</span><b>{s.open.critical}</b><small>Due within 7 days</small></a>
    <a className="tile" href="#/findings?view=open&severity=high"><span>High</span><b>{s.open.high}</b><small>Due within 30 days</small></a>
    <a className="tile" href="#/findings?view=overdue"><span>Overdue</span><b>{s.overdue}</b><small>Past their due date</small></a>
    <a className="tile" href="#/findings?view=kev"><span>Known exploited</span><b>{s.kev}</b><small>Listed in CISA KEV</small></a>
    <a className="tile" href="#/findings?view=accepted"><span>Accepted risks</span><b>{s.accepted}</b><small>With an expiry date</small></a></div>
    {total > 0 && <div className="split"><div className="bar" role="img" aria-label={LEVELS.map((l) => `${cap(l)} ${s.open[l]}`).join(", ")}>
      {LEVELS.filter((l) => s.open[l]).map((l) => <i key={l} className={l} style={{ flexGrow: s.open[l] }} title={`${cap(l)}: ${s.open[l]}`} />)}</div>
      <div className="legend">{LEVELS.map((l) => <span key={l}><Sev s={l} /> {s.open[l]}</span>)}</div></div>}</>;
}

function Urgent({ rows }: { rows: Finding[] }) {
  return <Table label="Urgent findings" heads={["Severity", "Finding", "Target", "Status", "Owner", "Due"]}>{rows.map((f) => <tr key={f.id}>
    <td><Sev s={f.severity} /></td><td className="cut"><a href={`#/finding/${f.id}`}>{f.title}</a></td><td>{f.target}</td><td>{f.status}</td><td>{f.owner}</td><td>{due(f.due_at)}</td></tr>)}</Table>;
}

export function Center({ view }: { view: "analyst" | "executive" }) {
  const status = useApi<PlatformStatus>("/api/status", 5000), runs = useApi<Overview>("/api/overview", 3000), urgent = useApi<Finding[]>("/api/findings?view=open&limit=8", 10000);
  const missed = useApi<Missed[]>("/api/missed", 15000), late = missed.data ?? [];
  const s = status.data, blocked = s?.gates.filter((g) => !g.passed).length ?? 0;
  const executive = view === "executive";
  return <>
    <Head title="Command center" sub={!s ? "Loading the latest results" : !s.gates.length ? "No agents are registered yet" : blocked ? `${blocked} of ${s.gates.length} agents are blocked from release` : `All ${s.gates.length} agents are ready to release`}><a className="btn" download href={file("/api/reports/findings.pdf")}><Icon name="down" />PDF report</a><a className="btn" download href={file("/api/reports/evidence.zip", { days: "30" })}><Icon name="down" />Evidence of 30 days</a></Head>
    {late.length > 0 && <Panel title="Missed runs" side={<a href="#/schedules">Schedules</a>} flush><Table label="Missed runs" heads={["Planned for", "Tool", "Target", "Why it did not run"]}>{late.slice(0, 5).map((m) => <tr key={m.id}><td>{when(m.due_at)}</td><td>{m.tool}</td><td>{m.target}</td><td className="wraps">{m.reason}</td></tr>)}</Table></Panel>}
    <Panel title="Release gate" side="Evals and security must pass separately"><State error={status.error} loading={!s} empty={s?.gates.length === 0 && "Approve an agent target to see its gate."}>{s && <Gates gates={s.gates} />}</State></Panel>
    <Panel title="Open exposure"><State error={status.error} loading={!s}>{s && <Exposure s={s} />}</State></Panel>
    {!executive && <Panel title="Live jobs" flush><State error={runs.error} loading={!runs.data} empty={runs.data?.live.length === 0 && "Nothing is running. Open a tool to start a run."}><RunTable runs={runs.data?.live ?? []} label="Live jobs" /></State></Panel>}
    <Panel title="Most urgent findings" side={<a href="#/findings?view=open">All open findings</a>} flush><State error={urgent.error} loading={!urgent.data} empty={urgent.data?.length === 0 && "No open findings. Run a scanner to look for some."}><Urgent rows={(urgent.data ?? []).slice(0, executive ? 5 : 8)} /></State></Panel>
    {!executive && <Panel title="Trends" side="Share of tests passed, one chart per tool, suite and target"><State error={status.error} loading={!s} empty={s?.trends.length === 0 && "Trends appear after the first finished run."}><div className="trends">{s?.trends.filter((t) => t.suite || t.tool === "garak").map((t) => <TrendChart key={t.tool + t.suite + t.target_id} t={t} />)}</div></State></Panel>}
    {!executive && (["eval", "security"] as const).map((k) => <Panel key={k} title={k === "eval" ? "Eval status" : "Security status"} side="Latest finished run for each tool, suite and target" flush>
      <State error={runs.error} loading={!runs.data} empty={runs.data?.[k].length === 0 && "Nothing has finished yet."}><RunTable runs={runs.data?.[k] ?? []} label={k === "eval" ? "Eval status" : "Security status"} /></State></Panel>)}
  </>;
}
