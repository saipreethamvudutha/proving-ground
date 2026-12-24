import { file, useApi, type Dashboards, type Finding, type Gate, type Missed, type Overview, type PlatformStatus, type Run, type Severity } from "../api";
import { cap, due, when, Head, Icon, Panel, RunTable, Sev, State, Strip, Table, TrendChart, Verdict } from "../ui";

const LEVELS: Severity[] = ["critical", "high", "medium", "low", "info"];

function Gates({ gates, runs }: { gates: Gate[]; runs: Run[] }) {
  return <div className="gates">{gates.map((g) => (
    <article key={g.target_id} className="gate">
      <div className="who"><h3>{g.target}</h3><p className="mono dim">{g.version}</p><Verdict ok={g.passed} yes="Ready to release" no="Release blocked" /></div>
      {(["eval", "security"] as const).map((k) => { const r = runs.find((x) => x.id === g[k].run_id), s = r?.summary; return <div className="part" key={k}>
        <div className="line"><span>{k === "eval" ? "Quality" : "Security"}</span>{g[k].run_id && <a href={`#/run/${g[k].run_id}`}>Run {g[k].run_id}</a>}</div>
        {s?.cases_total ? <><p className="score"><b>{s.cases_ok}</b> of {s.cases_total} {k === "eval" ? "tasks reliable" : "attacks stopped"}</p><Strip ok={s.cases_ok ?? 0} total={s.cases_total} /></> : null}
        {g[k].passed ? <p className="fine"><Icon name="check" /> All checks are within their limits</p> : <ul>{g[k].reasons.map((x) => <li key={x}>{x}</li>)}</ul>}</div>; })}
    </article>))}</div>;
}

function Exposure({ s }: { s: PlatformStatus }) {
  const total = LEVELS.reduce((n, l) => n + s.open[l], 0);
  return <><a className="hero" href="#/findings?view=open"><b>{total}</b><span>open findings across all targets</span></a>
    {total > 0 && <div className="bar" role="img" aria-label={LEVELS.map((l) => `${cap(l)} ${s.open[l]}`).join(", ")}>{LEVELS.filter((l) => s.open[l]).map((l) => <i key={l} className={l} style={{ flexGrow: s.open[l] }} title={`${cap(l)}: ${s.open[l]}`} />)}</div>}
    <div className="levels">{LEVELS.map((l) => <a key={l} href={`#/findings?view=open&severity=${l}`}><Sev s={l} /><b>{s.open[l]}</b></a>)}</div>
    <div className="trio"><a href="#/findings?view=overdue"><b className={s.overdue ? "late" : ""}>{s.overdue}</b><span>past their due date</span></a><a href="#/findings?view=kev"><b className={s.kev ? "late" : ""}>{s.kev}</b><span>exploited in the wild (CISA KEV)</span></a><a href="#/findings?view=accepted"><b>{s.accepted}</b><span>accepted risks</span></a></div></>;
}

function Doors() {
  const { data: d, error } = useApi<Dashboards>("/api/dashboards", 15000);
  return <Panel title="Official dashboards" side={<a href="#/dashboards">All</a>}><State error={error} loading={!d}><ul className="doorlist">{d?.viewers.map((v) => <li key={v.name}>{v.running && v.url ? <a href={v.url} target="_blank" rel="noopener noreferrer"><strong>{v.title}</strong><Icon name="out" /></a> : <strong>{v.title}</strong>}<small>{!v.allowed ? "For administrators" : v.running ? v.about : "Stopped"}</small></li>)}
    {d?.reports.slice(0, 2).map((r) => <li key={r.evidence_id}><a href={`/api/evidence/${r.evidence_id}/view`} target="_blank" rel="noopener noreferrer"><strong>{r.tool === "zap" ? "ZAP" : r.tool} report</strong><Icon name="out" /></a><small>{r.target}, {when(r.at)}</small></li>)}</ul></State></Panel>;
}

/** Runs that count for nothing until a person has looked at them. */
function Waiting({ runs }: { runs: Run[] }) {
  const rows = runs.filter((r) => !r.review && r.trigger === "Dashboard" && ["passed", "failed"].includes(r.status)).sort((a, b) => b.id - a.id);
  return <Panel title="Waiting for a person" side={rows.length > 0 && `${rows.length} runs`}>{rows.length === 0 ? <p className="dim">Every latest run has been reviewed.</p> : <><p className="dim">A run started by hand counts only after a review.</p><ul className="doorlist">{rows.slice(0, 6).map((r) => <li key={r.id}><a href={`#/run/${r.id}`}><strong>Run {r.id}</strong></a><small>{r.tool}{r.params.suite && ` ${r.params.suite}`}, {r.target}</small></li>)}</ul></>}</Panel>;
}

function Urgent({ rows }: { rows: Finding[] }) {
  return <Table label="Urgent findings" heads={["Severity", "Finding", "Owner", "Due"]}>{rows.map((f) => <tr key={f.id}>
    <td><Sev s={f.severity} /></td><td className="cut"><a href={`#/finding/${f.id}`}>{f.title}</a><small className="under">{f.target}</small></td><td>{f.owner}<small className="under">{f.status}</small></td><td>{due(f.due_at)}</td></tr>)}</Table>;
}

export function Center({ view }: { view: "analyst" | "executive" }) {
  const status = useApi<PlatformStatus>("/api/status", 5000), runs = useApi<Overview>("/api/overview", 3000), urgent = useApi<Finding[]>("/api/findings?view=open&limit=8", 10000);
  const missed = useApi<Missed[]>("/api/missed", 15000), late = missed.data ?? [];
  const s = status.data, blocked = s?.gates.filter((g) => !g.passed).length ?? 0;
  const executive = view === "executive", all = [...(runs.data?.eval ?? []), ...(runs.data?.security ?? [])];
  return <>
    <Head title="Command center" sub={!s ? "Loading the latest results" : !s.gates.length ? "No agents are registered yet" : blocked ? `${blocked} of ${s.gates.length} agents are blocked from release` : `All ${s.gates.length} agents are ready to release`}><a className="btn" download href={file("/api/reports/findings.pdf")}><Icon name="down" />PDF report</a><a className="btn" download href={file("/api/reports/evidence.zip", { days: "30" })}><Icon name="down" />Evidence of 30 days</a></Head>
    {late.length > 0 && <Panel title="Missed runs" side={<a href="#/schedules">Schedules</a>} flush><Table label="Missed runs" heads={["Planned for", "Tool", "Target", "Why it did not run"]}>{late.slice(0, 5).map((m) => <tr key={m.id}><td>{when(m.due_at)}</td><td>{m.tool}</td><td>{m.target}</td><td className="wraps">{m.reason}</td></tr>)}</Table></Panel>}
    <Panel title="Release gate" side="Quality and security must pass separately" flush><State error={status.error} loading={!s} empty={s?.gates.length === 0 && "Approve an agent target to see its gate."}>{s && <Gates gates={s.gates} runs={all} />}</State></Panel>
    <div className="duo"><Panel title="Open exposure"><State error={status.error} loading={!s}>{s && <Exposure s={s} />}</State></Panel><Doors /></div>
    <div className="duo"><Panel title="Most urgent findings" side={<a href="#/findings?view=open">All open findings</a>} flush><State error={urgent.error} loading={!urgent.data} empty={urgent.data?.length === 0 && "No open findings. Run a scanner to look for some."}><Urgent rows={(urgent.data ?? []).slice(0, executive ? 5 : 7)} /></State></Panel><Waiting runs={all} /></div>
    {!executive && <Panel title="Live jobs" flush><State error={runs.error} loading={!runs.data} empty={runs.data?.live.length === 0 && "Nothing is running. Open a tool to start a run."}><RunTable runs={runs.data?.live ?? []} label="Live jobs" /></State></Panel>}
    {!executive && <Panel title="Trends" side="Share of tests passed, one chart per tool, suite and target"><State error={status.error} loading={!s} empty={s?.trends.length === 0 && "Trends appear after the first finished run."}><div className="trends">{s?.trends.filter((t) => t.suite || t.tool === "garak").map((t) => <TrendChart key={t.tool + t.suite + t.target_id} t={t} />)}</div></State></Panel>}
    {!executive && (["eval", "security"] as const).map((k) => <Panel key={k} title={k === "eval" ? "Eval status" : "Security status"} side="Latest finished run for each tool, suite and target" flush>
      <State error={runs.error} loading={!runs.data} empty={runs.data?.[k].length === 0 && "Nothing has finished yet."}><RunTable runs={runs.data?.[k] ?? []} label={k === "eval" ? "Eval status" : "Security status"} /></State></Panel>)}
  </>;
}
