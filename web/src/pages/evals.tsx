import { useApi, type BaselineRow, type Comparison, type Regression, type Run, type Suite } from "../api";
import { Head, Icon, Panel, pct, RunTable, State, Table, Tag, when } from "../ui";

const TABS = { runs: "Runs", compare: "Compare versions", baselines: "Baselines", regressions: "Regression tests", datasets: "Datasets" };
const CHANGE = { better: ["good", "up", "Better"], worse: ["bad", "down", "Worse"], same: ["wait", "same", "Same"] } as const;

function Compare({ runs, query, go }: { runs: Run[]; query: URLSearchParams; go: (k: string, v: string) => void }) {
  const usable = runs.filter((r) => r.summary.cases && !r.params.case && (r.status === "passed" || r.status === "failed"));
  const a = query.get("base") ?? "", b = query.get("new") ?? "", first = usable.find((r) => String(r.id) === a);
  const { data: c, error } = useApi<Comparison>(a && b ? `/api/compare?base=${a}&new=${b}` : null);
  const pick = (k: string, label: string, value: string, list: Run[]) => <label className="grow">{label}<select value={value} onChange={(e) => go(k, e.target.value)}><option value="">Choose a run</option>{list.map((r) => <option key={r.id} value={r.id}>Run {r.id}: {r.params.suite}, {r.target}, {when(r.finished_at)}</option>)}</select></label>;
  const n = (k: string) => c?.cases.filter((x) => x.change === k).length ?? 0;
  return <><div className="filters">{pick("base", "Before", a, usable)}{pick("new", "After", b, first ? usable.filter((r) => r.tool === first.tool && r.params.suite === first.params.suite && r.id !== first.id) : usable)}</div>
    {!(a && b) ? <div className="empty">Choose two runs of the same suite to see what changed.</div> : <State error={error} loading={!c}>{c && <>
      <div className={`note ${c.could_be_random ? "" : "strong"}`}><Icon name={c.could_be_random ? "same" : "check"} /><span><strong>{c.could_be_random ? "The overall change could be random." : "The overall change is unlikely to be random."}</strong> {n("better")} {n("better") === 1 ? "case" : "cases"} got better, {n("worse")} got worse and {n("same")} stayed the same (p = {c.p}).</span></div>
      <Table label="Compared versions" heads={["Side", "Run", "Target", "Version", "Model", "Tests", "Median delay", "Tokens per success"]}>{([["Before", c.base], ["After", c.new]] as const).map(([k, s]) => <tr key={k}><th scope="row">{k}</th><td><a href={`#/run/${s.id}`}>Run {s.id}</a></td><td>{s.target}</td><td>{s.version}</td><td className="mono">{s.model || "Not recorded"}</td><td className="mono">{s.dataset}</td><td className="num">{s.latency_ms != null ? `${s.latency_ms} ms` : "Not recorded"}</td><td className="num">{s.tokens_per_success ?? "None succeeded"}</td></tr>)}</Table>
      <h3 className="gap">Changes by case</h3>{c.cases.some((x) => !x.can_prove) && <p>These runs have too few tries to prove a change in a single case. Start both runs again with more tries per case to find out.</p>}<Table label="Changes by case" heads={["Case", "Before", "After", "Change", "Could it be random?"]}>{[...c.cases].sort((x, y) => "worse better same".indexOf(x.change) - "worse better same".indexOf(y.change)).map((x) => <tr key={x.case_id}><td>{x.case_id}</td><td className="num">{x.before[0]} of {x.before[1]}</td><td className="num">{x.after[0]} of {x.after[1]}</td><td><Tag tone={CHANGE[x.change][0]} icon={CHANGE[x.change][1]}>{CHANGE[x.change][2]}</Tag></td><td>{x.change === "same" ? "No change" : !x.can_prove ? "Too few tries to tell" : x.could_be_random ? `Yes (p = ${x.p})` : `Unlikely (p = ${x.p})`}</td></tr>)}</Table>
      {c.only_before.length + c.only_after.length > 0 && <p className="dim">Not compared, because the test is new, removed or edited: {[...new Set([...c.only_before, ...c.only_after])].join(", ")}</p>}</>}</State>}</>;
}

export function Evals({ query }: { query: URLSearchParams }) {
  const runs = useApi<Run[]>("/api/runs?suites=true&limit=200", 5000), suites = useApi<Suite[]>("/api/suites"), base = useApi<BaselineRow[]>("/api/baselines", 8000), reg = useApi<Regression[]>("/api/regressions", 8000);
  const tab = (query.get("tab") ?? "runs") as keyof typeof TABS;
  const go = (k: string, v: string) => { const q = new URLSearchParams(query); if (v) q.set(k, v); else q.delete(k); location.replace(`#/evals?${q}`); };
  return <>
    <Head title="Evals" sub="Repeated tests of quality and tool use. Answers are checked by code, not by another AI."><a className="btn primary" href="#/tool/promptfoo">Start a run</a></Head>
    <div className="tabs" role="group" aria-label="Eval sections">{Object.entries(TABS).map(([k, v]) => <button key={k} aria-pressed={tab === k} onClick={() => go("tab", k)}>{v}</button>)}</div>
    {tab === "runs" && <Panel title="Suite runs" flush><State error={runs.error} loading={!runs.data} empty={runs.data?.length === 0 && "No suites have run yet."}><RunTable runs={runs.data ?? []} label="Suite runs" /></State></Panel>}
    {tab === "compare" && <Panel title="Compare versions"><State error={runs.error} loading={!runs.data}><Compare runs={runs.data ?? []} query={query} go={go} /></State></Panel>}
    {tab === "baselines" && <Panel title="Approved baselines" side="The newest one for each suite is used by the release gate" flush><State error={base.error} loading={!base.data} empty={base.data?.length === 0 && "No baseline is approved. Open a passed suite run and approve it."}>
      <Table label="Approved baselines" heads={["Run", "Suite", "Target", "Version", "Approved by", "Approved", "Note"]}>{base.data?.map((b) => <tr key={b.id}><td><a href={`#/run/${b.run_id}`}>Run {b.run_id}</a></td><td>{b.suite}</td><td>{b.target}</td><td>{b.version}</td><td>{b.approved_by}</td><td>{when(b.at)}</td><td>{b.note}</td></tr>)}</Table></State></Panel>}
    {tab === "regressions" && <Panel title="Regression tests from failed runs" flush><State error={reg.error} loading={!reg.data} empty={reg.data?.length === 0 && "None yet. Open a failed result in a run and turn it into a permanent test."}>
      <Table label="Regression tests" heads={["Test", "Suite", "Question", "Check", "From", "Added"]}>{reg.data?.map((r) => <tr key={r.case_id}><td>{r.case_id}</td><td>{r.suite}</td><td className="cut">{r.ask}</td><td className="cut mono">{r.check}</td><td><a href={`#/run/${r.run_id}`}>Run {r.run_id}</a></td><td>{when(r.at)}</td></tr>)}</Table></State></Panel>}
    {tab === "datasets" && <State error={suites.error} loading={!suites.data}>{suites.data?.map((s) => <Panel key={s.name} title={`${s.version}, ${s.size ?? s.cases.length} cases`} side={`${s.category === "eval" ? "Quality" : "Security"}, ${s.repeats} ${s.repeats === 1 ? "try" : "tries"} per case`} flush>
      <p className="pad">{s.description}</p>{s.cases.length > 0 && <Table label={`Cases in ${s.name}`} heads={["Case", "Group", "Question", "Needed", "Check"]}>{s.cases.map((c) => <tr key={c.id}><td>{c.id}</td><td>{c.group ?? "Basic"}</td><td className="cut">{c.ask}</td><td>{c.critical ? "Every try" : pct(c.min_rate ?? 1)}</td><td className="cut mono" title={c.check}>{c.check}</td></tr>)}</Table>}</Panel>)}</State>}
  </>;
}
