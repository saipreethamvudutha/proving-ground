import { useApi, type Dashboards as All, type Tool } from "../api";
import { Maker } from "../makers";
import { Mark } from "../marks";
import { Head, Icon, Out, Panel, State, Table, Tag, when } from "../ui";

/** The original interfaces of the tools. They stay as their makers built them. */
export function Dashboards() {
  const { data: d, error } = useApi<All>("/api/dashboards", 10000), tools = useApi<Tool[]>("/api/tools");
  const rest = tools.data?.filter((t) => !t.official_ui) ?? [], title = (n: string) => tools.data?.find((t) => t.name === n)?.title ?? n;
  return <><Head title="Official dashboards" sub="The original interface of each tool, exactly as its makers built it. Each one opens in a new tab." />
    <State error={error} loading={!d}>{d && <>
      <div className="doors">{d.viewers.map((v) => <article key={v.name} className="panel doorway"><header><h2>{v.title}</h2><Tag tone={v.running ? "good" : "bad"} icon={v.running ? "check" : "cross"}>{v.running ? "Running" : "Stopped"}</Tag></header><p>{v.about}</p><Maker name={v.name} />
        {!v.allowed ? <p className="dim">Only administrators can open it, because it shows every project.</p> : v.running && v.url ? <><a className="btn primary" href={v.url} target="_blank" rel="noopener noreferrer">Open {v.title} <Icon name="out" /></a><small className="mono dim">{v.url}</small></> : <p className="dim">It starts with <code>python -m pg up</code>.</p>}</article>)}</div>
      <Panel title="Reports written by the tools" side="The newest one for each target" flush><Table label="Reports" heads={["Tool", "Target", "Made", "Run", ""]}>{d.reports.map((r) => <tr key={r.evidence_id}><td>{title(r.tool)}</td><td>{r.target}</td><td>{when(r.at)}</td><td><a href={`#/run/${r.run_id}`}>Run {r.run_id}</a></td><td><Out href={`/api/evidence/${r.evidence_id}/view`}>Open {title(r.tool)} report</Out></td></tr>)}</Table>{d.reports.length === 0 && <div className="empty">garak and ZAP write a report with each finished run.</div>}</Panel></>}</State>
    {rest.length > 0 && <Panel title="Tools without a dashboard of their own" side="They only print results, so their dashboards are here"><div className="chips">{rest.map((t) => <a key={t.name} className="chip" href={`#/tool/${t.name}`}><Mark name={t.name} />{t.title}</a>)}</div></Panel>}</>;
}
