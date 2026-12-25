import { useApi, type ActivityRow, type Card } from "../api";
import { cap, Head, Icon, Panel, State, Table, when } from "../ui";

/** One logged value as words. */
const plain = (v: unknown): string => v === null || v === "" ? "none" : typeof v === "boolean" ? (v ? "yes" : "no") : Array.isArray(v) ? v.map(plain).join(" and ") || "none"
  : typeof v === "object" ? Object.entries(v).map(([k, x]) => `${k.replace(/_/g, " ")} ${plain(x)}`).join(" and ") : String(v);

export function Scorecard() {
  const { data, error } = useApi<Card[]>("/api/scorecard", 10000);
  const names = (list: string[] | undefined, icon: string, none: string) => list?.length ? <ul className="plain">{list.map((x) => <li key={x}><Icon name={icon} />{x.replaceAll("-", " ")}</li>)}</ul> : <p className="dim">{none}</p>;
  return <><Head title="Scanner scorecard" sub="What each tool found, missed and wrongly reported on code with known planted flaws. The tools never see the answer key." />
    <State error={error} loading={!data} empty={data?.length === 0 && "The sample target is not registered."}><div className="cards">{data?.map((c) => <Panel key={c.tool} title={c.tool} side={c.run_id ? <a href={`#/run/${c.run_id}`}>Run {c.run_id}, version {c.tool_version}</a> : "Not run yet"}>
      {!c.run_id ? <div className="empty"><a href={`#/tool/${c.tool}`}>Run {c.tool} on {c.target}</a> to score it.</div> : <>
        <div className="tiles three"><div className="tile"><span>Found</span><b>{c.found!.length}</b><small>of {c.found!.length + c.missed!.length} planted</small></div><div className="tile"><span>Missed</span><b>{c.missed!.length}</b><small>planted flaws</small></div><div className="tile"><span>Wrong</span><b>{c.wrong!.length}</b><small>safe code reported</small></div></div>
        <h3>Found</h3>{names(c.found, "check", "Nothing planted was found.")}<h3>Missed</h3>{names(c.missed, "cross", "Nothing was missed.")}<h3>Wrongly reported</h3>{names(c.wrong!.map((w) => w.case_id), "warn", "No safe code was reported.")}
        {c.unlisted!.length > 0 && <><h3>Not in the answer key</h3><p className="dim">A person has to judge these, so they are not counted.</p><ul className="plain">{c.unlisted!.map((u) => <li key={u.result_id}>{u.case_id}</li>)}</ul></>}<p className="dim">Answer key {c.key_version}, {c.target}</p></>}</Panel>)}</div></State></>;
}

export function Activity() {
  const { data, error } = useApi<ActivityRow[]>("/api/activity", 5000);
  return <><Head title="Activity" sub="Append-only record of what people and workers did. The latest 100 entries." /><Panel title="Entries" flush><State error={error} loading={!data} empty={data?.length === 0 && "Nothing has happened yet."}>
    <Table label="Activity" heads={["Time", "Who", "Action", "Detail"]}>{data?.map((a) => <tr key={a.id}><td>{when(a.at)}</td><td>{a.actor}</td><td>{cap(a.action.replace(/[._]/g, " "))}</td><td className="wraps">{!!a.detail.run && <><a href={`#/run/${a.detail.run}`}>Run {String(a.detail.run)}</a>{" "}</>}{Object.entries(a.detail).filter(([k]) => k !== "run").map(([k, v]) => `${cap(k.replace(/_/g, " "))}: ${plain(v)}`).join(", ")}</td></tr>)}</Table></State></Panel></>;
}
