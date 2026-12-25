import { useState } from "react";
import { file, useApi, useOlder, useSettled, type ActivityRow, type Card } from "../api";
import { cap, Head, Icon, Older, Panel, State, Table, when } from "../ui";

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

const KINDS = [["", "All"], ["run.", "Runs"], ["finding.", "Findings"], ["target.", "Targets"], ["suite.", "Own tests"], ["regression.", "Regression tests"], ["sign", "Sign-in"], ["token.", "Tokens"], ["user.", "People"], ["schedule.", "Schedules"], ["evidence.", "Evidence"]];

export function Activity() {
  const [q, setQ] = useState(""), [action, setAction] = useState(""), [days, setDays] = useState(""), words = useSettled(q.trim());
  const asked = Object.fromEntries(Object.entries({ q: words, action, days }).filter(([, v]) => v)), path = `/api/activity?${new URLSearchParams(asked)}`;
  const { data, error } = useApi<ActivityRow[]>(path, 5000), all = useOlder(path, data, 100);
  return <><Head title="Activity" sub="Append-only record of what people and workers did."><a className="btn" download href={file("/api/reports/activity.csv", asked)}><Icon name="down" />CSV</a></Head>
    <div className="filters"><label className="grow">Search<input type="search" maxLength={100} placeholder="Person, action or detail" value={q} onChange={(e) => setQ(e.target.value)} /></label>
      <label>Kind<select value={action} onChange={(e) => setAction(e.target.value)}>{KINDS.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></label><label>Time<select value={days} onChange={(e) => setDays(e.target.value)}><option value="">All</option>{[["1", "Last day"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["365", "Last year"]].map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></label></div>
    <Panel title="Entries" flush><State error={error} loading={!data} empty={data?.length === 0 && (Object.keys(asked).length ? "Nothing matches." : "Nothing has happened yet.")}>
    <Table label="Activity" heads={["Time", "Who", "Action", "Detail"]}>{all.rows?.map((a) => <tr key={a.id}><td>{when(a.at)}</td><td>{a.actor}</td><td>{cap(a.action.replace(/[._]/g, " "))}</td><td className="wraps">{!!a.detail.run && <><a href={`#/run/${a.detail.run}`}>Run {String(a.detail.run)}</a>{" "}</>}{Object.entries(a.detail).filter(([k]) => k !== "run").map(([k, v]) => `${cap(k.replace(/_/g, " "))}: ${plain(v)}`).join(", ")}</td></tr>)}</Table><Older list={all} /></State></Panel></>;
}
