import { useState } from "react";
import { may, message, post, project as picked, useApi, type Alarm, type Alarms, type Me } from "../api";
import { cap, day, Head, Icon, Modal, Panel, State, Table, Tag, when } from "../ui";
import { useAct } from "./admin";

const KIND = { decoy: "Planted key", sandbox: "Sandbox", "sign-in": "Sign-in" } as const;
const NAMES: Record<string, string> = { place: "Tried at", planted_in: "Planted in", path: "Address" };
/** Seconds in the largest unit that fits. */
const span = (s: number | null | undefined) => s == null ? "Not yet" : s < 90 ? `${s} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`;
const between = (a: string, b: string | null) => b ? span(Math.round((+new Date(b) - +new Date(a)) / 100) / 10) : "Not yet";

function Planted({ d, me, reload }: { d: Alarms; me: Me; reload: () => Promise<void> }) {
  const [form, setForm] = useState({ name: "", place: "", project_id: "" }), [key, setKey] = useState(""), [bad, setBad] = useState(""), { act, note } = useAct(reload);
  const names = new Map(me.projects.map((p) => [p.id, p.name])), first = picked() || String(me.projects[0]?.id ?? "");
  const make = async () => { try { const r = await post<{ key: string }>("/api/decoys", { name: form.name, place: form.place, project_id: Number(form.project_id || first) }); setKey(r.key); setBad(""); setForm({ ...form, name: "", place: "" }); await reload(); } catch (e) { setBad(message(e)); } };
  return <Panel title="Planted keys" side="They open nothing">
    <p className="read">Put such a key where no honest person or program needs one, for example into a private wiki, an old settings file or the documents of an agent. Nobody has a reason to use it. Whoever tries it at this platform or its model gateway raises an alarm.</p>
    <form className="filters" onSubmit={(e) => { e.preventDefault(); void make(); }}><label>Name<input required maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
      <label>Where you will put it<input required maxLength={100} value={form.place} onChange={(e) => setForm({ ...form, place: e.target.value })} /></label>
      {me.projects.length > 1 && <label>Project<select value={form.project_id || first} onChange={(e) => setForm({ ...form, project_id: e.target.value })}>{me.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></label>}<button className="btn">Make a key</button></form>
    {bad && <p role="alert" className="late">{bad}</p>}{key && <div className="note strong" role="status"><span>Copy this key now. It is not shown again. <code>{key}</code></span></div>}{note}
    {d.decoys.length > 0 && <Table label="Planted keys" heads={["Name", "Where", "Project", "Made", "Last alarm", "State", ""]}>{d.decoys.map((k) => <tr key={k.id}><td>{k.name}</td><td className="wraps">{k.place}</td><td>{names.get(k.project_id)}</td><td>{day(k.created_at)}</td><td>{k.used_at ? when(k.used_at) : "Never"}</td>
      <td><Tag tone={k.retired_at ? "wait" : "good"} icon={k.retired_at ? "stop" : "check"}>{k.retired_at ? "Retired" : "Watching"}</Tag></td><td>{!k.retired_at && <button className="btn small" aria-label={`Retire the key ${k.name}`} onClick={() => void act(`/api/decoys/${k.id}/retire`, {}, "The key was retired. It raises no alarm any more.")}>Retire</button>}</td></tr>)}</Table>}</Panel>;
}

export function AlarmsPage({ me }: { me: Me }) {
  const { data: d, error, reload } = useApi<Alarms>("/api/alarms", 5000), { act, note } = useAct(reload), [open, setOpen] = useState<Alarm | null>(null), [text, setText] = useState("");
  return <><Head title="Alarms" sub="Somebody used a planted key, a tool tried to leave its sandbox, or many sign-ins were refused."><a className="btn" href="#/tool/drill">Alarm drill</a></Head>{note}
    <Panel title="How fast"><State error={error} loading={!d}>{d && <div className="tiles">
      <div className="tile"><span>Not looked at</span><b>{d.open}</b><small>{d.open ? "Somebody has to look" : "Nothing is waiting"}</small></div>
      <div className="tile"><span>Until the message</span><b>{span(d.told_s)}</b><small>Median time until it was handed to the connections</small></div>
      <div className="tile"><span>Until a person looked</span><b>{span(d.seen_s)}</b><small>Median of the alarms that were looked at</small></div></div>}</State></Panel>
    <Panel title="Alarms" side="Open ones first, 200 at most" flush><State error={error} loading={!d} empty={d?.alarms.length === 0 && "No alarm yet. Run the alarm drill to see that the sandbox would raise one."}><Table label="Alarms" heads={["Time", "Kind", "What happened", "Message after", "Looked at", ""]}>{d?.alarms.map((a) => <tr key={a.id}>
      <td>{when(a.at)}</td><td>{KIND[a.kind]}</td><td className="wraps"><strong>{a.title}</strong><small className="under">{Object.entries(a.detail).filter(([k]) => NAMES[k]).map(([k, v]) => `${NAMES[k]}: ${String(v)}`).join(". ")}{a.run_id && <> <a href={`#/run/${a.run_id}`}>Run {a.run_id}</a></>}</small></td>
      <td>{a.told_at && !a.sent_to ? "Nothing is connected" : between(a.at, a.told_at)}</td><td className="wraps">{a.seen_at ? <><Tag tone="good" icon="check">{cap(a.seen_by)}</Tag><small className="under">After {between(a.at, a.seen_at)}. {a.seen_note}</small></> : <Tag tone="bad" icon="warn">Nobody yet</Tag>}</td>
      <td>{!a.seen_at && may("tester") && <button className="btn small" aria-label={`Write down what alarm ${a.id} was`} onClick={() => { setText(""); setOpen(a); }}>I looked</button>}</td></tr>)}</Table></State></Panel>
    {picked() && may("admin") && <div className="note"><Icon name="warn" /><span>Alarms about refused sign-ins belong to no project. Choose All projects at the top to see them.</span></div>}
    {d && may("admin") && <Planted d={d} me={me} reload={reload} />}
    <div className="note"><Icon name="shield" /><span>Each sandbox also holds planted keys that are made up for one run. A tool that sends, prints or saves one is ended at once. Scanners that run in their own container without the sandbox door, such as ZAP and Nuclei, do not have them.</span></div>
    {open && <Modal title="What was it?" onClose={() => setOpen(null)}><form onSubmit={(e) => { e.preventDefault(); void act(`/api/alarms/${open.id}/seen`, { note: text }, "Written down.").then((ok) => ok && setOpen(null)); }}><p>{open.title}</p>
      <label>What did you find?<textarea required minLength={3} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} /></label><div className="buttons"><button type="button" className="btn" onClick={() => setOpen(null)}>Cancel</button><button className="btn primary">Save</button></div></form></Modal>}</>;
}
