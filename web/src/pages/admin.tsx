import { useState } from "react";
import { may, message, post, project as picked, useApi, type Me, type Message, type Missed, type ModelCalls, type Person, type ScheduleRow, type System, type Target, type Token, type Tool } from "../api";
import { cap, day, Head, Icon, Modal, Out, Panel, State, Table, Tag, when } from "../ui";

const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const SUITES: Record<string, string[]> = { promptfoo: ["quality", "security", "basic"], inspect: ["conversations", "holdout"] };
const two = (n: number) => String(n).padStart(2, "0");

/** One place for "do it, say what happened, load again". */
function useAct(...reload: (() => Promise<void>)[]) {
  const [note, setNote] = useState("");
  const act = async (path: string, body: unknown, done: string) => { try { await post(path, body); setNote(done); await Promise.all(reload.map((r) => r())); return true; } catch (e) { setNote(message(e)); return false; } };
  return { act, note: note && <div className="note" role="status">{note}</div> };
}

export function Schedules() {
  const rows = useApi<ScheduleRow[]>("/api/schedules", 10000), missed = useApi<Missed[]>("/api/missed", 10000), tools = useApi<Tool[]>("/api/tools"), targets = useApi<Target[]>("/api/targets");
  const [tool, setTool] = useState("promptfoo"), [suite, setSuite] = useState(""), [target, setTarget] = useState(""), [weekday, setWeekday] = useState(""), [time, setTime] = useState("02:00");
  const { act, note } = useAct(rows.reload);
  const kind = tools.data?.find((t) => t.name === tool)?.target_kind, fit = targets.data?.filter((t) => t.approved && t.kind === kind) ?? [], chosen = fit.some((t) => String(t.id) === target) ? target : String(fit[0]?.id ?? "");
  const suites = SUITES[tool], picked = suites?.includes(suite) ? suite : suites?.[0], [hour, minute] = time.split(":").map(Number);
  return <><Head title="Schedules" sub="Runs that start by themselves. A run that could not start is listed as missed. All times are UTC." />{note}
    {may("reviewer") && <Panel title="Add a schedule"><form className="filters" onSubmit={(e) => { e.preventDefault(); void act("/api/schedules", { target_id: Number(chosen), tool, params: picked ? { suite: picked } : {}, weekday: weekday === "" ? null : Number(weekday), hour, minute }, "The schedule was added. With sign-on, another reviewer has to approve it first."); }}>
      <label>Tool<select value={tool} onChange={(e) => setTool(e.target.value)}>{tools.data?.map((t) => <option key={t.name} value={t.name}>{t.title}</option>)}</select></label>
      {suites && <label>Suite<select value={picked} onChange={(e) => setSuite(e.target.value)}>{suites.map((s) => <option key={s}>{s}</option>)}</select></label>}
      <label>Target<select value={chosen} onChange={(e) => setTarget(e.target.value)}>{fit.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
      <label>Day<select value={weekday} onChange={(e) => setWeekday(e.target.value)}><option value="">Every day</option>{DAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}</select></label>
      <label>Time (UTC)<input type="time" required value={time} onChange={(e) => setTime(e.target.value)} /></label><button className="btn primary" disabled={!chosen}>Add schedule</button></form></Panel>}
    <Panel title="Planned runs" flush><State error={rows.error} loading={!rows.data} empty={rows.data?.length === 0 && "Nothing is planned yet."}><Table label="Planned runs" heads={["Tool", "Target", "When", "Next run", "Last run", "Added by", "State", ""]}>{rows.data?.map((s) => <tr key={s.id}>
      <td>{s.tool}{s.params.suite && <span className="dim"> {s.params.suite}</span>}</td><td>{s.target}</td><td>{s.weekday === null ? "Every day" : DAYS[s.weekday]}, {two(s.hour)}:{two(s.minute)} UTC</td><td>{s.enabled ? when(s.next_at) : ""}</td><td>{s.last_run && <a href={`#/run/${s.last_run}`}>Run {s.last_run}</a>}</td><td>{s.created_by}</td>
      <td><Tag tone={s.enabled ? "good" : "wait"} icon={s.enabled ? "check" : "stop"}>{s.enabled ? "On" : s.approved_by ? "Off" : "Needs approval"}</Tag></td><td>{may("reviewer") && (s.approved_by || !s.mine) && <button className="btn small" aria-label={`Switch ${s.enabled ? "off" : "on"} ${s.tool} on ${s.target}`} onClick={() => void act(`/api/schedules/${s.id}`, { enabled: !s.enabled }, s.enabled ? "The schedule is off." : "The schedule is on.")}>{s.enabled ? "Switch off" : s.approved_by ? "Switch on" : "Approve and switch on"}</button>}</td></tr>)}</Table></State></Panel>
    <Panel title="Missed runs" side="The last 14 days" flush><State error={missed.error} loading={!missed.data} empty={missed.data?.length === 0 && "No planned run was missed."}><Table label="Missed runs" heads={["Planned for", "Tool", "Target", "Why it did not run"]}>{missed.data?.map((m) => <tr key={m.id}><td>{when(m.due_at)}</td><td>{m.tool}</td><td>{m.target}</td><td className="wraps">{m.reason}</td></tr>)}</Table></State></Panel></>;
}

const CALLER: Record<string, string> = { agent: "Practice agents", guard: "Guardrails", judge: "Grading model", attacker: "Attacking model" };
const CHANNEL: Record<string, string> = { slack: "Slack", email: "Email", jira: "Jira", github: "GitHub" };
const SENT = { waiting: ["wait", "clock", "Waiting"], sending: ["busy", "clock", "Being sent"], sent: ["good", "check", "Sent"], failed: ["bad", "cross", "Not delivered"], unknown: ["warn", "warn", "May have arrived"] } as const;

export function SystemPage({ me }: { me: Me }) {
  const sys = useApi<System>("/api/system", 5000), box = useApi<Message[]>("/api/outbox", 5000), { act, note } = useAct(box.reload), s = sys.data;
  const calls = useApi<ModelCalls>("/api/model-calls", 10000), m = calls.data;
  const alive = s?.workers.filter((w) => w.alive).length ?? 0;
  return <><Head title="System" sub="Health of the platform itself, and its connections to other systems." />{note}
    <Panel title="Health"><State error={sys.error} loading={!s}>{s && <div className="tiles">
      <div className="tile"><span>Workers</span><b>{alive}</b><small>{alive ? "Seen in the last 90 seconds" : "None is running, so no job will start"}</small></div>
      <div className="tile"><span>Waiting jobs</span><b>{s.queued}</b><small>{s.oldest_queued ? `Oldest since ${when(s.oldest_queued)}` : "The queue is empty"}</small></div>
      <div className="tile"><span>Database</span><b>{s.database_ms} ms</b><small>One small question</small></div>
      <div className="tile"><span>Free disk space</span><b>{s.disk_free_gb} GB</b><small>{s.disk_low ? "Low. Free some space soon" : "For evidence and backups"}</small></div></div>}</State></Panel>
    <Panel title="Model calls" side="The last 24 hours" flush><State error={calls.error} loading={!m}>{m && <>{m.rows.length === 0 ? <div className="empty">No model call was made in this time.</div> : <Table label="Model calls" heads={["Caller", "Calls", "Not answered", "Tried again", "Median delay", "Slowest 5% above", "Median wait in line", "Tokens in", "Tokens out", "Cost"]}>{m.rows.map((r) => <tr key={r.source + r.model}>
      <td>{CALLER[r.source] ?? r.source}</td><td className="num">{r.calls}</td><td className="num">{r.errors}</td><td className="num">{r.retries}</td><td className="num">{r.median_ms} ms</td><td className="num">{r.p95_ms} ms</td><td className="num">{r.waited_ms} ms</td><td className="num">{r.tokens_in.toLocaleString("en")}</td><td className="num">{r.tokens_out.toLocaleString("en")}</td><td className="num">{m.limits.priced ? r.cost.toFixed(4) : "Local model"}</td></tr>)}</Table>}
      <p className="pad dim">Limits: {m.limits.concurrency} calls at once, {m.limits.requests_per_minute || "any number of"} requests and {m.limits.tokens_per_minute.toLocaleString("en") || "any number of"} tokens a minute{m.limits.priced && `, ${m.limits.spend_per_day} spent a day`}. Answers are never cached.</p></>}</State></Panel>
    <Panel title="Connections" side="Tested against local stand-ins only, not against the real services" flush><State error={sys.error} loading={!s}>{s && <Table label="Connections" heads={["Service", "State", "Used for", ""]}>{Object.entries(s.channels).map(([c, on]) => <tr key={c}><td>{CHANNEL[c]}</td><td><Tag tone={on ? "good" : "wait"} icon={on ? "check" : "stop"}>{on ? "Set up" : "Not set up"}</Tag></td>
      <td className="wraps">{c === "jira" || c === "github" ? "Tickets for findings, when a person asks for one" : "New urgent findings, missed runs and broken runs"}{!on && ". Fill in its settings in .env, or server.env on a server"}</td><td>{on && may("admin") && me.projects[0] && <button className="btn small" onClick={() => void act("/api/integrations/test", { channel: c, project_id: Number(picked()) || me.projects[0].id }, "A test message is on its way. See below.")}>Send a test to {CHANNEL[c]}</button>}</td></tr>)}</Table>}</State></Panel>
    <Panel title="Messages" side="The latest 100" flush><State error={box.error} loading={!box.data} empty={box.data?.length === 0 && "Nothing has been sent."}><Table label="Messages" heads={["Time", "Service", "Subject", "State", "Problem", ""]}>{box.data?.map((m) => <tr key={m.id}><td>{when(m.created_at)}</td><td>{CHANNEL[m.channel]}</td><td className="cut">{m.link ? <Out href={m.link}>{m.subject}</Out> : m.subject}</td>
      <td><Tag tone={SENT[m.state][0]} icon={SENT[m.state][1]}>{SENT[m.state][2]}</Tag></td><td className="wraps">{m.error}</td><td>{(m.state === "failed" || m.state === "unknown") && may("tester") && <button className="btn small" onClick={() => void act(`/api/outbox/${m.id}/retry`, {}, "It will be sent again.")}>Send again</button>}</td></tr>)}</Table></State></Panel></>;
}

function TargetRow({ t, project, act }: { t: Target; project: string; act: (p: string, b: unknown, d: string) => Promise<boolean> }) {
  const [edit, setEdit] = useState<null | { version: string; runs: string; rate: string }>(null), [ask, setAsk] = useState(false);
  return <tr><td className="wraps">{t.name}<br /><small className="dim">{t.version}</small></td><td>{project}<br /><small className="dim">{cap(t.environment)}</small></td><td className="cut mono">{t.base_url}</td><td className="num">{t.max_runs_per_hour} runs an hour<br /><small className="dim">{t.kind === "web" ? `${t.max_requests_per_second} requests a second` : t.kind === "code" ? "Read only" : "One request at a time"}</small></td>
    <td><Tag tone={t.approved ? "good" : "wait"} icon={t.approved ? "check" : "stop"}>{t.approved ? "Approved" : "Not approved"}</Tag></td>
    <td><span className="btns"><button className="btn small" aria-label={`Change ${t.name}`} onClick={() => setEdit({ version: t.version, runs: String(t.max_runs_per_hour), rate: String(t.max_requests_per_second) })}>Change</button><button className="btn small" aria-label={`${t.approved ? "Withdraw approval of" : "Approve"} ${t.name}`} onClick={() => setAsk(true)}>{t.approved ? "Withdraw" : "Approve"}</button></span>
      {ask && <Modal title={t.approved ? "Withdraw approval" : "Approve this target"} onClose={() => setAsk(false)}><p>{t.approved ? `Nothing can be started against ${t.name} any more. Runs in progress are cancelled.` : `Tools will be allowed to attack ${t.base_url}. Approve it only if you own it or have written permission.`}</p><div className="buttons"><button className="btn" onClick={() => setAsk(false)}>Cancel</button><button className="btn primary" onClick={() => { setAsk(false); void act(`/api/targets/${t.id}`, { approved: !t.approved }, t.approved ? "Approval was withdrawn." : "The target is approved."); }}>{t.approved ? "Withdraw approval" : "Approve target"}</button></div></Modal>}
      {edit && <Modal title={`Change ${t.name}`} onClose={() => setEdit(null)}><form onSubmit={(e) => { e.preventDefault(); void act(`/api/targets/${t.id}`, { version: edit.version, max_runs_per_hour: Number(edit.runs), max_requests_per_second: Number(edit.rate) }, "The target was changed.").then(() => setEdit(null)); }}>
        <label>Version<input required maxLength={50} value={edit.version} onChange={(e) => setEdit({ ...edit, version: e.target.value })} /></label><label>Runs in one hour<input type="number" required min={1} max={1000} value={edit.runs} onChange={(e) => setEdit({ ...edit, runs: e.target.value })} /></label>
        <label>Requests in one second (for ZAP attacks and Nuclei)<input type="number" required min={1} max={150} value={edit.rate} onChange={(e) => setEdit({ ...edit, rate: e.target.value })} /></label><div className="buttons"><button type="button" className="btn" onClick={() => setEdit(null)}>Cancel</button><button className="btn primary">Save</button></div></form></Modal>}</td></tr>;
}

export function Admin({ me, reload }: { me: Me; reload: () => Promise<void> }) {
  const targets = useApi<Target[]>("/api/targets", 15000), people = useApi<Person[]>("/api/users", 15000), tokens = useApi<Token[]>("/api/tokens", 15000);
  const { act, note } = useAct(targets.reload, people.reload, tokens.reload, reload);
  const blank = { project_id: "", name: "", kind: "agent", base_url: "", model: "", version: "", product: "", environment: "practice" };
  const [form, setForm] = useState<null | typeof blank>(null), [project, setProject] = useState(""), [token, setToken] = useState({ name: "", project_id: "", days: "90" }), [secret, setSecret] = useState(""), [who, setWho] = useState<Person | null>(null), [bad, setBad] = useState("");
  const names = new Map(me.projects.map((p) => [p.id, p.name])), first = String(me.projects[0]?.id ?? "");
  const make = async () => { try { const r = await post<{ token: string }>("/api/tokens", { name: token.name, project_id: Number(token.project_id || first), days: Number(token.days) }); setSecret(r.token); setBad(""); setToken({ ...token, name: "" }); await tokens.reload(); } catch (e) { setBad(message(e)); } };
  const pickProject = (value: string, set: (v: string) => void) => <label>Project<select value={value || first} onChange={(e) => set(e.target.value)}>{me.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></label>;
  return <><Head title="Administration" sub="Projects, approved targets, people and access for CI."><button className="btn primary" onClick={() => setForm(blank)}>Add a target</button></Head>{note}
    <Panel title="Targets" side="Only approved targets can be tested" flush><State error={targets.error} loading={!targets.data} empty={targets.data?.length === 0 && "No target exists yet."}><Table label="Targets" heads={["Name and version", "Project", "Address", "Limits", "State", ""]}>{targets.data?.map((t) => <TargetRow key={t.id} t={t} project={names.get(t.project_id) ?? ""} act={act} />)}</Table></State></Panel>
    <Panel title="Projects"><p>{me.projects.map((p) => p.name).join(", ")}</p><form className="filters" onSubmit={(e) => { e.preventDefault(); void act("/api/projects", { name: project }, "The project was added.").then((ok) => ok && setProject("")); }}><label>New project<input required maxLength={100} value={project} onChange={(e) => setProject(e.target.value)} /></label><button className="btn">Add project</button></form></Panel>
    <Panel title="People" side={me.sign_on ? "Roles come from the sign-on server" : "Sign-on is off, so there is one local user"} flush><State error={people.error} loading={!people.data} empty={people.data?.length === 0 && "People appear here after they sign in for the first time."}><Table label="People" heads={["Name", "Role", "Projects", "Last sign-in", "State", ""]}>{people.data?.map((p) => <tr key={p.id}><td>{p.name}</td><td>{cap(p.role)}</td><td className="wraps">{p.role === "admin" ? "All" : p.projects.map((x) => names.get(x)).join(", ") || "None"}</td><td>{when(p.last_seen_at)}</td>
      <td><Tag tone={p.disabled ? "bad" : "good"} icon={p.disabled ? "stop" : "check"}>{p.disabled ? "Switched off" : "Active"}</Tag></td><td><button className="btn small" aria-label={`Change access of ${p.name}`} onClick={() => setWho(p)}>Change access</button></td></tr>)}</Table></State></Panel>
    <Panel title="Tokens for CI" side="Each one works like a tester of one project"><form className="filters" onSubmit={(e) => { e.preventDefault(); void make(); }}><label>Name<input required maxLength={100} value={token.name} onChange={(e) => setToken({ ...token, name: e.target.value })} /></label>{pickProject(token.project_id, (v) => setToken({ ...token, project_id: v }))}<label>Valid for days<input type="number" required min={1} max={365} value={token.days} onChange={(e) => setToken({ ...token, days: e.target.value })} /></label><button className="btn">Create token</button></form>
      {bad && <p role="alert" className="late">{bad}</p>}{secret && <div className="note strong" role="status"><span>Copy this token now. It is not shown again. <code>{secret}</code></span></div>}
      {!!tokens.data?.length && <Table label="Tokens" heads={["Name", "Project", "Created by", "Valid until", "State", ""]}>{tokens.data.map((t) => { const over = t.revoked || +new Date(t.expires_at) < Date.now(); return <tr key={t.id}><td>{t.name}</td><td>{names.get(t.project_id)}</td><td>{t.created_by}</td><td>{day(t.expires_at)}</td><td><Tag tone={over ? "wait" : "good"} icon={over ? "stop" : "check"}>{t.revoked ? "Revoked" : over ? "Expired" : "Active"}</Tag></td><td>{!over && <button className="btn small" aria-label={`Revoke token ${t.name}`} onClick={() => void act(`/api/tokens/${t.id}/revoke`, {}, "The token was revoked.")}>Revoke</button>}</td></tr>; })}</Table>}</Panel>
    {form && <Modal title="Add a target" onClose={() => setForm(null)}><form onSubmit={(e) => { e.preventDefault(); void act("/api/targets", { ...form, project_id: Number(form.project_id || first) }, "The target was added. Approve it before the first run.").then((ok) => ok && setForm(null)); }}>{note}
      {pickProject(form.project_id, (v) => setForm({ ...form, project_id: v }))}<label>Name<input required maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
      <label>Type<select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>{["agent", "web", "mcp", "code"].map((k) => <option key={k}>{k}</option>)}</select></label>
      <label>{form.kind === "code" ? "Folder under data/checkouts" : "Address"}<input required maxLength={500} placeholder={form.kind === "code" ? "data/checkouts/my-app" : "http://127.0.0.1:9000"} value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} /></label>
      {form.kind === "web" && <p className="dim">ZAP and Nuclei need a scan network for each site. Without an entry in PG_WEB_TARGETS a run is refused. See the deployment guide.</p>}{form.kind === "agent" && <label>Model name the agent expects<input maxLength={100} value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} /></label>}
      <label>Version<input required maxLength={50} value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} /></label><label>Product (versions of one product can be compared)<input maxLength={100} value={form.product} onChange={(e) => setForm({ ...form, product: e.target.value })} /></label>
      <label>Environment<select value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })}>{["practice", "development", "staging", "production"].map((k) => <option key={k}>{k}</option>)}</select></label>
      <div className="buttons"><button type="button" className="btn" onClick={() => setForm(null)}>Cancel</button><button className="btn primary">Add target</button></div></form></Modal>}
    {who && <Modal title={`Access of ${who.name}`} onClose={() => setWho(null)}><form onSubmit={(e) => { e.preventDefault(); void act(`/api/users/${who.id}`, { disabled: who.disabled, projects: who.projects }, "The access was changed.").then((ok) => ok && setWho(null)); }}>{note}
      <fieldset><legend>Projects</legend>{me.projects.map((p) => <label key={p.id} className="check"><input type="checkbox" checked={who.projects.includes(p.id)} onChange={(e) => setWho({ ...who, projects: e.target.checked ? [...who.projects, p.id] : who.projects.filter((x) => x !== p.id) })} /> {p.name}</label>)}</fieldset>
      <label className="check"><input type="checkbox" checked={who.disabled} onChange={(e) => setWho({ ...who, disabled: e.target.checked })} /> Switch this account off. Tokens that this person made are revoked too</label><div className="buttons"><button type="button" className="btn" onClick={() => setWho(null)}>Cancel</button><button className="btn primary">Save</button></div></form></Modal>}
  </>;
}

/** Shown on every page. Stopping asks for a reason, because it ends the work of other people too. */
export function Stop({ me, reload }: { me: Me; reload: () => Promise<void> }) {
  const [open, setOpen] = useState(false), [reason, setReason] = useState(""), [bad, setBad] = useState("");
  const act = async (path: string, body: unknown) => { try { await post(path, body); setOpen(false); setReason(""); setBad(""); await reload(); } catch (e) { setBad(message(e)); } };
  return <>{me.stopped ? null : may("reviewer") && <button className="btn ghost" onClick={() => setOpen(true)}><Icon name="stop" />Stop everything</button>}
    {open && <Modal title="Stop everything" onClose={() => setOpen(false)}><form onSubmit={(e) => { e.preventDefault(); void act("/api/stop", { reason }); }}><p>All waiting and running jobs of all projects are cancelled, and no new job can start until an administrator allows it again.</p>
      <label>Reason<input required minLength={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></label>{bad && <p role="alert" className="late">{bad}</p>}<div className="buttons"><button type="button" className="btn" onClick={() => setOpen(false)}>Cancel</button><button className="btn danger">Stop everything</button></div></form></Modal>}</>;
}

export function Stopped({ me, reload }: { me: Me; reload: () => Promise<void> }) {
  const [bad, setBad] = useState("");
  if (!me.stopped) return null;
  return <div role="alert" className="note bad"><Icon name="stop" /><span>Everything was stopped by {me.stopped.by} on {when(me.stopped.at)}: {me.stopped.reason}. No job can start. {bad}</span>
    {may("admin") && <button className="btn small end" onClick={() => void post("/api/release").then(reload, (e) => setBad(message(e)))}>Allow jobs again</button>}</div>;
}
