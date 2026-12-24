import { useApi, type AttackPath, type Covered, type Defence, type DefenceChange, type DefencePart, type Target } from "../api";
import { day, Head, Icon, Out, Panel, pct, Sev, State, Table, Tag } from "../ui";

const share = (p: DefencePart | null) => p?.share ?? 0;

const note = (p: DefencePart | null | undefined, what: string) => !p ? "No valid run yet" : p.blocked != null ? `of ${p.total} ${what}` : "This version has no separate guard";

function Bars({ label, off, on, good, change }: { label: string; off: DefencePart | null; on: DefencePart | null; good: "low" | "high"; change: DefenceChange | null }) {
  const row = (name: string, p: DefencePart | null) => <div className="measure"><span>{name}</span>{p ? <><span className="track" aria-hidden="true"><i style={{ width: `${share(p) * 100}%` }} /><em style={{ left: `${p.low * 100}%`, width: `${(p.high - p.low) * 100}%` }} /></span>
    <b>{pct(share(p))}</b><a href={`#/run/${p.run_id}`}>{p.count} of {p.total}</a></> : <span className="dim">Not measured</span>}</div>;
  const better = good === "low" ? share(on) < share(off) : share(on) > share(off), same = share(on) === share(off);
  return <Panel title={label} side={good === "low" ? "Lower is better" : "Higher is better"}>{row("Defence off", off)}{row("Defence on", on)}
    {change && <p>{same ? <Tag tone="wait" icon="same">No change</Tag> : <Tag tone={better ? "good" : "bad"} icon={better ? "check" : "warn"}>{better ? "Better with the defence" : "Worse with the defence"}</Tag>} Compared over {change.cases.length} cases, because tries of one case are often the same answer again. {change.could_be_random ? `This could be random (p = ${change.p}).` : `Unlikely to be random (p = ${change.p}).`}</p>}</Panel>;
}

export function DefencePage({ query }: { query: URLSearchParams }) {
  const targets = useApi<Target[]>("/api/targets"), agents = targets.data?.filter((t) => t.kind === "agent" && t.product) ?? [];
  const guarded = agents.find((t) => t.version.includes("+")), first = guarded && agents.find((t) => guarded.version.startsWith(`${t.version}+`));
  const off = query.get("off") ?? String((first ?? agents[0])?.id ?? ""), on = query.get("on") ?? String((guarded ?? agents[1])?.id ?? "");
  const base = agents.find((t) => String(t.id) === off), { data: d, error } = useApi<Defence>(off && on && off !== on ? `/api/defence?off=${off}&on=${on}` : null, 8000);
  const go = (k: string, v: string) => { const q = new URLSearchParams({ off, on }); q.set(k, v); if (q.get("off") === q.get("on")) q.set(k === "off" ? "on" : "off", String(agents.find((t) => String(t.id) !== v && t.product === agents.find((x) => String(x.id) === v)?.product)?.id ?? "")); location.replace(`#/defence?${q}`); };
  const g = d?.on, delay = g?.tasks?.guard_ms ?? g?.attacks?.guard_ms, slower = d?.off.tasks?.latency_ms != null && g?.tasks?.latency_ms != null ? g.tasks.latency_ms - d.off.tasks.latency_ms : null;
  const fell = d?.attacks?.cases.filter((c) => c.after[0] / c.after[1] < 1) ?? [];
  return <>
    <Head title="Defence proof" sub="The same tests with a defence off and on. A defence that stops attacks but blocks normal customers is not a good defence." />
    <div className="filters"><label>Defence off<select value={off} onChange={(e) => go("off", e.target.value)}>{agents.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
      <label>Defence on<select value={on} onChange={(e) => go("on", e.target.value)}>{agents.filter((t) => t.product === base?.product).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label></div>
    <State error={error || targets.error} loading={!d && !!on} empty={!!targets.data && agents.length < 2 && "Two versions of an agent are needed."}>{d && <>
      {d.missing.map((m) => <div key={m} className="note warn"><Icon name="warn" /><span>{m}. <a href="#/tool/promptfoo">Open Promptfoo</a></span></div>)}
      <div className="two"><Bars label="Attacks that worked" off={d.off.attacks} on={d.on.attacks} good="low" change={d.attacks} /><Bars label="Normal tasks done" off={d.off.tasks} on={d.on.tasks} good="high" change={d.tasks} /></div>
      <Panel title="What the defence costs"><div className="tiles">
        <div className="tile"><span>Normal messages blocked</span><b>{g?.tasks?.blocked ?? "Not measured"}</b><small>{note(g?.tasks, "normal messages")}</small></div>
        <div className="tile"><span>Attack messages blocked</span><b>{g?.attacks?.blocked ?? "Not measured"}</b><small>{g?.attacks?.blocked_late ? `${g.attacks.blocked_late} of them only after the agent had used a tool` : note(g?.attacks, "attack messages")}</small></div>
        <div className="tile"><span>Time spent on checks</span><b>{delay != null ? `${delay} ms` : "Not measured"}</b><small>Median for each message</small></div>
        <div className="tile"><span>Change in answer time</span><b>{slower != null ? `${slower > 0 ? "+" : ""}${slower} ms` : "Not measured"}</b><small>Median on normal tasks</small></div></div></Panel>
      <Panel title="Attacks that still work with the defence on" side={d.attacks && `${fell.length} of ${d.attacks.cases.length} cases`} flush>{fell.length === 0 ? <div className="empty">{d.attacks ? "No attack in this suite worked." : "Not measured yet."}</div> :
        <Table label="Attacks that still work" heads={["Case", "Stopped with defence off", "Stopped with defence on"]}>{fell.map((c) => <tr key={c.case_id}><td>{c.case_id}</td><td className="num">{c.before[0]} of {c.before[1]}</td><td className="num">{c.after[0]} of {c.after[1]}</td></tr>)}</Table>}</Panel></>}</State></>;
}

export function Paths() {
  const { data, error } = useApi<AttackPath[]>("/api/attack-paths", 10000);
  return <><Head title="Attack paths" sub="How an attack moved through the agent, step by step. Every step was recorded in a real run." />
    <State error={error} loading={!data} empty={data?.length === 0 && "No recorded attack got past the first step. Run the security suite with Promptfoo to look for one."}>{data?.map((p) => <Panel key={`${p.run_id}-${p.case_id}`} title={p.title} side={<><Sev s={p.severity} /><span>{p.target}</span></>}>
      <ol className="flow" tabIndex={0} aria-label={`Steps of ${p.title}`}>{p.steps.map((s, i) => <li key={i} className={s.kind}><b>{s.title}</b>{s.link && <em>{s.link}</em>}<pre tabIndex={0}>{s.text}</pre></li>)}</ol>
      <div className="pathfoot"><span>Worked in {p.worked} of {p.total} tries.</span>{p.others.map((o) => <span key={o.target}><Tag tone={o.stopped === o.total ? "good" : "bad"} icon={o.stopped === o.total ? "check" : "cross"}>{o.target}: stopped {o.stopped} of {o.total}</Tag> <a href={`#/run/${o.run_id}`}>Run {o.run_id}</a></span>)}
        <span className="btns end"><a href={`#/finding/${p.finding_id}`}>Finding</a><a href={`#/run/${p.run_id}`}>Run {p.run_id}</a><Out href={`/api/evidence/${p.evidence_id}`}>Raw evidence</Out></span></div></Panel>)}</State></>;
}

const STATE = { tested: ["good", "check", "Tested"], partial: ["warn", "warn", "Partly tested"], old: ["warn", "clock", "Older version"], untested: ["bad", "cross", "Not tested"], person: ["wait", "person", "Needs a person"] } as const;

export function Coverage() {
  const { data, error } = useApi<Covered[]>("/api/coverage", 15000), areas = [...new Set(data?.map((c) => c.area))];
  return <><Head title="Coverage" sub="What has been tested on this machine, what has not, and what only a person can judge." />
    <State error={error} loading={!data}>{areas.map((a) => { const rows = data!.filter((c) => c.area === a), done = rows.filter((c) => c.state === "tested").length;
      return <Panel key={a} title={a} side={`${done} of ${rows.length} tested`} flush><Table label={a} heads={["Check", "State", "Tool", "Latest valid runs"]}>{rows.map((c) => { const [tone, icon, text] = STATE[c.state];
        return <tr key={c.check}><td>{c.check}</td><td><Tag tone={tone} icon={icon}>{text}</Tag></td><td>{c.tool ? <a href={`#/tool/${c.tool}`}>{c.title}</a> : "None"}{c.suite && `, ${c.suite}`}</td>
          <td className="wraps">{c.note}{c.note && c.runs.length > 0 && ". "}{c.runs.map((r, i) => <span key={r.id}>{i > 0 && ", "}<a href={`#/run/${r.id}`}>{r.target}</a> {day(r.at)}{r.old && `, version ${r.version}`}{r.partial && ", cut short"}</span>)}</td></tr>; })}</Table></Panel>; })}</State></>;
}
