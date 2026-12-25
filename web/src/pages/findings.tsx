import { useEffect, useRef, useState } from "react";
import { file, may, message, post, send, useApi, useLast, useSettled, useStored, type Finding, type FindingDetail, type FindingsSummary, type FindingStatus, type Fix, type Fixes, type Message, type Severity, type System, type Target } from "../api";
import { cap, day, due, Fields, Head, Icon, Modal, Out, Panel, Sev, State, Table, Tag, when } from "../ui";

const VIEWS: Record<string, string> = { open: "Open", overdue: "Overdue", kev: "Known exploited", fixed: "Awaiting retest", accepted: "Accepted risks", closed: "Closed", all: "All" };
const PAGE = 100;
const tone = (s: FindingStatus) => (s === "Retested" || s === "Closed" ? "good" : s === "New" ? "busy" : s === "Risk accepted" ? "warn" : "wait");

/** Keeps what is typed to itself and hands it over after a pause. The address would answer too late and move the cursor. */
function SearchBox({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [text, setText] = useState(value), sent = useRef(value), tell = useRef(onChange);
  tell.current = onChange;
  useEffect(() => { if (value !== sent.current) { sent.current = value; setText(value); } }, [value]);
  useEffect(() => { if (text === sent.current) return; const t = setTimeout(() => { sent.current = text; tell.current(text); }, 200); return () => clearTimeout(t); }, [text]);
  return <input type="search" value={text} placeholder="Title, file, CVE or owner" onChange={(e) => setText(e.target.value)} />;
}

export function Findings({ query }: { query: URLSearchParams }) {
  const [saved, setSaved] = useStored<{ name: string; query: string }[]>("views", []);
  const [name, setName] = useState<string | null>(null), [load, setLoad] = useState(false), targets = useApi<Target[]>("/api/targets");
  const get = (k: string) => query.get(k) ?? "", view = VIEWS[get("view")] ? get("view") : "open", asked = Math.min(1e5, Math.max(1, Math.floor(Number(get("page"))) || 1));
  const set = (k: string, v: string) => { const q = new URLSearchParams(query); if (v) q.set(k, v); else q.delete(k); if (k !== "page") q.delete("page"); location.replace(`#/findings?${q}`); };
  const aim = targets.data?.find((t) => t.name === get("target"));
  const wanted = new URLSearchParams(); for (const k of ["severity", "category", "tool"]) if (get(k)) wanted.set(k, get(k));
  if (get("q")) wanted.set("q", get("q").slice(0, 100)); if (aim) wanted.set("target_id", String(aim.id));
  const now = wanted.toString(), filter = useSettled(now), lost = !!get("target") && !!targets.data && !aim, ready = !get("target") || !!aim;
  const sum = useApi<FindingsSummary>(ready ? `/api/findings/summary?${filter}` : null, 8000), { data: totals } = useLast(sum.data, sum.error);
  const total = lost ? 0 : totals?.views[view] ?? 0, pages = Math.max(1, Math.ceil(total / PAGE)), page = sum.data && filter === now ? Math.min(asked, pages) : asked;
  const list = useApi<Finding[]>(ready ? `/api/findings?${filter}&view=${view}&limit=${PAGE}&offset=${(page - 1) * PAGE}` : null, 8000), { data, old } = useLast(list.data, list.error);
  const error = list.error || sum.error || targets.error, rows = lost ? [] : data ?? [], busy = !lost && (old || filter !== now), exported = { ...Object.fromEntries(wanted), view };
  const pick = (k: string, label: string, options: string[]) => <label>{label}<select value={get(k)} onChange={(e) => set(k, e.target.value)}><option value="">All</option>{[...new Set([...options, ...(get(k) ? [get(k)] : [])])].map((o) => <option key={o} value={o}>{cap(o)}</option>)}</select></label>;
  return <>
    <Head title="Findings" sub="Problems found by all tools. Duplicates are merged, and every tool that saw one is listed."><button className="btn" onClick={() => setName("")}>Save this view</button>{may("tester") && <button className="btn" onClick={() => setLoad(true)}>Import a report</button>}
      {(["csv", "pdf", "sarif"] as const).map((x) => <a key={x} className="btn" download href={file(`/api/reports/findings.${x}`, x === "pdf" ? { ...(aim && { target_id: String(aim.id) }) } : exported)} title={x === "pdf" ? "A report on all open findings of the chosen target" : "The findings of this view and these filters"}><Icon name="down" />{x === "pdf" ? "PDF report" : x.toUpperCase()}</a>)}</Head>
    {load && <Import title="Import a report" path="/api/import/sarif" accept=".sarif,.json" about="Reads SARIF 2.1.0 from any tool, and Prowler's report about a cloud account (json-ocsf). The file is kept as evidence." targets={targets.data ?? []} close={() => setLoad(false)} />}
    <div className="tabs" role="group" aria-label="Views">{Object.entries(VIEWS).map(([k, label]) => <button key={k} aria-pressed={view === k} onClick={() => set("view", k)}>{label} <span className="count">{totals && !lost ? totals.views[k].toLocaleString("en") : ""}</span></button>)}</div>
    {saved.length > 0 && <div className="chips" aria-label="Saved views">{saved.map((v) => <span key={v.name} className="chip"><a href={`#/findings?${v.query}`}>{v.name}</a><button aria-label={`Delete view ${v.name}`} onClick={() => setSaved(saved.filter((x) => x !== v))}><Icon name="cross" /></button></span>)}</div>}
    <div className="filters"><label className="grow">Search<SearchBox value={get("q")} onChange={(v) => set("q", v)} /></label>
      {pick("severity", "Severity", ["critical", "high", "medium", "low", "info"])}{pick("category", "Type", totals?.categories ?? [])}{pick("tool", "Tool", totals?.tools ?? [])}{pick("target", "Target", totals?.targets.map((t) => t.name) ?? [])}</div>
    <Panel title={`${VIEWS[view]} findings`} side={busy ? "Loading" : data && totals && (pages > 1 ? `${((page - 1) * PAGE + 1).toLocaleString("en")} to ${((page - 1) * PAGE + rows.length).toLocaleString("en")} of ${total.toLocaleString("en")}` : `${rows.length} shown`)} flush><State error={error} loading={!data && !lost} empty={lost ? "This target is not in the chosen project, or it does not exist any more." : rows.length === 0 && !busy && "No findings match these filters."}>
      <div className={busy ? "old" : ""} aria-busy={busy}><Table label="Findings" heads={["Severity", "Finding", "Found by", "Status", "Owner", "Due"]}>{rows.map((f) => <tr key={f.id}>
        <td><Sev s={f.severity} /></td><td className="cut"><a href={`#/finding/${f.id}`}>{f.title}</a>{f.refs.kev && <> <Tag tone="bad">Exploited</Tag></>}<small className="under">{f.target}, <span className="mono">{f.location}</span></small></td>
        <td>{f.tools.join(", ")}</td><td><Tag tone={tone(f.status)}>{f.status}</Tag></td><td>{f.owner}</td><td className={+new Date(f.due_at) < Date.now() ? "late" : ""}>{["Closed", "Risk accepted"].includes(f.status) ? "" : due(f.due_at)}</td></tr>)}</Table></div></State>
      {pages > 1 && <div className="pager" role="group" aria-label="Pages"><button className="btn small" disabled={page <= 1} onClick={() => set("page", String(page - 1))}>Previous</button><span>Page {page} of {pages}</span><button className="btn small" disabled={page >= pages} onClick={() => set("page", String(page + 1))}>Next</button></div>}</Panel>
    {name !== null && <Modal title="Save this view" onClose={() => setName(null)}><form method="dialog" onSubmit={() => { if (name.trim()) setSaved([...saved.filter((v) => v.name !== name.trim()), { name: name.trim(), query: query.toString() }]); }}>
      <label>Name<input required maxLength={40} value={name} onChange={(e) => setName(e.target.value)} /></label><div className="buttons"><button className="btn primary">Save view</button></div></form></Modal>}
  </>;
}

export function Import({ targets, close, title, about, path, accept }: { targets: Target[]; close: () => void; title: string; about: string; path: string; accept: string }) {
  const [to, setTo] = useState(""), [pick, setPick] = useState<File | null>(null), [note, setNote] = useState(""), [busy, setBusy] = useState(false);
  const go = async () => { if (!pick) return; setBusy(true); setNote(""); try { const r = await send(`${path}?target_id=${to || targets[0].id}`, pick); close(); location.hash = `/run/${r.id}`; } catch (e) { setNote(message(e)); } setBusy(false); };
  return <Modal title={title} onClose={close}><form onSubmit={(e) => { e.preventDefault(); void go(); }}><p>{about}</p>
    <label>Target<select value={to || String(targets[0]?.id ?? "")} onChange={(e) => setTo(e.target.value)}>{targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
    <label>File, up to 10 MB<input type="file" required accept={accept} onChange={(e) => setPick(e.target.files?.[0] ?? null)} /></label>
    {note && <p role="alert" className="late">{note}</p>}<div className="buttons"><button type="button" className="btn" onClick={close}>Cancel</button><button className="btn primary" disabled={busy || !targets.length}>Import file</button></div></form></Modal>;
}

const SENT = { waiting: "Waiting to be sent", sending: "Being sent", sent: "Sent", failed: "Not delivered", unknown: "It may have arrived" } as const;
function Tickets({ id }: { id: string }) {
  const sys = useApi<System>("/api/system"), box = useApi<Message[]>(`/api/outbox?finding_id=${id}`, 5000), [note, setNote] = useState("");
  const on = (["jira", "github"] as const).filter((c) => sys.data?.channels[c]), title = (c: string) => (c === "jira" ? "Jira" : "GitHub");
  const act = async (path: string, body: unknown = {}) => { try { await post(path, body); setNote(""); await box.reload(); } catch (e) { setNote(message(e)); } };
  if (!sys.data || (!on.length && !box.data?.length)) return null;
  return <Panel title="Tickets">{box.data?.map((m) => <p key={m.id}>{m.link ? <Out href={m.link}>{title(m.channel)} ticket</Out> : title(m.channel)}: {SENT[m.state]}. {m.error} {(m.state === "failed" || m.state === "unknown") && may("tester") && <button className="link" onClick={() => void act(`/api/outbox/${m.id}/retry`)}>Send again</button>}</p>)}
    {may("tester") && <div className="btns">{on.filter((c) => !box.data?.some((m) => m.channel === c && m.state !== "failed")).map((c) => <button key={c} className="btn small" onClick={() => void act(`/api/findings/${id}/ticket`, { channel: c })}>Create {title(c)} ticket</button>)}</div>}{note && <p role="alert" className="late">{note}</p>}</Panel>;
}

const STEP: Record<Fix["state"], string> = { drafting: "A change is being written", checking: "The scanner is testing a copy with the change", ready: "The problem is gone in a copy with this change, and nothing new was found", approved: "Approved. The pull request is being opened", open: "The pull request waits for its merge", merged: "Merged. The retest is being started", done: "Merged. The scan of the merged code decides whether the finding is repaired", rejected: "Not used", failed: "This change did not work" };
const AUTHOR = { rule: "Fixed rule: the version that repairs it", model: "Written by the language model. Read it with care", person: "Written by a person" };

/** A suggested change: tried on a copy, approved by a person, opened as a pull request and scanned again after the merge. */
function Repair({ f, reload }: { f: FindingDetail; reload: () => Promise<unknown> }) {
  const box = useApi<Fixes>(`/api/findings/${f.id}/fixes`, 4000), [note, setNote] = useState(""), [busy, setBusy] = useState(false), [own, setOwn] = useState<null | { file: string; first: string; last: string; new: string; why: string }>(null);
  const act = async (path: string, body: unknown = {}) => { setBusy(true); try { await post(path, body); setNote(""); setOwn(null); await box.reload(); await reload(); } catch (e) { setNote(message(e)); } setBusy(false); };
  const d = box.data, now = d?.fixes[0], live = !!now && !["done", "rejected", "failed"].includes(now.state), todo = ["New", "Confirmed", "Assigned"].includes(f.status);
  if (!d || (!d.possible && !now)) return null;
  const split = (text: string) => text.split("\n").slice(0, text.endsWith("\n") || !text ? -1 : undefined);
  const change = (old: string, fresh: string) => {  // lines that stay the same are shown once
    const a = split(old), b = split(fresh); let i = 0, j = 0;
    while (i < Math.min(a.length, b.length) && a[i] === b[i]) i++;
    while (j < Math.min(a.length, b.length) - i && a[a.length - 1 - j] === b[b.length - 1 - j]) j++;
    const show = (rows: string[], sign: string, look?: string) => rows.map((x, n) => <span key={`${sign}${look}${n}`} className={look}>{sign} {x}{"\n"}</span>);
    return <>{show(a.slice(0, i), " ", "same")}{show(a.slice(i, a.length - j), "-", "del")}{show(b.slice(i, b.length - j), "+", "add")}{show(a.slice(a.length - j), " ", "end")}</>;
  };
  const at = f.location.match(/^(.*):(\d+)$/), blank = { file: at?.[1] ?? f.location.split(":")[0], first: at?.[2] ?? "1", last: at?.[2] ?? "1", new: "", why: "" };
  return <Panel title="Repair">{!now && <p>Get a suggested change. The scanner tries it on a copy first. Your files stay as they are.</p>}
    {now && <div aria-live="polite"><p><Tag tone={now.state === "failed" ? "bad" : now.state === "ready" ? "good" : now.state === "rejected" ? "wait" : "busy"}>{cap(now.state)}</Tag> {STEP[now.state]}.{now.note && ` ${cap(now.note)}.`}</p>
      {now.new || now.old ? <><p className="dim">{AUTHOR[now.source]}. {now.why}</p><p className="mono">{now.file}, {now.first === now.last ? `line ${now.first}` : `lines ${now.first} to ${now.last}`}</p><pre className="diff" tabIndex={0} aria-label="The change. Minus: removed, plus: added">{change(now.old, now.new)}</pre></> : null}
      <p className="btns">{now.draft_run_id && <a href={`#/run/${now.draft_run_id}`}>Suggestion, run {now.draft_run_id}</a>}{now.check_run_id && <a href={`#/run/${now.check_run_id}`}>Test on a copy, run {now.check_run_id}</a>}{now.retest_run_id && <a href={`#/run/${now.retest_run_id}`}>Test of the merged code, run {now.retest_run_id}</a>}{now.link && <Out href={now.link}>Pull request</Out>}{now.decided_by && <span>Decided by {now.decided_by}</span>}</p></div>}
    <div className="btns">
      {now?.state === "ready" && may("reviewer") && d.pull_requests && <button className="btn primary" disabled={busy} onClick={() => void act(`/api/fixes/${now.id}/approve`)}>Approve and open a pull request</button>}
      {now && (now.new || now.old) && now.state !== "failed" && <a className="btn" href={`/api/fixes/${now.id}/patch`} download>Download the change</a>}
      {now?.state === "ready" && may("tester") && <button className="btn" disabled={busy} onClick={() => void act(`/api/fixes/${now.id}/reject`)}>Reject</button>}
      {!live && todo && d.possible && may("tester") && <><button className="btn primary" disabled={busy} onClick={() => void act(`/api/findings/${f.id}/fixes`)}>{now ? "Suggest again" : "Suggest a change"}</button><button className="btn" disabled={busy} onClick={() => { setNote(""); setOwn(now?.new ? { file: now.file, first: String(now.first), last: String(now.last), new: now.new, why: "" } : blank); }}>Write it myself</button></>}</div>
    {now?.state === "ready" && !d.pull_requests && <p className="dim">No repository is set for this target, so apply the change by hand. An administrator can set one with PG_REPOS.</p>}
    {note && !own && <p role="alert" className="late">{note}</p>}
    {own && <Modal title="Write the change" onClose={() => setOwn(null)}><form onSubmit={(e) => { e.preventDefault(); void act(`/api/findings/${f.id}/fixes/own`, { ...own, first: Number(own.first), last: Number(own.last) }); }}>
      <label>File<input required maxLength={400} value={own.file} onChange={(e) => setOwn({ ...own, file: e.target.value })} /></label>
      <label>First line to replace<input type="number" min={1} required value={own.first} onChange={(e) => setOwn({ ...own, first: e.target.value })} /></label><label>Last line to replace<input type="number" min={1} required value={own.last} onChange={(e) => setOwn({ ...own, last: e.target.value })} /></label>
      <label>New lines (empty: delete them)<textarea className="mono" rows={6} maxLength={8000} value={own.new} onChange={(e) => setOwn({ ...own, new: e.target.value })} /></label><label>Why this repairs it<textarea required minLength={3} maxLength={1000} rows={2} value={own.why} onChange={(e) => setOwn({ ...own, why: e.target.value })} /></label>
      {note && <p role="alert" className="late">{note}</p>}<div className="buttons"><button type="button" className="btn" onClick={() => setOwn(null)}>Cancel</button><button className="btn primary" disabled={busy}>Test this change</button></div></form></Modal>}</Panel>;
}

const VERB: Partial<Record<FindingStatus, string>> = { Confirmed: "Confirm", Assigned: "Assign", Fixed: "Mark as fixed", Closed: "Close", "Risk accepted": "Accept the risk" };

const BLANK = { note: "", owner: "", risk_owner: "", expires: "" };

export function FindingPage({ id }: { id: string }) {
  const { data: f, error, reload } = useApi<FindingDetail>(`/api/findings/${id}`, 4000);
  const targets = useApi<Target[]>("/api/targets");
  const [open, setOpen] = useState<FindingStatus | null>(null);
  const [form, setForm] = useState(BLANK);
  const [where, setWhere] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false), [rate, setRate] = useState<null | { severity: Severity; due: string; reason: string }>(null);
  const act = async (work: () => Promise<string>) => { setBusy(true); try { setNote(await work()); setOpen(null); setRate(null); await reload(); } catch (e) { setNote(message(e)); } setBusy(false); };
  const move = (to: FindingStatus, said = BLANK) => act(async () => { await post(`/api/findings/${id}/move`, { ...said, to, expires: said.expires ? new Date(`${said.expires}T23:59:59`).toISOString() : null }); return `Status changed to ${to}.`; });
  if (!f) return <State error={error} loading />;
  const home = targets.data?.find((t) => t.id === f.target_id), r = f.refs;
  const versions = targets.data?.filter((t) => t.approved && (t.id === f.target_id || (!!home?.product && t.product === home.product))) ?? [];
  const aim = [where, String(f.target_id)].find((x) => versions.some((t) => String(t.id) === x)) ?? String(versions[0]?.id ?? "");
  const field = (k: keyof typeof form, label: string, type = "text") => <label>{label}<input type={type} required={open === "Risk accepted"} value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} /></label>;
  const steps: FindingStatus[] = ["New", "Confirmed", "Assigned", "Fixed", "Retested", "Closed"], at = steps.indexOf(f.status);
  return <><State error={error} loading={false} />
    <Head title={f.title} sub={<><Sev s={f.severity} /> <span>{f.target}</span> <span className="mono">{f.location}</span></>}>{f.moves.filter((m) => may(m === "Closed" || m === "Risk accepted" ? "reviewer" : "tester")).map((m) => <button key={m} disabled={busy} className={m === "Risk accepted" || m === "Closed" ? "btn" : "btn primary"} onClick={() => (f.status === "Retested" && m === "Closed") || m === "Confirmed" || m === "Fixed" ? void move(m) : (setNote(""), setForm(BLANK), setOpen(m))}>{f.status === "Closed" ? "Reopen" : VERB[m]}</button>)}</Head>
    <ol className="steps" aria-label="Workflow">{steps.map((s, i) => <li key={s} className={i < at ? "done" : i === at ? "now" : ""} aria-current={i === at ? "step" : undefined}>{s}</li>)}</ol>
    {note && <div className="note" role="status">{note}</div>}
    {f.status === "Closed" && <div className="note">Closed as {f.resolution}.</div>}
    {f.status === "Risk accepted" && <div className="note warn"><Icon name="warn" /><span>{f.risk_owner} accepted this risk until {f.risk_expires && day(f.risk_expires)}: {f.risk_reason}</span></div>}
    {f.status === "Fixed" && may("tester") && <Panel title="Prove the repair"><p>A finding counts as fixed only after the check that found it runs again and passes.</p>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); void act(async () => { const x = await post<{ id: number }>(`/api/findings/${id}/retest`, { target_id: Number(aim) }); return `Retest queued as run ${x.id}.`; }); }}>
        <label>Test this version<select value={aim} onChange={(e) => setWhere(e.target.value)}>{versions.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label><button className="btn primary" disabled={busy || !aim}>Run retest</button></form>{targets.data && !aim && <p>No version of this target is approved, so nothing can be tested.</p>}</Panel>}
    <div className="cols"><div>
      <Repair f={f} reload={reload} />
      <Panel title="Why it matters" side={may("reviewer") && <button className="btn small" onClick={() => { setNote(""); setRate({ severity: f.severity, due: "", reason: "" }); }}>Change severity or due date</button>}><p>{f.severity_reason || "The tool gave no reason."}</p></Panel>
      <Panel title="Evidence" side="Raw tool output, shown as text">{f.sources.map((s, i) => <details key={s.result_id} open={i === 0}><summary>{s.tool} <span className="mono dim">{s.rule}</span></summary><Fields value={s.detail} /><p className="btns"><a href={`#/run/${s.run_id}`}>Run {s.run_id}</a><Out href={`/api/evidence/${s.evidence_id}`}>Open raw evidence</Out></p></details>)}</Panel></div>
      <aside><Panel title="Details"><dl>
        <dt>Owner</dt><dd>{f.owner}</dd><dt>Due</dt><dd>{day(f.due_at)}</dd><dt>Found by</dt><dd>{f.tools.join(", ")}</dd><dt>First seen</dt><dd>{when(f.created_at)}</dd><dt>Last seen</dt><dd>{when(f.last_seen_at)}</dd>
        {f.retest_run_id && <><dt>Proof of repair</dt><dd><a href={`#/run/${f.retest_run_id}`}>Run {f.retest_run_id}</a></dd></>}
        {r.cve && <><dt>CVE</dt><dd>{r.cve}</dd><dt>CVSS</dt><dd>{r.cvss != null ? `${r.cvss} (${r.cvss_source})` : "Not published"}</dd><dt>EPSS</dt><dd>{r.epss != null ? `${(r.epss * 100).toFixed(1)}% on ${r.epss_date}` : "Not published"}</dd><dt>CISA KEV</dt><dd>{r.kev ? `Listed ${r.kev_added}` : "Not listed"}</dd><dt>Fixed in</dt><dd>{r.fixed_in || "No fix published"}</dd></>}
        {!!r.cwe?.length && <><dt>CWE</dt><dd>{r.cwe.join(", ")}</dd></>}{r.owasp && <><dt>OWASP LLM</dt><dd>{r.owasp}</dd></>}{r.atlas && <><dt>MITRE ATLAS</dt><dd>{r.atlas}</dd></>}</dl></Panel>
        <Tickets id={id} />
        <Panel title="History"><ol className="history">{f.events.map((e) => <li key={e.id}><strong>{e.from_status === e.to_status ? e.note || e.to_status : `${e.from_status} to ${e.to_status}`}</strong>{e.from_status !== e.to_status && e.note && <p>{e.note}</p>}<small>{e.actor}, {when(e.at)}{e.run_id && <>, <a href={`#/run/${e.run_id}`}>run {e.run_id}</a></>}</small></li>)}</ol></Panel></aside></div>
    {open && <Modal title={VERB[open] ?? open} onClose={() => setOpen(null)}><form onSubmit={(e) => { e.preventDefault(); void move(open, form); }}>
      {open === "Assigned" && field("owner", "Owner")}{open === "Risk accepted" && <>{field("risk_owner", "Who accepts this risk")}{field("expires", "Expires on", "date")}</>}
      {open === "Closed" && <p>No passing retest exists, so this is recorded as not an issue, not as fixed.</p>}
      <label>{open === "Assigned" ? "Note (optional)" : "Reason"}<textarea required={open !== "Assigned"} maxLength={2000} rows={3} value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} /></label>
      {note && <p role="alert" className="late">{note}</p>}<div className="buttons"><button type="button" className="btn" onClick={() => setOpen(null)}>Cancel</button><button className="btn primary" disabled={busy}>{VERB[open]}</button></div></form></Modal>}
    {rate && <Modal title="Change severity or due date" onClose={() => setRate(null)}><form onSubmit={(e) => { e.preventDefault(); void act(async () => { await post(`/api/findings/${id}/rate`, { severity: rate.severity, reason: rate.reason, due: rate.due ? new Date(`${rate.due}T23:59:59`).toISOString() : null }); return "The severity and due date were saved."; }); }}><p>Tools leave the severity of this finding alone afterwards. The change stays in its history.</p>
      <label>Severity<select value={rate.severity} onChange={(e) => setRate({ ...rate, severity: e.target.value as Severity })}>{["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{cap(s)}</option>)}</select></label><label>Due on (empty: the usual time for this severity)<input type="date" value={rate.due} onChange={(e) => setRate({ ...rate, due: e.target.value })} /></label>
      <label>Reason<textarea required minLength={3} maxLength={2000} rows={3} value={rate.reason} onChange={(e) => setRate({ ...rate, reason: e.target.value })} /></label>{note && <p role="alert" className="late">{note}</p>}<div className="buttons"><button type="button" className="btn" onClick={() => setRate(null)}>Cancel</button><button className="btn primary" disabled={busy}>Save</button></div></form></Modal>}
  </>;
}
