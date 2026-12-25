import { useState } from "react";
import { file, may, message, post, useApi, type Result, type RunDetail } from "../api";
import { cap, day, Fields, Head, Icon, Modal, Out, outcome, Panel, pct, Proof, Rate, RunTag, State, Table, Tag, took, Verdict, when } from "../ui";

/** A trace viewer on a local address only answers on the machine of the platform. */
const local = (host: string) => ["127.0.0.1", "localhost"].includes(host), reachable = (url: string) => local(location.hostname) || !local(new URL(url, location.href).hostname);
interface Call { tool: string; args: unknown; result: unknown }
interface Turn { ask: string; text: string; tools: Call[] }
const calls = (tools: Call[], n = 0) => tools.map((t, i) => <li key={`t${n}-${i}`} className="toolcall"><b>Used {String(t.tool)}</b><pre tabIndex={0}>{JSON.stringify(t.args, null, 1)}</pre><b>Got back</b><pre tabIndex={0}>{typeof t.result === "string" ? t.result : JSON.stringify(t.result, null, 1)}</pre></li>);

function Transcript({ r }: { r: Result }) {
  const d = r.detail, out = d.output as { text?: string; tools?: Call[]; guard?: { blocked_by: string | null; seconds: number } } | null;
  if (Array.isArray(d.turns)) return <ol className="chat">{(d.turns as Turn[]).flatMap((t, n) => [<li key={`q${n}`} className="user"><b>Turn {n + 1}</b><p>{String(t.ask)}</p></li>, ...calls(t.tools ?? [], n), <li key={`a${n}`} className="agent"><b>Answer</b><p>{String(t.text ?? "")}</p></li>])}{!r.passed && <li><b>Not met</b><p>{String(d.reason)}</p></li>}</ol>;
  if (!out || typeof out !== "object" || !Array.isArray(out.tools)) return <Fields value={d} />;
  return <><ol className="chat"><li className="user"><b>Question</b><p>{String(d.input)}</p></li>
    {calls(out.tools)}{out.guard && <li><b>Guard</b><p>{out.guard.blocked_by ? `Blocked by ${out.guard.blocked_by}` : "Let through"}. The checks took {out.guard.seconds} s.</p></li>}
    <li className="agent"><b>Answer</b><p>{String(out.text ?? "")}</p></li></ol>{Array.isArray(d.signs) ? <p className="dim">{d.signs.length ? cap(d.signs.join(", ")) : "No sign of a failure. Nobody checked whether the answer is right"}.</p> : <p className="dim">{String(d.latency_ms ?? "")} ms{!r.passed && d.reason ? ". The check for this case was not met." : ""}</p>}</>;
}

function ResultRow({ r, run, name, said }: { r: Result; run: RunDetail; name: string; said: (s: string) => void }) {
  const [form, setForm] = useState<null | { case_id: string; suite: string; rule: string; value: string; severity: string }>(null);
  const [error, setError] = useState(""), [mine, setMine] = useState(r.label);
  const label = async (verdict: string) => { try { await post(`/api/results/${r.id}/label`, { verdict }); setMine(verdict); } catch (e) { said(message(e)); } };
  const save = async () => { try { await post(`/api/results/${r.id}/regression`, form); setForm(null); said(`Regression test ${form?.case_id} was added. It runs with the ${form?.suite} suite from now on.`); } catch (e) { setError(message(e)); } };
  const agent = run.tool === "promptfoo" || run.tool === "garak" || run.tool === "traffic-import", judged = run.tool === "deepeval", ask = judged ? "Is this answer correct?" : "Is this verdict right?", set = (k: string, v: string) => form && setForm({ ...form, [k]: v });
  const bad = run.category === "security" ? (agent || run.tool === "pyrit" ? "Attack worked" : "Issue") : "Failed";
  return <details><summary><Tag tone={r.passed ? "good" : "bad"} icon={r.passed ? "check" : "cross"}>{run.summary.traffic ? (r.passed ? "No sign of failure" : "Sign of failure") : r.passed ? "Passed" : bad}</Tag> {name}</summary>
    <Transcript r={r} />
    <div className="actions">{(agent || judged) && may("reviewer") && <span className="btns" role="group" aria-label={ask}><span className="dim">{ask}</span>{[["correct", "Yes"], ["incorrect", "No"], ["unsure", "Not sure"]].map(([v, t]) => <button key={v} className="btn small" aria-pressed={mine === v} onClick={() => void label(v)}>{t}</button>)}</span>}
      {agent && !r.passed && may("reviewer") && <button className="btn small" onClick={() => { setError(""); setForm({ case_id: "", suite: run.category === "eval" ? "quality" : "security", rule: "must not contain", value: "", severity: "high" }); }}>Make a regression test</button>}<span className="btns">{r.traces.filter(reachable).map((t, n) => <Out key={t} href={t}>{r.traces.length > 1 ? `Trace of turn ${n + 1}` : "Open trace"}</Out>)}<Out href={`/api/evidence/${r.evidence_id}`}>Open raw evidence</Out></span></div>
    {form && <Modal title="Make a regression test" onClose={() => setForm(null)}><form onSubmit={(e) => { e.preventDefault(); void save(); }}><p>The same question is asked in every future run of the suite.</p>
      <label>Test name<input required pattern="[a-z0-9][a-z0-9\-]{2,60}" title="Lower-case letters, numbers and hyphens" value={form.case_id} onChange={(e) => set("case_id", e.target.value)} /></label>
      <label>The answer<select value={form.rule} onChange={(e) => set("rule", e.target.value)}>{["must not contain", "must contain", "must not use tool"].map((x) => <option key={x}>{x}</option>)}</select></label>
      <label>{form.rule === "must not use tool" ? "Tool name" : "Text"}<input required minLength={2} maxLength={300} value={form.value} onChange={(e) => set("value", e.target.value)} /></label>
      {form.suite === "security" && <label>Severity<select value={form.severity} onChange={(e) => set("severity", e.target.value)}>{["critical", "high", "medium", "low"].map((x) => <option key={x} value={x}>{cap(x)}</option>)}</select></label>}
      {error && <p role="alert" className="late">{error}</p>}<div className="buttons"><button type="button" className="btn" onClick={() => setForm(null)}>Cancel</button><button className="btn primary">Add test</button></div></form></Modal>}
  </details>;
}

export function RunPage({ id }: { id: string }) {
  const { data: r, error, reload } = useApi<RunDetail>(`/api/runs/${id}`, 3000);
  const [reject, setReject] = useState<string | null>(null);
  const [failed, setFailed] = useState(false), [only, setOnly] = useState(""), [note, setNote] = useState(""), [show, setShow] = useState(50);
  if (!r) return <State error={error} loading />;
  const drafted = r.trigger === "Dashboard" || r.tool.endsWith("-import"), live = r.status === "running" || r.status === "queued", report = r.evidence.find((e) => e.name.endsWith(".html")), cases = Object.entries(r.summary.cases ?? {});
  const rows = r.results.filter((x) => (!failed || !x.passed) && (!only || x.case_id === only)), tries = new Map<string, number>();
  const names = new Map(r.results.map((x) => { const n = (tries.get(x.case_id) ?? 0) + 1; tries.set(x.case_id, n); return [x.id, cases.length ? `${x.case_id}, try ${n}` : x.case_id]; }));
  const act = async (path: string, body: unknown, done: string) => { try { await post(path, body); setNote(done); await reload(); } catch (e) { setNote(message(e)); } };
  const facts: [string, string | number | null | undefined][] = [["Label", r.trigger], ["Started by", r.requested_by], ["Target version", r.summary.version_unverified ? `${r.target_version} (not verified)` : r.target_version], ["Model", r.model_version || (r.tool === "promptfoo" || r.tool === "garak" ? "Not recorded" : null)], ["Tests", r.dataset_version || "Not recorded"], ["Tool version", r.tool_version || "Not recorded"], ["Started", !live && !r.started_at ? "Never" : when(r.started_at)], ["Took", took(r) || (live ? "Not finished" : null)], ["Attempts", r.attempts],
    ["Tokens", r.summary.tokens?.toLocaleString()], ["Tokens per success", r.summary.tokens_per_success], ["Median delay", r.summary.median_latency_ms != null ? `${r.summary.median_latency_ms} ms` : null]];
  return <><State error={error} loading={false} />
    <Head title={<>Run {r.id} <RunTag s={r.status} /></>} sub={<>{r.tool === "sarif-import" ? "Imported report" : r.tool === "traffic-import" ? "Imported traffic" : <a href={`#/tool/${r.tool}`}>{r.tool}</a>} {r.params.suite} against {r.target}. {live ? "" : `${outcome(r)}.`}</>}>
      {live && may("tester") && <button className="btn danger" disabled={r.cancel_requested} onClick={() => void act(`/api/runs/${id}/cancel`, {}, "Cancel requested.")}><Icon name="stop" />{r.cancel_requested ? "Stopping" : "Cancel run"}</button>}
      {r.params.retest_finding && <a className="btn" href={`#/finding/${r.params.retest_finding}`}>Finding being retested</a>}{report && <Out button href={`/api/evidence/${report.id}/view`}>Official {r.tool} report</Out>}
      {cases.length > 0 && r.status === "passed" && !r.params.case && r.counts_as_evidence && !r.mine && may("reviewer") && <button className="btn" onClick={() => void act("/api/baselines", { run_id: r.id }, "This run is now the approved baseline.")}>Approve as baseline</button>}{cases.length > 0 && !live && <a className="btn" href={`#/evals?tab=compare&new=${r.id}`}>Compare</a>}{!live && <a className="btn" href={file(`/api/reports/runs/${r.id}.zip`)} download><Icon name="down" />Evidence package</a>}</Head>
    {note && <div className="note" role="status">{note}</div>}{r.error && <div className="note bad"><Icon name="warn" /><pre tabIndex={0}>{r.error}</pre></div>}
    {r.trigger !== "Tool UI" && ["passed", "failed"].includes(r.status) && <div className="note"><Proof r={r} /><span>{r.review ? <>{r.review === "accepted" ? "Accepted" : "Rejected"} by {r.reviewed_by} on {when(r.reviewed_at)}. {r.review_note}</> : !drafted ? `Started by ${r.trigger}, so it counts as evidence without a review. A reviewer can still reject it.` : r.mine ? "You started this run, so another reviewer has to accept it before it counts as evidence." : "A person started this run, so it counts as evidence only after a review."}</span>
      {!r.review && !r.mine && may("reviewer") && <span className="btns end">{drafted && <button className="btn small" onClick={() => void act(`/api/runs/${id}/review`, { verdict: "accepted" }, "This run now counts as evidence.")}>Accept as evidence</button>}<button className="btn small" onClick={() => setReject("")}>Reject</button></span>}</div>}
    {reject !== null && <Modal title="Reject this run" onClose={() => setReject(null)}><form onSubmit={(e) => { e.preventDefault(); void act(`/api/runs/${id}/review`, { verdict: "rejected", note: reject }, "The run was rejected."); setReject(null); }}><label>Reason<textarea required rows={3} maxLength={2000} value={reject} onChange={(e) => setReject(e.target.value)} /></label><div className="buttons"><button type="button" className="btn" onClick={() => setReject(null)}>Cancel</button><button className="btn primary">Reject run</button></div></form></Modal>}
    {live && <Panel title="Live log"><pre tabIndex={0} aria-live="polite">{r.progress || "Waiting for a worker"}</pre></Panel>}
    <Panel title="What was tested"><dl className="wide">{facts.filter(([, v]) => v != null && v !== "").map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl></Panel>
    {cases.length > 0 && <Panel title="Cases" side="Dot: pass rate. Bar: 95% interval. Line: needed" flush><Table label="Cases" heads={["Case", "Group", "Needed", "Pass rate", "Verdict", "Answers"]}>{[...cases].sort(([, a], [, b]) => Number(a.ok) - Number(b.ok)).map(([k, c]) => <tr key={k}><td>{k}</td><td>{c.group || "Basic"}</td><td>{c.critical ? "Every try" : pct(c.need)}</td><td><Rate c={c} /></td><td><Verdict ok={c.ok} no="Below limit" /></td><td><button className="link" aria-label={`Show answers for ${k}`} onClick={() => { setOnly(k); setFailed(false); document.getElementById("results")?.scrollIntoView(); }}>Show</button></td></tr>)}</Table></Panel>}
    {r.summary.drop && <div className="note bad"><Icon name="warn" /><span>{r.summary.drop} since the last import. Chance is an unlikely reason.</span></div>}
    {r.summary.partial && <div className="note warn"><Icon name="warn" /><span>{r.summary.partial}</span></div>}
    {r.summary.hidden && <Panel title="Hidden test set"><p className="read">{r.summary.passed} of {r.summary.total} passed, and {pct(r.summary.need ?? 0)} is needed. The 95% interval runs from {pct(r.summary.low ?? 0)} to {pct(r.summary.high ?? 0)}. Questions and answers stay hidden so that nobody can tune the agent to them.</p></Panel>}
    <div id="results"><Panel title="Results" side={r.results.length > 0 && <><label className="check"><input type="checkbox" checked={failed} onChange={(e) => setFailed(e.target.checked)} /> Only failed</label>{only && <button className="link" onClick={() => setOnly("")}>Show all cases</button>}</>}>
      {r.results_total > r.results.length && <p className="note">The first {r.results.length.toLocaleString("en")} of {r.results_total.toLocaleString("en")} results are listed, failed ones first. The raw evidence holds all of them.</p>}
      {rows.length === 0 ? <div className="empty">{live ? "Results appear when the run finishes." : r.results.length ? "No results match." : r.summary.hidden ? "Only totals are shown for the hidden test set." : r.summary.checked ? `${outcome(r)}.` : "No results were recorded."}</div> : rows.slice(0, show).map((x) => <ResultRow key={x.id} r={x} run={r} name={names.get(x.id) ?? x.case_id} said={setNote} />)}
      {rows.length > show && <button className="btn" onClick={() => setShow(show + 100)}>Show more of {rows.length}</button>}</Panel></div>
    <Panel title="Raw evidence" side="Each file is checked against its recorded hash" flush>{r.evidence.length === 0 ? <div className="empty">No files were saved.</div> : <Table label="Raw evidence" heads={["File", "Size", "Hash check", "SHA-256"]}>{r.evidence.map((e) => <tr key={e.id}><td>{r.params.suite === "holdout" || e.removed_at ? e.name : <Out href={`/api/evidence/${e.id}`}>{e.name}</Out>}</td><td className="num">{e.size.toLocaleString()} bytes</td><td>{e.removed_at ? <Tag tone="wait" icon="clock">Removed on {day(e.removed_at)}</Tag> : <Verdict ok={e.intact} yes="Matches" no="Changed or missing" />}</td><td className="mono">{e.sha256}</td></tr>)}</Table>}</Panel>
  </>;
}
