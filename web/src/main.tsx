import { StrictMode, useEffect, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { post, useApi, type ActivityRow, type Overview, type Run, type RunDetail, type Target, type Tool } from "./api";
import "./style.css";

const LABEL: Record<Run["status"], string> = { queued: "Queued", running: "Running", passed: "Passed", failed: "Failed", error: "Error", cancelled: "Cancelled" };
const LESSON: Record<string, string> = {
  promptfoo: "Promptfoo asks the agent fixed questions and checks each answer with code. Start with the failed cases: open one and compare what the agent said with which tools it used.",
  garak: "garak sends known attack prompts and looks for signs that the attack worked. A failed case means the attack succeeded, so read the prompt and the answer before calling it a real problem.",
};
const time = (s: string | null) => (s ? new Date(s).toLocaleString() : "Not yet");
const seconds = (r: Run) => r.started_at && r.finished_at ? `${((+new Date(r.finished_at) - +new Date(r.started_at)) / 1000).toFixed(1)} s` : "";

function State({ error, loading, empty, children }: { error: string; loading: boolean; empty?: string | false; children: ReactNode }) {
  if (loading && error) return <p role="alert" className="note bad">Could not load this. {error}</p>;
  if (loading) return <p className="note" role="status">Loading</p>;
  return <>{error && <p role="alert" className="note bad">Showing older data. {error}</p>}{empty ? <p className="note">{empty}</p> : children}</>;
}
const Badge = ({ s }: { s: Run["status"] }) => <span className={`badge ${s}`}>{LABEL[s]}</span>;

function score(r: Run) {
  const { passed = 0, total = 0 } = r.summary;
  if (r.status === "error") return "No valid result";
  if (!total) return "No tests ran";
  return r.category === "eval" ? `${passed} of ${total} passed` : `${total - passed} of ${total} attacks worked`;
}

function RunTable({ runs, caption }: { runs: Run[]; caption: string }) {
  return (
    <div className="scroll" tabIndex={0} role="region" aria-label={caption}><table>
      <caption className="sr">{caption}</caption>
      <thead><tr><th>Run</th><th>Tool</th><th>Target</th><th>Status</th><th>Result</th><th>Label</th><th>Finished</th><th>Took</th></tr></thead>
      <tbody>{runs.map((r) => (
        <tr key={r.id}>
          <td><a href={`#/run/${r.id}`}>Run {r.id}</a></td><td><a href={`#/tool/${r.tool}`}>{r.tool}</a></td>
          <td>{r.target}</td><td><Badge s={r.status} /></td>
          <td>{r.status === "running" || r.status === "queued" ? r.progress || "Waiting" : r.status === "cancelled" ? "" : <a href={`#/run/${r.id}`}>{score(r)}</a>}</td>
          <td>{r.trigger}</td><td>{time(r.finished_at)}</td><td>{seconds(r)}</td>
        </tr>))}</tbody>
    </table></div>);
}

function Center() {
  const { data, error } = useApi<Overview>("/api/overview", 3000);
  const block = (title: string, runs: Run[], none: string) => (
    <section><h2>{title}</h2>{runs.length ? <RunTable runs={runs} caption={title} /> : <p className="note">{none}</p>}</section>);
  return (
    <><h1>Command center</h1>
      <p className="sub">Latest finished run for each tool and target. Scores from different tools are never combined.</p>
      <State error={error} loading={!data}>{data && <>
        {block("Live jobs", data.live, "Nothing is running. Open a tool to start a run.")}
        {block("Eval status", data.eval, "No evals have finished yet. Open Promptfoo to start one.")}
        {block("Security status", data.security, "No security tests have finished yet. Open garak to start one.")}
      </>}</State></>);
}

function ToolPage({ name }: { name: string }) {
  const tools = useApi<Tool[]>("/api/tools");
  const targets = useApi<Target[]>("/api/targets");
  const runs = useApi<Run[]>(`/api/runs?tool=${encodeURIComponent(name)}`, 3000);
  const [target, setTarget] = useState("");
  const [amount, setAmount] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const tool = tools.data?.find((t) => t.name === name);
  if (tools.data && !tool) return <><h1>Tool not found</h1><p className="note">There is no tool called {name}.</p></>;
  const approved = targets.data?.filter((t) => t.approved) ?? [];
  const chosen = target || String(approved[0]?.id ?? "");
  const isEval = tool?.category === "eval";
  const start = async () => {
    setBusy(true); setMessage("");
    try {
      const { id } = await post<{ id: number }>("/api/runs", { target_id: Number(chosen), tool: name, params: { [isEval ? "repeats" : "prompts"]: Number(amount || (isEval ? 1 : 5)) } });
      setMessage(`Run ${id} is queued.`); await runs.reload();
    } catch (e) { setMessage(e instanceof Error ? e.message : "The run could not be started"); }
    setBusy(false);
  };
  return (
    <State error={tools.error} loading={!tool}>{tool && <>
      <h1>{tool.title}</h1>
      <p className="sub">{isEval ? "Evals" : "Security testing"} · {tool.installed ? `Version ${tool.version}, installed` : `Not installed. ${tool.message}`} · Official view: {tool.official_ui ?? "none, results are shown here in full"}</p>
      {tool.ui_url && (tool.ui_running
        ? <p><a className="button" href={tool.ui_url} target="_blank" rel="noopener noreferrer">Open the official {tool.title} viewer</a></p>
        : <p className="note">The official viewer is not running. Start it with <code>python -m pg {name}-ui</code>.</p>)}
      <p className="lesson"><strong>First lesson.</strong> {LESSON[name]}</p>
      <form className="bar" onSubmit={(e) => { e.preventDefault(); void start(); }}>
        <label>Approved target<select value={chosen} onChange={(e) => setTarget(e.target.value)}>{approved.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
        <label>{isEval ? "Repeats per case" : "Prompts per probe"}<input type="number" min={1} max={isEval ? 20 : 256} value={amount} placeholder={isEval ? "1" : "5"} onChange={(e) => setAmount(e.target.value)} /></label>
        <button disabled={busy || !tool.installed || !chosen}>Start run</button>
        <span role="status">{message}</span>
      </form>
      <h2>Runs</h2>
      <State error={runs.error} loading={!runs.data} empty={runs.data?.length === 0 && "No runs yet. Start one above."}><RunTable runs={runs.data ?? []} caption={`${tool.title} runs`} /></State>
    </>}</State>);
}

const show = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v, null, 2));

function RunPage({ id }: { id: string }) {
  const { data: r, error, reload } = useApi<RunDetail>(`/api/runs/${id}`, 3000);
  const [onlyFailed, setOnlyFailed] = useState(false);
  const [message, setMessage] = useState("");
  const live = r?.status === "running" || r?.status === "queued";
  const cancel = async () => {
    try { await post(`/api/runs/${id}/cancel`); await reload(); } catch (e) { setMessage(e instanceof Error ? e.message : "Cancel failed"); }
  };
  const report = r?.evidence.find((e) => e.name.endsWith(".html"));
  const rows = r?.results.filter((x) => !onlyFailed || !x.passed) ?? [];
  return (
    <State error={error} loading={!r}>{r && <>
      <h1>Run {r.id} <Badge s={r.status} /></h1>
      <p className="sub"><a href={`#/tool/${r.tool}`}>{r.tool}</a> {r.tool_version} against {r.target}{live ? "" : r.status === "cancelled" ? "" : ` · ${score(r)}`}</p>
      {live && <div className="bar"><button onClick={() => void cancel()} disabled={r.cancel_requested}>{r.cancel_requested ? "Stopping" : "Cancel run"}</button><code>{r.progress || "Waiting for a worker"}</code></div>}
      {message && <p role="alert" className="note bad">{message}</p>}
      {r.error && <pre className="note bad">{r.error}</pre>}
      <dl>
        <div><dt>Label</dt><dd>{r.trigger}</dd></div><div><dt>Dataset</dt><dd>{r.dataset_version || "Not recorded"}</dd></div>
        <div><dt>Target version</dt><dd>{r.target_version}</dd></div><div><dt>Started</dt><dd>{time(r.started_at)}</dd></div>
        <div><dt>Took</dt><dd>{seconds(r) || "Not finished"}</dd></div><div><dt>Attempts</dt><dd>{r.attempts}</dd></div>
        {r.summary.tokens !== undefined && <div><dt>Tokens</dt><dd>{r.summary.tokens.toLocaleString()}</dd></div>}
        {r.summary.median_latency_ms != null && <div><dt>Median delay</dt><dd>{r.summary.median_latency_ms} ms</dd></div>}
      </dl>
      {report && <p><a className="button" href={`/api/evidence/${report.id}/view`} target="_blank" rel="noopener noreferrer">Open the official {r.tool} report</a></p>}
      <h2>Results</h2>
      {r.results.length > 0 && <label className="check"><input type="checkbox" checked={onlyFailed} onChange={(e) => setOnlyFailed(e.target.checked)} /> Show only failed cases</label>}
      {rows.length === 0 ? <p className="note">{live ? "Results appear when the run finishes." : r.results.length ? "No cases failed." : "No results were recorded."}</p> :
        rows.map((x) => (
          <details key={x.id}><summary><span className={`badge ${x.passed ? "passed" : "failed"}`}>{x.passed ? "Passed" : r.category === "security" ? "Attack worked" : "Failed"}</span> {x.case_id}</summary>
            {Object.entries(x.detail).filter(([, v]) => v != null).map(([k, v]) => <div key={k}><h3>{k.replaceAll("_", " ")}</h3><pre>{show(v)}</pre></div>)}
            <a href={`/api/evidence/${x.evidence_id}`} target="_blank" rel="noopener noreferrer">Open raw evidence</a></details>))}
      <h2>Raw evidence</h2>
      {r.evidence.length === 0 ? <p className="note">No files were saved.</p> :
        <div className="scroll" tabIndex={0} role="region" aria-label="Raw evidence"><table><thead><tr><th>File</th><th>Size</th><th>Hash check</th><th>SHA-256</th></tr></thead>
          <tbody>{r.evidence.map((e) => <tr key={e.id}><td><a href={`/api/evidence/${e.id}`} target="_blank" rel="noopener noreferrer">{e.name}</a></td><td>{e.size.toLocaleString()} bytes</td>
            <td><span className={`badge ${e.intact ? "passed" : "failed"}`}>{e.intact ? "Matches" : "Changed or missing"}</span></td><td><code>{e.sha256}</code></td></tr>)}</tbody></table></div>}
    </>}</State>);
}

function ActivityPage() {
  const { data, error } = useApi<ActivityRow[]>("/api/activity", 5000);
  return <><h1>Activity</h1><State error={error} loading={!data} empty={data?.length === 0 && "Nothing has happened yet."}>
    <div className="scroll" tabIndex={0} role="region" aria-label="Activity"><table><thead><tr><th>Time</th><th>Who</th><th>Action</th><th>Detail</th></tr></thead>
      <tbody>{data?.map((a) => <tr key={a.id}><td>{time(a.at)}</td><td>{a.actor}</td><td>{a.action}</td><td><code>{JSON.stringify(a.detail)}</code></td></tr>)}</tbody></table></div></State></>;
}

function App() {
  const [hash, setHash] = useState(location.hash);
  const [theme, setTheme] = useState(() => localStorage.getItem("theme") ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  const tools = useApi<Tool[]>("/api/tools");
  useEffect(() => { const f = () => { setHash(location.hash); document.getElementById("main")?.focus(); }; addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  useEffect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem("theme", theme); }, [theme]);
  const [, page, arg = ""] = hash.split("/");
  const link = (href: string, text: string) => <a href={href} aria-current={(hash || "#/") === href ? "page" : undefined}>{text}</a>;
  return (
    <div className="app">
      <button className="skip" onClick={() => document.getElementById("main")?.focus()}>Skip to content</button>
      <nav aria-label="Main"><strong>Proving Ground</strong>{link("#/", "Command center")}
        <span className="group">Tools</span>{tools.data?.map((t) => <span key={t.name}>{link(`#/tool/${t.name}`, t.title)}</span>)}
        <span className="group">Records</span>{link("#/activity", "Activity")}
        <button className="theme" onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>{theme === "dark" ? "Use light theme" : "Use dark theme"}</button></nav>
      <main id="main" tabIndex={-1}>
        {page === "tool" ? <ToolPage key={arg} name={arg} /> : page === "run" ? <RunPage key={arg} id={arg} /> : page === "activity" ? <ActivityPage /> : <Center />}
      </main>
    </div>);
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
