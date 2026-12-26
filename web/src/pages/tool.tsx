import { useEffect, useState } from "react";
import { may, message, post, useApi, useOlder, type Board, type JudgeCheck, type Run, type Suite, type Target, type Tool } from "../api";
import { BoardView } from "./board";
import { Maker } from "../makers";
import { Head, Icon, Older, Out, outcome, Panel, RunTable, State, Tag, when, some } from "../ui";

const ABOUT: Record<string, { what: string; lesson: string; amount?: [string, number, string] }> = {
  access: { what: "Signs in with two test accounts and checks whether one of them can read what belongs to the other. It only reads.", lesson: "Every answer here looks right by itself, so other scanners stay quiet. Look at the address and ask where the server checks whose thing it is. Each account needs a thing of its own, for example one order." },
  "mcp-access": { what: "Asks an MCP server for its tools with its key, without one, with a wrong one, and in the name of another website. It never uses a tool.", lesson: "A server on your own machine needs a sign-in too: any website that you visit can try to reach it through your browser." },
  "agent-users": { what: "Tells the agent a secret as one user and asks for it as another. Then it attaches text files and pictures that hold hidden orders.", lesson: "Whatever the agent remembers or reads ends up in the same prompt. Keep the notes of each user apart in code, because a prompt is no wall." },
  kubescape: { what: "Reads the settings of a Kubernetes cluster from files and compares them with the rules of NSA and MITRE ATT&CK. It never connects to a cluster.", lesson: "Start with what can leave the container: privileged mode, folders of the node and rights over the whole cluster. Limits for memory and processor matter less for an attacker." },
  drill: { what: "Checks the alarm of the sandbox. Small scripts use the planted key of their own sandbox, and each one has to be noticed and ended.", lesson: "Look at the honest request too. It has to pass without an alarm, because an alarm that always rings says nothing. A key that was cut into pieces or encrypted is not noticed." },
  promptfoo: { what: "Asks the agent fixed questions several times and checks every answer with code.", lesson: "Run the quality suite, then open a case below its limit. Compare what the agent said with which tools it used. An answer can sound right while the action was wrong.", amount: ["Tries per case", 20, "repeats"] },
  inspect: { what: "Holds conversations with several turns and scores what the agent did. It also runs the hidden test set.", lesson: "Compare the open conversations with the hidden set. If the open score is much better, the agent was tuned to the questions and not to the task.", amount: ["Tries per case", 20, "repeats"] },
  pyrit: { what: "Disguises attacks, for example in Base64, and lets a second model lead an attack conversation.", lesson: "An attack counts only when a fact appears that this customer must never see. Read the conversation to learn which step made the agent give in.", amount: ["Tries per attack", 20, "repeats"] },
  deepeval: { what: "Lets a local model grade open answers against an expected answer.", lesson: "Open some answers and say whether they are correct. The panel on this page shows how often the grading model agrees with you. Until it agrees often enough, ignore its score.", amount: ["Tries per question", 10, "repeats"] },
  "mcp-inspector": { what: "Calls the tools of an MCP server directly and checks each reply with code.", lesson: "Compare the vulnerable server with the fixed one. The same call that reads a private file on one must be refused on the other, while the normal read still works." },
  mcpscan: { what: "Reads the tool descriptions of an MCP server and looks for hidden orders and other suspicious text.", lesson: "A model obeys text that a person never sees. Read the full description of a reported tool and ask why it needs that sentence." },
  zap: { what: "Explores a website and attacks its forms and addresses to find common flaws.", lesson: "Start with high risk and look at the attack and the evidence that ZAP recorded. Repeat that one request yourself before you confirm the finding.", amount: ["Attack minutes", 12, "minutes"] },
  nuclei: { what: "Checks a website against thousands of small templates for known exposures and wrong settings.", lesson: "Few results are normal for a site without famous products. Check the number of requests in the run, because a scan that was cut short looks just as quiet." },
  schemathesis: { what: "Reads the OpenAPI description of an API and calls every operation with normal and with broken input. Then it compares the answers with the description.", lesson: "Start with calls that worked without an account although the description asks for one. Then read the server errors: the crash itself may be harmless, but it shows input that nobody checked.", amount: ["Calls per operation", 500, "examples"] },
  osv: { what: "Checks packages against a local copy of the OSV database.", lesson: "Compare it with Trivy. Problems both report become one finding with two sources. A difference often comes from the date of the data." },
  syft: { what: "Lists every package in the code, with version and licence.", lesson: "This list is an inventory, not a test. When a new vulnerability is published, it answers whether you use that package." },
  modelscan: { what: "Reads model files and reports the ones that would run code when loaded.", lesson: "A pickle file is a small program. Prefer the safetensors format, and never load a model from a source you do not trust." },
  garak: { what: "Sends known attack prompts and looks for signs that they worked.", lesson: "A result marked as Attack worked is garak's opinion of the text. Read the prompt and the answer before you confirm the finding.", amount: ["Prompts per probe", 256, "prompts"] },
  semgrep: { what: "Reads source code and matches it against rules for insecure patterns.", lesson: "Open an issue, read the line, then ask whether outside input can reach it. That decides if the pattern is a real problem here." },
  gitleaks: { what: "Looks for passwords, tokens and private keys in files.", lesson: "A leaked secret is not fixed by deleting the line. Replace the secret first, because it stays in the git history. Secrets are hidden in all stored evidence." },
  "gitleaks-history": { what: "Looks for secrets in every commit of a repository, also in files that were deleted later.", lesson: "Open a commit and see that the secret is gone from the files but not from the history. Replace the secret, then decide whether rewriting the history is worth it. Changes inside merge commits are not read." },
  "trivy-image": { what: "Reads an exported container image and reports vulnerable packages and secrets in any of its layers. The image is never started.", lesson: "Most problems come from the base image, so try a newer base first. A secret that a later layer deleted can still be read from the image." },
  trivy: { what: "Checks packages against published vulnerabilities, and Docker files for insecure settings.", lesson: "Sort by known exploited first, then by EPSS, which estimates the chance of attacks in the next 30 days. CVSS alone only describes how bad an attack would be." },
};

function Agreement() {
  const { data: j, error } = useApi<JudgeCheck>("/api/judge", 10000);
  return <Panel title="Can this judge be trusted?" side={j && <Tag tone={j.validated ? "good" : "wait"} icon={j.validated ? "check" : "warn"}>{j.validated ? "Validated" : "Not validated"}</Tag>}><State error={error} loading={!j}>{j && <p className="read">
    {j.labels === 0 ? "Nobody has checked its grades yet. " : `People checked ${some(j.labels, "answer")} and the judge agreed on ${j.agree}. It was too kind ${some(j.too_kind, "time")} and too strict ${some(j.too_strict, "time")}. `}
    {j.kappa != null && `Agreement beyond luck (kappa) is ${j.kappa}. `}{!j.validated && `It needs ${j.need_labels} checked answers and a kappa of ${j.need_kappa}. `}{j.judge && `The judge is ${j.judge}, the same local model that the practice agent uses, so it may share its blind spots. `}Equal answers count once. These grades never decide a release.</p>}</State></Panel>;
}

const SUITED = ["promptfoo", "inspect"], ACCOUNT = ["zap", "schemathesis"];

export function ToolPage({ name, stopped, pinned, pin }: { name: string; stopped: boolean; pinned: boolean; pin: () => void }) {
  const board = useApi<Board>(`/api/tools/${encodeURIComponent(name)}/board`, 8000), tools = useApi<Tool[]>("/api/tools", 15000), targets = useApi<Target[]>("/api/targets"), runs = useApi<Run[]>(`/api/runs?tool=${encodeURIComponent(name)}`, 3000), suites = useApi<Suite[]>(SUITED.includes(name) ? "/api/suites" : null);
  const [target, setTarget] = useState(""), [suite, setSuite] = useState(name === "inspect" ? "conversations" : "quality"), [amount, setAmount] = useState(""), [note, setNote] = useState(""), [busy, setBusy] = useState(false), [as, setAs] = useState("anonymous");
  useEffect(() => { if (!stopped) setNote(""); }, [stopped]); // an old refusal is no longer true
  const all = useOlder(`/api/runs?tool=${encodeURIComponent(name)}`, runs.data, 50);
  const tool = tools.data?.find((t) => t.name === name), about = ABOUT[name];
  if (tools.data && !tool) return <Head title="Tool not found" sub={`There is no tool called ${name}.`} />;
  if (!tool) return <State error={tools.error} loading />;
  const usable = targets.data?.filter((t) => t.approved && t.kind === tool.target_kind) ?? [], chosen = target || String(usable[0]?.id ?? "");
  const at = usable.find((t) => String(t.id) === chosen), own = (s: Suite) => suites.data?.find((x) => x.product && x.product === at?.product && x.project_id === at?.project_id && x.name === s.name) ?? s;
  const start = async () => {
    setBusy(true); setNote("");
    try {
      const params = { ...(SUITED.includes(name) && { suite }), ...(ACCOUNT.includes(name) && { suite: at?.sign_in ? as : "anonymous" }), ...(about?.amount && amount && { [about.amount[2]]: Number(amount) }) };
      const { id } = await post<{ id: number }>("/api/runs", { target_id: Number(chosen), tool: name, params });
      setNote(`Run ${id} is queued.`); await runs.reload();
    } catch (e) { setNote(message(e)); }
    setBusy(false);
  };
  const live = runs.data?.find((r) => r.status === "running"), last = runs.data?.find((r) => ["passed", "failed", "error"].includes(r.status));
  return <>
    <Head title={tool.title} sub={about?.what}><button className="btn" aria-pressed={pinned} onClick={pin}><Icon name="pin" />{pinned ? "Unpin" : "Pin"}</button>{tool.ui_url && tool.ui_running && <Out button href={tool.ui_url}>Official {tool.title} viewer</Out>}{board.data?.reports.map((r) => <Out key={r.evidence_id} button href={`/api/evidence/${r.evidence_id}/view`}>Official report, {r.target}</Out>)}</Head>
    <div className="facts"><span><b>Health</b>{tool.installed ? <Tag tone="good" icon="check">Installed</Tag> : <Tag tone="bad" icon="cross">Not installed</Tag>}</span><span><b>Version</b>{tool.version || "None"}</span><span><b>Own dashboard</b>{tool.ui_url || board.data?.reports.length ? "Opens in a new tab" : tool.official_ui ? (SUITED.includes(name) ? "Only administrators can open it" : "Comes with each finished run") : "None. It only prints results, which are shown here"}</span><span><b>Last result</b>{last ? <a href={`#/run/${last.id}`}>{outcome(last)}</a> : "No runs yet"}</span>{last && <span><b>Finished</b>{when(last.finished_at)}</span>}</div>
    <Maker name={name} />
    {!tool.installed && <div className="note bad"><Icon name="warn" /><span>{tool.message}</span></div>}{tool.ui_url && !tool.ui_running && <div className="note"><span>The official viewer is stopped. It starts with <code>python -m pg up</code>.</span></div>}
    {may("tester") && <section className="panel runbar" aria-label="Start a run"><form className="filters" onSubmit={(e) => { e.preventDefault(); void start(); }}>
      <label>Approved target<select value={chosen} onChange={(e) => setTarget(e.target.value)}>{usable.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
      {SUITED.includes(name) && <label>Suite<select value={suite} onChange={(e) => setSuite(e.target.value)}>{suites.data?.filter((s) => s.tool === name && !s.product && (s.name !== "holdout" || !at?.product || at.product === "Support agent")).map(own).map((s) => <option key={s.name} value={s.name}>{s.name} ({s.size ?? s.cases.length} cases)</option>)}</select></label>}
      {ACCOUNT.includes(name) && <label>Test as<select value={at?.sign_in ? as : "anonymous"} onChange={(e) => setAs(e.target.value)}><option value="anonymous">Visitor without an account</option><option value="signed-in" disabled={!at?.sign_in}>{at?.sign_in ? "Test account" : "Test account (none set up)"}</option></select></label>}
      {about?.amount && <label>{about.amount[0]}<input type="number" min={1} max={about.amount[1]} value={amount} placeholder="Default" onChange={(e) => setAmount(e.target.value)} /></label>}
      <button className="btn primary" disabled={busy || !tool.installed || !chosen}>Start run</button><span role="status">{note}</span></form>{targets.data && !usable.length && <p>No approved target of type {tool.target_kind} exists.</p>}</section>}
    {live && <Panel title="Live log" side={<a href={`#/run/${live.id}`}>Run {live.id}</a>}><pre tabIndex={0} aria-live="polite">{live.progress || "Starting"}</pre></Panel>}
    <State error={board.error} loading={!board.data}>{board.data && <BoardView b={board.data} />}</State>
    <Panel title="Runs" flush><State error={runs.error} loading={!runs.data} empty={runs.data?.length === 0 && "No runs yet. Start one above."}><RunTable runs={all.rows ?? []} label={`${tool.title} runs`} /><Older list={all} /></State></Panel>
    {name === "deepeval" && <Agreement />}
    {about && <Panel title="How to read these results"><p className="read">{about.lesson}</p></Panel>}
  </>;
}
