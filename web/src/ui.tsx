import { useContext, useEffect, useRef, useState, type ReactNode } from "react";
import type { CaseRate, Run, Severity, Status, Trend } from "./api";
import { Mark, OpenMark } from "./marks";

const PATHS: Record<string, string> = {
  home: "M2.5 7.2 8 2.5l5.5 4.7v6.3h-4V9.8h-3v3.7h-4z", bug: "M5.5 5.5a2.5 2.5 0 0 1 5 0M4.5 6h7v3.5a3.5 3.5 0 0 1-7 0zM1.8 5l2.7 1.5M14.2 5l-2.7 1.5M1.5 9h3M14.5 9h-3M2.5 13l2.4-1.8M13.5 13l-2.4-1.8",
  flask: "M6 2h4M6.8 2v4L3 12.6c-.4.8.1 1.4.9 1.4h8.2c.8 0 1.3-.6.9-1.4L9.2 6V2M4.8 9.8h6.4", target: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM8 10.7a2.7 2.7 0 1 0 0-5.4 2.7 2.7 0 0 0 0 5.4z",
  list: "M5.5 4h8M5.5 8h8M5.5 12h8M2.5 4h.1M2.5 8h.1M2.5 12h.1", tool: "M9.8 5.9a3 3 0 0 1 3.9-3.6L11.9 4l.3 1.8 1.8.3 1.6-1.7a3 3 0 0 1-3.7 3.8L6.4 13.7a1.5 1.5 0 0 1-2.1-2.1z",
  search: "M7 12A5 5 0 1 0 7 2a5 5 0 0 0 0 10zM10.7 10.7 14 14", sun: "M8 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM8 1.2v1.6M8 13.2v1.6M1.2 8h1.6M13.2 8h1.6M3.2 3.2l1.1 1.1M11.7 11.7l1.1 1.1M3.2 12.8l1.1-1.1M11.7 4.3l1.1-1.1",
  moon: "M13.5 9.6A5.8 5.8 0 0 1 6.4 2.5a5.8 5.8 0 1 0 7.1 7.1z", pin: "M8 1.8l1.9 3.9 4.2.6-3 3 .7 4.3L8 11.6l-3.8 2 .7-4.3-3-3 4.2-.6z", check: "M3 8.5l3.2 3.2L13 5", cross: "M4 4l8 8M12 4l-8 8",
  grid: "M2 2h5v5H2zM9 2h5v5H9zM2 9h5v5H2zM9 9h5v5H9z", shield: "M8 1.8 3 3.8v4c0 3.200 2 5.300 5 6.400 3-1.100 5-3.200 5-6.400v-4z", path: "M3.500 5a1.500 1.500 0 1 0 0-3 1.500 1.500 0 0 0 0 3zM12.500 14a1.500 1.500 0 1 0 0-3 1.500 1.500 0 0 0 0 3zM5 3.500h5a2.250 2.250 0 0 1 0 4.500H6a2.250 2.250 0 0 0 0 4.500h5",
  warn: "M8 2 1.6 13.5h12.8zM8 6.5v3.2M8 11.6v.1", clock: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM8 4.8V8l2.2 1.5", stop: "M4.5 4.5h7v7h-7z", expand: "M9.5 2.5h4v4M6.5 13.5h-4v-4M13.5 2.5 9 7M2.5 13.5 7 9", out: "M9.5 2.5h4v4M13.5 2.5 7.5 8.5M11.5 9.5v4h-9v-9h4",
  same: "M3 8h10", right: "M6 3.500 10.500 8 6 12.500", window: "M2 3h12v10H2zM2 6h12M4.200 4.500h.1M6 4.500h.1", people: "M6 7.500a2.300 2.300 0 1 0 0-4.600 2.300 2.300 0 0 0 0 4.600zM1.800 13.200c0-2.300 1.900-4 4.200-4s4.200 1.700 4.200 4M10.500 7.400a2 2 0 1 0-.6-3.900M11.800 9.400c1.500.4 2.500 1.800 2.500 3.500", person: "M8 7.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5zM3.200 13.800c0-2.600 2.100-4.300 4.800-4.300s4.800 1.700 4.800 4.300", plug: "M5.500 2v3M10.500 2v3M3.800 5h8.400v2.500a4.200 4.200 0 0 1-8.400 0zM8 11.700V14",
  file: "M4 1.800h5l3 3v9.400H4zM9 1.800v3h3", up: "M8 13V3.5M4 7.2 8 3.3l4 3.9", down: "M8 3v9.5M4 8.8l4 3.9 4-3.9",
};
export const Icon = ({ name }: { name: string }) => (
  <svg className="icon" viewBox="0 0 16 16" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"><path d={PATHS[name]} /></svg>);

const RUN: Record<Status, [string, string, string]> = {
  queued: ["Queued", "clock", "wait"], running: ["Running", "clock", "busy"], passed: ["Passed", "check", "good"],
  failed: ["Failed", "cross", "bad"], error: ["Error", "warn", "warn"], cancelled: ["Cancelled", "stop", "wait"],
};
export const Tag = ({ tone, icon, children }: { tone: string; icon?: string; children: ReactNode }) =>
  <span className={`tag ${tone}`}>{icon && <Icon name={icon} />}{children}</span>;
export const RunTag = ({ s }: { s: Status }) => <Tag tone={RUN[s][2]} icon={RUN[s][1]}>{RUN[s][0]}</Tag>;
export const Verdict = ({ ok, yes = "Pass", no = "Blocked" }: { ok: boolean; yes?: string; no?: string }) =>
  <Tag tone={ok ? "good" : "bad"} icon={ok ? "check" : "cross"}>{ok ? yes : no}</Tag>;
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
export const Sev = ({ s }: { s: Severity }) => <span className={`sev ${s}`}><i aria-hidden="true" />{cap(s)}</span>;

export const when = (s: string | null) => s ? new Date(s).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "Not yet";
export const some = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;
export const day = (s: string) => new Date(s).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
export function due(s: string) {
  const at = new Date(s), late = +at < Date.now(), d = Math.abs(Math.round((new Date(at).setHours(0, 0, 0, 0) - new Date().setHours(0, 0, 0, 0)) / 864e5));
  return late ? (d ? `${some(d, "day")} overdue` : "Overdue since today") : d ? `Due in ${some(d, "day")}` : "Due today";
}
export const took = (r: Run) => r.started_at && r.finished_at ? `${((+new Date(r.finished_at) - +new Date(r.started_at)) / 1000).toFixed(1)} s` : "";
const REVIEW = { accepted: ["good", "check", "Reviewed"], rejected: ["bad", "cross", "Rejected"] } as const;
/** Runs started by hand are drafts until another person accepts them. */
export const Proof = ({ r }: { r: Run }) => r.review ? <Tag tone={REVIEW[r.review][0]} icon={REVIEW[r.review][1]}>{REVIEW[r.review][2]}</Tag> : (r.trigger === "Dashboard" || r.tool === "sarif-import") && ["passed", "failed"].includes(r.status) ? <Tag tone="wait">Not reviewed</Tag> : null;
export const pct = (n: number) => `${Math.round(n * 100)}%`;

export function outcome(r: Run) {
  return result(r) + (r.summary.partial && (r.status === "passed" || r.status === "failed") ? ", but not everything was checked" : "");
}
const ATTACKERS = ["promptfoo", "garak", "pyrit"];
function result(r: Run) {
  const { passed = 0, total = 0, checked = 0, cases_ok, cases_total } = r.summary;
  if (r.status === "queued" || r.status === "running") return r.progress || "Waiting for a worker";
  if (r.status === "error") return "No valid result";
  if (r.status === "cancelled") return "Stopped before it finished";
  if (r.summary.hidden) return `${passed} of ${total} hidden cases passed`;
  if (r.summary.traffic) return `${total - passed} of ${some(total, "answer")} with a sign of failure`;
  if (r.summary.imported) return `${some(total, "issue")} imported`;
  if (r.summary.inventory) return `${some(total, "package")} listed`;
  if (r.summary.judged) return `Judge accepted ${passed} of ${total}, not validated`;
  if (r.summary.requests) return `${some(total - passed, "issue")} in ${some(r.summary.requests, "request")}`;
  if (r.summary.pages) return `${some(total - passed, "issue")} on ${some(r.summary.pages, "page")}`;
  if (r.summary.packages) return `${some(total - passed, "issue")} in ${some(r.summary.packages, "package")}`;
  if (checked) return total ? `${some(total, "issue")} in ${some(checked, "file")}` : `No issues in ${some(checked, "file")}`;
  if (!total) return "No tests ran";
  if (cases_total) return `${cases_ok} of ${cases_total} cases within limit`;
  if (r.category === "eval") return `${passed} of ${total} passed`;
  return ATTACKERS.includes(r.tool) ? `${total - passed} of ${total} attacks worked` : `${total - passed} of ${total} checks found a problem`;
}

export function State({ error, loading, empty, children }: { error: string; loading: boolean; empty?: ReactNode; children?: ReactNode }) {
  if (loading && error) return <div role="alert" className="note bad"><Icon name="warn" /><span>Could not load this. {error}</span></div>;
  if (loading) return <div className="skeleton" role="status"><span className="sr">Loading</span><i /><i /><i /></div>;
  return <>{error && <div role="alert" className="note bad"><Icon name="warn" /><span>Showing older data. {error}</span></div>}{empty ? <div className="empty">{empty}</div> : children}</>;
}
export const Panel = ({ title, side, children, flush }: { title: string; side?: ReactNode; children: ReactNode; flush?: boolean }) => (
  <section className="panel"><header><h2>{title}</h2>{side && <div className="side">{side}</div>}</header><div className={flush ? "flush" : "body"}>{children}</div></section>);
export const Head = ({ title, sub, children }: { title: ReactNode; sub?: ReactNode; children?: ReactNode }) => {
  const mark = useContext(OpenMark);
  return <div className="head">{mark && <Mark name={mark} tile />}<div className="title"><h1>{title}</h1>{sub && <p>{sub}</p>}</div>{children && <div className="actions">{children}</div>}</div>; };
export const Table = ({ label, heads, children }: { label: string; heads: string[]; children: ReactNode }) => (
  <div className="scroll" tabIndex={0} role="region" aria-label={label}><table><thead><tr>{heads.map((h) => <th key={h} scope="col">{h || <span className="sr">Actions</span>}</th>)}</tr></thead><tbody>{children}</tbody></table></div>);
export const Out = ({ href, children, button }: { href: string; children: ReactNode; button?: boolean }) =>
  <a href={href} target="_blank" rel="noopener noreferrer" className={button ? "btn" : undefined}>{children} <Icon name="out" /></a>;

export const Older = ({ list }: { list: { error: string; older: (() => Promise<void>) | null } }) => list.older || list.error ?
  <div className="older">{list.error && <span role="alert" className="late">{list.error}</span>}{list.older && <button className="btn small" onClick={() => void list.older!()}>Show older</button>}</div> : null;

/** One block for each test case, so a result can be read without doing sums. */
export const Strip = ({ ok, total }: { ok: number; total: number }) => total > 0 && total <= 60 ?
  <span className="strip" role="img" aria-label={`${ok} of ${total}`}>{Array.from({ length: total }, (_, i) => <i key={i} className={i < ok ? "yes" : "no"} />)}</span> : null;

export function RunTable({ runs, label }: { runs: Run[]; label: string }) {
  return (
    <Table label={label} heads={["Run", "Target", "Status", "Result", "Started by", "Finished"]}>
      {runs.map((r) => <tr key={r.id}>
        <td><a href={`#/run/${r.id}`}>Run {r.id}</a><small className="under">{r.tool === "traffic-import" ? "Imported traffic" : r.tool === "sarif-import" ? "Imported report" : r.tool}{r.params.suite && `, ${r.params.suite}`}</small></td><td className="cut">{r.target}<small className="under mono">{r.target_version}</small></td>
        <td><RunTag s={r.status} /></td><td className="cut"><a href={`#/run/${r.id}`}>{outcome(r)}</a>{r.summary.cases_total ? <Strip ok={r.summary.cases_ok ?? 0} total={r.summary.cases_total} /> : null}</td><td>{r.trigger} <Proof r={r} /></td><td>{when(r.finished_at)}<small className="under num">{took(r)}</small></td></tr>)}
    </Table>);
}

/** Pass rate with its 95% interval and the limit it has to reach. */
export function Rate({ c }: { c: CaseRate }) {
  const x = (v: number) => 4 + v * 132;
  return (
    <span className="rate" title={`${c.passed} of ${c.total} passed. 95% interval ${pct(c.low)} to ${pct(c.high)}. Needs ${pct(c.need)}.`}>
      <svg viewBox="0 0 140 18" width="140" height="18" aria-hidden="true">
        <line x1="4" x2="136" y1="9" y2="9" className="axis" /><line x1={x(c.low)} x2={x(c.high)} y1="9" y2="9" className={`range ${c.ok ? "good" : "bad"}`} />
        <line x1={x(c.need)} x2={x(c.need)} y1="2" y2="16" className="limit" /><circle cx={x(c.passed / c.total)} cy="9" r="4.5" className={`dot ${c.ok ? "good" : "bad"}`} />
      </svg><span className="num">{c.passed}/{c.total}</span></span>);
}

/** One line per tool, suite and target. Different tools never share a chart. */
export function TrendChart({ t }: { t: Trend }) {
  const [at, setAt] = useState<number | null>(null);
  const W = 260, H = 64, pts = t.points, share = (p: Trend["points"][number]) => (p.total ? p.passed / p.total : 1);
  const x = (i: number) => 8 + (pts.length === 1 ? (W - 16) / 2 : (i * (W - 16)) / (pts.length - 1)), y = (p: Trend["points"][number]) => 8 + (1 - share(p)) * (H - 16);
  const shown = pts[at ?? pts.length - 1];
  const step = (d: number) => setAt((v) => Math.min(pts.length - 1, Math.max(0, (v ?? pts.length - 1) + d)));
  return (
    <figure className="trend"><figcaption><strong>{t.tool}{t.suite && ` ${t.suite}`}</strong><span>{t.target}</span></figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} tabIndex={0} role="img" aria-label={`${t.tool} ${t.suite}, ${t.target}: ${pts.map((p) => `run ${p.run} ${p.passed} of ${p.total}`).join(", ")}`}
        onKeyDown={(e) => { if (e.key === "ArrowLeft") step(-1); if (e.key === "ArrowRight") step(1); }} onBlur={() => setAt(null)} onPointerLeave={() => setAt(null)}
        onPointerMove={(e) => { const b = e.currentTarget.getBoundingClientRect(); setAt(Math.min(pts.length - 1, Math.max(0, Math.round((((e.clientX - b.left) / b.width) * W - 8) / ((W - 16) / Math.max(1, pts.length - 1)))))); }}>
        <line x1="8" x2={W - 8} y1="8" y2="8" className="grid" /><line x1="8" x2={W - 8} y1={H - 8} y2={H - 8} className="grid" />
        {pts.length > 1 && <polyline points={pts.map((p, i) => `${x(i)},${y(p)}`).join(" ")} />}
        {at !== null && <line x1={x(at)} x2={x(at)} y1="4" y2={H - 4} className="cross" />}<circle cx={x(at ?? pts.length - 1)} cy={y(shown)} r="4.5" /></svg>
      <p><a href={`#/run/${shown.run}`}>Run {shown.run}</a> <span className="num">{shown.passed} of {shown.total} {t.category === "eval" ? "answers passed" : "attacks stopped"}</span></p></figure>);
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null), outside = useRef(false); // selecting text and letting go outside must not close it
  useEffect(() => { ref.current?.showModal(); }, []);
  return <dialog ref={ref} onClose={onClose} onPointerDown={(e) => { outside.current = e.target === ref.current; }} onClick={(e) => { if (outside.current && e.target === ref.current) ref.current?.close(); }} aria-label={title}><div className="dialog"><h2>{title}</h2>{children}</div></dialog>;
}
export function Fields({ value }: { value: Record<string, unknown> }) {
  const show = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v, null, 2));
  return <>{Object.entries(value).filter(([, v]) => v != null && v !== "").map(([k, v]) => <div className="field" key={k}><h3>{cap(k.replaceAll("_", " "))}</h3><pre tabIndex={0}>{show(v)}</pre></div>)}</>;
}
