import { Fragment } from "react";
import { type Board, type Mark } from "../api";
import { Icon, Panel, Sev, Table } from "../ui";

const Value = ({ v }: { v: Mark }) => typeof v === "string" ? <>{v}</> : "level" in v ? <Sev s={v.level} /> : <span className="mono">{v.code}</span>;

/** What one tool found, in the shape that fits this tool. The server decides which parts exist. */
export function BoardView({ b }: { b: Board }) {
  const bars = b.bars.filter((x) => x.rows.some((r) => r.value));
  return <>
    {b.runs.some((r) => r.old) && <div className="note warn"><Icon name="warn" /><span>{b.runs.filter((r) => r.old).map((r, i) => <Fragment key={r.id}>{i > 0 && ", "}<a href={`#/run/${r.id}`}>Run {r.id}{r.suite && ` (${r.suite})`}</a></Fragment>)} tested an older version of {b.runs.filter((r) => r.old).length === 1 ? "its target" : "the targets"}. Run it again to test the current one.</span></div>}
    {b.matrices.map((m) => <Panel key={m.title} title={m.title} side={m.note} flush>
      <Table label={m.title} heads={["Test", ...m.columns.map((c) => c.target)]}>{m.rows.map((r, i) => <Fragment key={r.label}>{r.group && r.group !== m.rows[i - 1]?.group && <tr className="group"><th scope="rowgroup" colSpan={m.columns.length + 1}>{r.group}</th></tr>}<tr><th scope="row">{r.label}</th>
        {r.cells.map((c, n) => <td key={m.columns[n].run_id}>{c ? <a className={`cell ${c.ok ? "good" : c.passed ? "some" : "bad"}`} href={`#/run/${m.columns[n].run_id}`} title={`Open run ${m.columns[n].run_id}`}><Icon name={c.ok ? "check" : "cross"} />{c.passed} of {c.total}</a> : <span className="dim">Not run</span>}</td>)}</tr></Fragment>)}</Table></Panel>)}
    {bars.length > 0 && <div className="cards">{bars.map((x) => { const most = Math.max(...x.rows.map((r) => r.value)); return <Panel key={x.title} title={x.title}><ul className="bars">{x.rows.map((r) => <li key={r.label}><span title={r.label}>{r.label}</span><i className={r.level || "plainbar"} style={{ width: `${(r.value / most) * 100}%` }} aria-hidden="true" /><b>{r.value}</b></li>)}</ul></Panel>; })}</div>}
    {b.tables.map((t) => <Panel key={t.title} title={t.title} side={t.total > t.rows.length ? `The first ${t.rows.length} of ${t.total}` : t.note} flush>{t.rows.length === 0 ? <div className="empty">Nothing was reported.</div> :
      <Table label={t.title} heads={t.heads}>{t.rows.map((r, i) => <tr key={i}>{r.map((v, n) => <td key={n} className="wraps slim"><Value v={v} /></td>)}</tr>)}</Table>}</Panel>)}
  </>;
}
