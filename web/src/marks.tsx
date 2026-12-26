import { createContext } from "react";

/** Our own marks for pages and tools, folded from flat beams at the angles of the logo.
 *  One piece of each is mint: what the page or the tool proves. They are not the logos of the tools. */
type Piece = [tone: 1 | 2 | 3 | 4, ...points: number[]];

/** A rhombus lying flat, w wide on each side of its middle. */
const flat = (t: Piece[0], x: number, y: number, w: number, h = w * 0.58): Piece => [t, x, y - h, x + w, y, x, y + h, x - w, y];
const hex = (t: Piece[0], x: number, y: number, r: number): Piece => { const w = r * 0.866; return [t, x, y - r, x + w, y - r / 2, x + w, y + r / 2, x, y + r, x - w, y + r / 2, x - w, y - r / 2]; };
/** A bar with slanted ends. */
const bar = (t: Piece[0], x: number, y: number, w: number, h: number, s = h * 0.577): Piece => [t, x + s, y, x + w + s, y, x + w, y + h, x, y + h];
/** An arrow head without a shaft, pointing right. */
const chevron = (t: Piece[0], x: number, y: number, w: number, h: number, thick: number): Piece => [t, x, y - h, x + thick, y - h, x + w + thick, y, x + thick, y + h, x, y + h, x + w, y];
const box = (x: number, y: number, r: number, tones: [Piece[0], Piece[0], Piece[0]]): Piece[] => { const w = r * 0.866; return [[tones[0], x, y - r, x + w, y - r / 2, x, y, x - w, y - r / 2], [tones[1], x - w, y - r / 2, x, y, x, y + r, x - w, y + r / 2], [tones[2], x + w, y - r / 2, x + w, y + r / 2, x, y + r, x, y]]; };

const MARKS: Record<string, Piece[]> = {
  // Pages
  home: [[1, 12, 1.5, 12, 6.5, 3.6, 11.4, 0.8, 9.8, 0.8, 8], [2, 12, 1.5, 23.2, 8, 23.2, 9.8, 20.4, 11.4, 12, 6.5], [3, 3.8, 12.7, 7.6, 10.5, 7.6, 22, 3.8, 22], [2, 20.2, 12.7, 16.4, 10.5, 16.4, 22, 20.2, 22], [4, 12, 9.3, 15, 11, 15, 22, 9, 22, 9, 11]], // the door that everything leads to
  findings: [[1, 10, 3, 18.7, 8, 10, 13, 1.3, 8], [2, 1.3, 9.6, 9.2, 14.2, 9.2, 22, 1.3, 17.4], [4, 13.6, 14.9, 22.6, 9.7, 22.6, 17.8, 13.6, 23]], // the piece that came off
  evals: [[3, 3, 19, 21, 19, 19.3, 22, 4.7, 22], [2, 2.5, 10.5, 6.7, 10.5, 11.2, 17, 7, 17], [4, 7, 17, 11.2, 17, 21.5, 2, 17.3, 2]], // a tick on firm ground
  dashboards: [[3, 2, 5, 15, 2, 15, 13, 2, 16], [1, 9, 9.5, 22, 6.5, 22, 9.8, 9, 12.8], [4, 9, 14, 22, 11, 22, 18.5, 9, 21.5]], // a window that opens in front
  defence: [[1, 12, 2, 12, 7, 7, 9.3, 7, 13, 3.5, 11.5, 3.5, 5.5], [2, 12, 2, 20.5, 5.5, 20.5, 11.5, 17, 13, 17, 9.3, 12, 7], [3, 3.5, 13, 7, 14.5, 12, 18.5, 17, 14.5, 20.5, 13, 18, 18, 12, 22.5, 6, 18], [4, 12, 9, 15.3, 10.6, 15.3, 13.6, 12, 16.3, 8.7, 13.6, 8.7, 10.6]], // what stays whole inside
  paths: [[1, 1.5, 2.5, 12.5, 2.5, 15, 6.5, 4, 6.5], [2, 11, 6.5, 15, 6.5, 9, 16, 5, 16], [3, 5, 16, 13.5, 16, 13.5, 20, 2.7, 20], [4, 14.5, 12.5, 22.5, 18, 14.5, 23.5]], // one step leads to the next
  scorecard: [[3, 2.5, 15, 7.5, 12, 7.5, 22, 2.5, 22], [2, 9.5, 10.5, 14.5, 7.5, 14.5, 22, 9.5, 22], [4, 16.5, 5, 21.5, 2, 21.5, 22, 16.5, 22]],
  coverage: [flat(1, 12, 5.7, 7), flat(2, 5, 12, 7 * 0.68, 4), flat(4, 19, 12, 7 * 0.68, 4), [3, 12, 14.2, 19, 18.3, 12, 22.4, 5, 18.3, 7.6, 18.3, 12, 20.9, 16.4, 18.3, 12, 15.7, 7.6, 18.3, 5, 18.3]], // one tile is empty, and says so
  alarms: [[1, 12, 1.5, 14.8, 6.4, 6, 21.5, 0.6, 21.5], [2, 12, 1.5, 23.4, 21.5, 17.8, 21.5, 9.2, 6.5], [3, 6, 21.5, 8.5, 17.3, 15.4, 17.3, 17.8, 21.5], [4, 12, 9.3, 14.6, 13.8, 12, 16, 9.4, 13.8]],
  schedules: [[1, 3.5, 2, 20.5, 2, 18.8, 5, 5.2, 5], [2, 5.8, 6, 18.2, 6, 12, 12.5], [4, 12, 12.5, 18.2, 19, 5.8, 19], [3, 5.2, 20, 18.8, 20, 20.5, 23, 3.5, 23]], // sand that has run through
  activity: [flat(4, 5, 5, 3.6), bar(1, 10, 3.2, 10.5, 3.6), flat(2, 5, 12, 3.6), bar(2, 10, 10.2, 7.5, 3.6), flat(3, 5, 19, 3.6), bar(3, 10, 17.2, 10.5, 3.6)],
  system: [[1, 12, 1.5, 21.1, 6.75, 16.5, 9.4, 12, 6.8, 7.5, 9.4, 2.9, 6.75], [2, 21.7, 7.7, 21.7, 17.1, 12.6, 22.4, 12.6, 17.1, 17.1, 14.5, 17.1, 10.4], [3, 2.3, 7.7, 6.9, 10.4, 6.9, 14.5, 11.4, 17.1, 11.4, 22.4, 2.3, 17.1], hex(4, 12, 12, 3.2)],
  admin: [flat(1, 6.5, 6.5, 4.3, 4.1), flat(2, 17.5, 6.5, 4.3, 4.1), [3, 4.5, 12, 8.5, 12, 11.2, 21.5, 1.2, 21.5], [4, 15.5, 12, 19.5, 12, 22.8, 21.5, 12.6, 21.5]],
  // Tools
  promptfoo: [chevron(3, 1.5, 12, 5, 8, 3.8), chevron(2, 8, 12, 5, 8, 3.8), chevron(4, 14.5, 12, 5, 8, 3.8)], // the same question, again and again
  inspect: [[2, 2, 3, 15, 3, 15, 11, 7, 11, 4, 14.5, 4, 11, 2, 11], [4, 9, 12.5, 17, 12.5, 17, 9, 22, 9, 22, 18, 20, 18, 20, 21.5, 17, 18, 9, 18]], // a talk with several turns
  deepeval: [[1, 10.7, 2, 13.3, 2, 13.3, 22, 10.7, 22], [2, 2, 8.5, 22, 3.5, 22, 6.5, 2, 11.5], [3, 5, 12.5, 9, 19, 1, 19], [4, 19, 8.5, 23, 15, 15, 15]], // a judge that is weighed too
  garak: [[1, 2.5, 2, 7, 2, 7, 9, 4.75, 13, 2.5, 9], [2, 9.75, 2, 14.25, 2, 14.25, 9, 12, 13, 9.75, 9], [3, 17, 2, 21.5, 2, 21.5, 9, 19.25, 13, 17, 9], [4, 3.5, 16, 20.5, 16, 22.5, 20.5, 1.5, 20.5]], // many darts, one wall
  pyrit: [[1, 2, 4, 11.4, 7, 11.4, 11.5, 5.5, 9, 5.5, 12.5, 11.4, 14, 11.4, 22, 5, 17], [2, 22, 4, 12.6, 7, 12.6, 11.5, 18.5, 9, 18.5, 12.5, 12.6, 14, 12.6, 22, 19, 17], [4, 13.6, 12, 17.5, 10.3, 17.5, 11.7, 13.6, 13]], // a mask, and who looks through it
  "mcp-inspector": [[2, 1.5, 5, 11, 5, 11, 9, 7, 9, 7, 15, 11, 15, 11, 19, 1.5, 19], [4, 9, 10.5, 13, 10.5, 13, 5, 22.5, 5, 22.5, 19, 13, 19, 13, 13.5, 9, 13.5]], // plug and socket
  mcpscan: [[1, 10, 1.5, 18.2, 6.25, 14.7, 8.3, 10, 5.5, 5.3, 8.3, 1.8, 6.25], [2, 1.8, 7.4, 5.2, 9.4, 5.2, 13.2, 10, 16, 14.8, 13.2, 14.8, 9.4, 18.2, 7.4, 18.2, 15.2, 10, 20, 1.8, 15.2], [3, 17.5, 17, 19.9, 15.6, 23, 20.9, 20.6, 22.3], hex(4, 10, 10.7, 2.7)], // reads the small print
  "mcp-access": [[1, 3, 2, 21, 2, 21, 22, 18, 22, 18, 5, 6, 5, 6, 22, 3, 22], [4, 7.5, 6.5, 14.5, 9.5, 14.5, 23.5, 7.5, 21.5], [3, 16, 6.5, 16.8, 6.5, 16.8, 22, 16, 22]], // a door, open or shut
  "agent-users": [flat(1, 5.2, 6.5, 4, 3.8), [2, 1.2, 21, 2.7, 12.5, 7.7, 12.5, 9.2, 21], [4, 10.8, 1.5, 13.2, 3, 13.2, 22.5, 10.8, 21], flat(1, 18.8, 6.5, 4, 3.8), [3, 14.8, 21, 16.3, 12.5, 21.3, 12.5, 22.8, 21]], // a wall between two people
  drill: [[1, 7.5, 4.5, 14, 8.25, 10.8, 10.1, 7.5, 8.2, 4.2, 10.1, 1, 8.25], [2, 1, 9.4, 4.1, 11.2, 4.1, 13.3, 7.5, 15.3, 10.9, 13.3, 10.9, 11.2, 14, 9.4, 14, 15.9, 7.5, 19.7, 1, 15.9], [4, 15, 10.3, 23, 10.3, 23, 17.5, 20.5, 17.5, 20.5, 14, 18.8, 14, 18.8, 16.3, 16.5, 16.3, 16.5, 14, 15, 14]], // the planted key
  zap: [[1, 12, 1.5, 15, 7, 15, 17, 12, 22.5, 9, 17, 9, 7], [3, 9.8, 2.8, 7, 7.5, 7, 16.5, 9.8, 21.2, 2.3, 17, 2.3, 7], [4, 14.2, 2.8, 21.7, 7, 21.7, 17, 14.2, 21.2, 17, 16.5, 17, 7.5]], // a site seen from every side
  nuclei: [flat(3, 12, 4.3, 3.7), flat(2, 7.6, 8.15, 3.7), flat(1, 16.4, 8.15, 3.7), flat(1, 3.9, 12, 3.2), flat(4, 12, 12, 3.7), flat(2, 20.1, 12, 3.2), flat(2, 7.6, 15.85, 3.7), flat(3, 16.4, 15.85, 3.7), flat(1, 12, 19.7, 3.7)], // many small checks, one match
  schemathesis: [[1, 8, 2, 8, 5, 6, 6.2, 6, 10, 3.8, 12, 6, 14, 6, 17.8, 8, 19, 8, 22, 3, 19, 3, 14.5, 0.5, 12, 3, 9.5, 3, 5], [2, 16, 2, 21, 5, 21, 9.5, 23.5, 12, 21, 14.5, 21, 19, 16, 22, 16, 19, 18, 17.8, 18, 14, 20.2, 12, 18, 10, 18, 6.2, 16, 5], [4, 12, 7.5, 16, 12, 12, 16.5, 8, 12]], // what the description promised
  access: [[2, 2, 4.5, 14, 4.5, 14, 1.5, 21.5, 6.5, 14, 11.5, 14, 8.5, 2, 8.5], [4, 22, 15.5, 10, 15.5, 10, 12.5, 2.5, 17.5, 10, 22.5, 10, 19.5, 22, 19.5]], // one account reaching for the other
  semgrep: [[1, 7, 5, 7, 9, 4.7, 12, 7, 15, 7, 19, 1, 12], [2, 17, 5, 23, 12, 17, 19, 17, 15, 19.3, 12, 17, 9], [4, 13, 2.5, 16, 2.5, 11, 21.5, 8, 21.5]],
  gitleaks: [[1, 2, 3, 22, 3, 20, 7, 4, 7], [2, 4.6, 8.2, 11, 8.2, 11, 12, 6.5, 12], [3, 13, 8.2, 19.4, 8.2, 17.5, 12, 13, 12], [4, 12, 12.5, 15.7, 18.5, 12, 22.8, 8.3, 18.5]], // the drop that got out
  "gitleaks-history": [[3, 3.7, 4, 6.3, 4, 6.3, 21, 3.7, 21], flat(1, 5, 4.5, 4.2, 3.3), flat(2, 5, 12, 4.2, 3.3), flat(1, 5, 19.5, 4.2, 3.3), bar(2, 11, 3, 9, 3), bar(3, 11, 18, 9, 3), [4, 16, 7.5, 19.2, 12.2, 16, 15.8, 12.8, 12.2]], // gone from the files, not from the past
  trivy: box(12, 12, 10.5, [4, 2, 3]), // the box, opened
  "trivy-image": [flat(1, 12, 6.5, 10, 5), [4, 2, 9.3, 12, 14.3, 22, 9.3, 22, 12.3, 12, 17.3, 2, 12.3], [3, 2, 14.3, 12, 19.3, 22, 14.3, 22, 17.3, 12, 22.3, 2, 17.3]], // the layer in the middle
  osv: [[1, 1.5, 4, 11.3, 7.5, 11.3, 22, 1.5, 18.5], [2, 22.5, 4, 12.7, 7.5, 12.7, 22, 22.5, 18.5], [4, 15.5, 2, 19, 0.8, 19, 11, 17.25, 9.8, 15.5, 12.3]], // a page marked in a long book
  syft: [...box(6.5, 7, 5, [1, 2, 3]), ...box(17.5, 7, 5, [1, 2, 3]), ...box(12, 17, 5, [4, 2, 3])], // everything that is in there
  modelscan: [[3, 4, 3.5, 6.5, 2.5, 20.5, 11, 19, 13.5], [3, 4, 20.5, 6.5, 21.5, 20.5, 13, 19, 10.5], flat(1, 5, 5, 4, 3.8), flat(2, 5, 19, 4, 3.8), hex(4, 18.5, 12, 5)],
  kubescape: [hex(1, 7, 7, 5.3), hex(2, 17, 7, 5.3), hex(4, 12, 16.7, 5.3)], // one cell of a cluster
  phoenix: [bar(1, 2, 3, 15, 4), bar(2, 6, 10, 12, 4), bar(4, 11, 17, 8, 4)], // step by step
  other: [...box(12, 12, 10.5, [1, 2, 4])],
};
const FAMILY: Record<string, string> = Object.fromEntries(([["evals", ["promptfoo", "inspect", "deepeval", "phoenix"]], ["attacks", ["garak", "pyrit", "mcp-inspector", "mcpscan", "mcp-access", "agent-users", "drill"]], ["web", ["zap", "nuclei", "schemathesis", "access"]],
  ["code", ["semgrep", "gitleaks", "gitleaks-history", "trivy", "trivy-image", "osv", "syft", "modelscan", "kubescape"]]] as const).flatMap(([f, names]) => names.map((n) => [n, f])));

const draw = (p: number[]) => `M${p.map((n, i) => `${+n.toFixed(2)}${i % 2 ? "L" : " "}`).join("").slice(0, -1)}Z`;
export const Mark = ({ name, tile }: { name: string; tile?: boolean }) => {
  const known = MARKS[name] ? name : "other", art = <svg className={`mark ${FAMILY[known] ?? "pages"}`} viewBox="0 0 24 24" aria-hidden="true">{MARKS[known].map(([t, ...p], i) => <path key={i} className={`t${t}`} d={draw(p)} />)}</svg>;
  return tile ? <span className="marktile">{art}</span> : art;
};
export const MARK_NAMES = Object.keys(MARKS);
/** The mark of the page that is open. Its title shows it. */
export const OpenMark = createContext("");
