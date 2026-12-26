import { createContext } from "react";

/** Our own marks for our own pages, our own checks and the groups in the menu, folded from flat beams at the angles of the logo.
 *  One piece of each is mint: what the page or the check proves.
 *  Tools that other people made get none, because a drawing of ours beside their name would look like their logo. */
type Piece = [tone: 1 | 2 | 3 | 4, ...points: number[]];

/** A rhombus lying flat, w wide on each side of its middle. */
const flat = (t: Piece[0], x: number, y: number, w: number, h = w * 0.58): Piece => [t, x, y - h, x + w, y, x, y + h, x - w, y];
const hex = (t: Piece[0], x: number, y: number, r: number): Piece => { const w = r * 0.866; return [t, x, y - r, x + w, y - r / 2, x + w, y + r / 2, x, y + r, x - w, y + r / 2, x - w, y - r / 2]; };
/** A bar with slanted ends. */
const bar = (t: Piece[0], x: number, y: number, w: number, h: number, s = h * 0.577): Piece => [t, x + s, y, x + w + s, y, x + w, y + h, x, y + h];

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
  // Groups of tools, and our own checks
  evaluate: [[2, 2, 3, 15, 3, 15, 11, 7, 11, 4, 14.5, 4, 11, 2, 11], [4, 9, 12.5, 17, 12.5, 17, 9, 22, 9, 22, 18, 20, 18, 20, 21.5, 17, 18, 9, 18]], // a talk with several turns
  attack: [[1, 2.5, 2, 7, 2, 7, 9, 4.75, 13, 2.5, 9], [2, 9.75, 2, 14.25, 2, 14.25, 9, 12, 13, 9.75, 9], [3, 17, 2, 21.5, 2, 21.5, 9, 19.25, 13, 17, 9], [4, 3.5, 16, 20.5, 16, 22.5, 20.5, 1.5, 20.5]], // many darts, one wall
  "mcp-access": [[1, 3, 2, 21, 2, 21, 22, 18, 22, 18, 5, 6, 5, 6, 22, 3, 22], [4, 7.5, 6.5, 14.5, 9.5, 14.5, 23.5, 7.5, 21.5], [3, 16, 6.5, 16.8, 6.5, 16.8, 22, 16, 22]], // a door, open or shut
  "agent-users": [flat(1, 5.2, 6.5, 4, 3.8), [2, 1.2, 21, 2.7, 12.5, 7.7, 12.5, 9.2, 21], [4, 10.8, 1.5, 13.2, 3, 13.2, 22.5, 10.8, 21], flat(1, 18.8, 6.5, 4, 3.8), [3, 14.8, 21, 16.3, 12.5, 21.3, 12.5, 22.8, 21]], // a wall between two people
  drill: [[1, 7.5, 4.5, 14, 8.25, 10.8, 10.1, 7.5, 8.2, 4.2, 10.1, 1, 8.25], [2, 1, 9.4, 4.1, 11.2, 4.1, 13.3, 7.5, 15.3, 10.9, 13.3, 10.9, 11.2, 14, 9.4, 14, 15.9, 7.5, 19.7, 1, 15.9], [4, 15, 10.3, 23, 10.3, 23, 17.5, 20.5, 17.5, 20.5, 14, 18.8, 14, 18.8, 16.3, 16.5, 16.3, 16.5, 14, 15, 14]], // the planted key
  site: [[1, 12, 1.5, 15, 7, 15, 17, 12, 22.5, 9, 17, 9, 7], [3, 9.8, 2.8, 7, 7.5, 7, 16.5, 9.8, 21.2, 2.3, 17, 2.3, 7], [4, 14.2, 2.8, 21.7, 7, 21.7, 17, 14.2, 21.2, 17, 16.5, 17, 7.5]], // a site seen from every side
  access: [[2, 2, 4.5, 14, 4.5, 14, 1.5, 21.5, 6.5, 14, 11.5, 14, 8.5, 2, 8.5], [4, 22, 15.5, 10, 15.5, 10, 12.5, 2.5, 17.5, 10, 22.5, 10, 19.5, 22, 19.5]], // one account reaching for the other
  code: [[1, 7, 5, 7, 9, 4.7, 12, 7, 15, 7, 19, 1, 12], [2, 17, 5, 23, 12, 17, 19, 17, 15, 19.3, 12, 17, 9], [4, 13, 2.5, 16, 2.5, 11, 21.5, 8, 21.5]],
};
const FAMILY: Record<string, string> = { evaluate: "evals", attack: "attacks", "mcp-access": "attacks", "agent-users": "attacks", drill: "attacks", site: "web", access: "web", code: "code" };

const draw = (p: number[]) => `M${p.map((n, i) => `${+n.toFixed(2)}${i % 2 ? "L" : " "}`).join("").slice(0, -1)}Z`;
export const Mark = ({ name, tile }: { name: string; tile?: boolean }) => {
  if (!MARKS[name]) return null;
  const art = <svg className={`mark ${FAMILY[name] ?? "pages"}`} viewBox="0 0 24 24" aria-hidden="true">{MARKS[name].map(([t, ...p], i) => <path key={i} className={`t${t}`} d={draw(p)} />)}</svg>;
  return tile ? <span className="marktile">{art}</span> : art;
};
/** The mark of the page that is open. Its title shows it. */
export const OpenMark = createContext("");
