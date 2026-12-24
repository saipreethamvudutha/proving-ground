import { Component, Fragment, StrictMode, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import { choose, post, project, setRole, useApi, useSettled, useStored, type Finding, type Me, type Overview, type Run, type Tool } from "./api";
import { Admin, Schedules, Stop, Stopped, SystemPage } from "./pages/admin";
import { Center } from "./pages/center";
import { Coverage, DefencePage, Paths } from "./pages/defence";
import { Evals } from "./pages/evals";
import { FindingPage, Findings } from "./pages/findings";
import { Activity, Scorecard } from "./pages/records";
import { RunPage } from "./pages/run";
import { ToolPage } from "./pages/tool";
import { Dashboards } from "./pages/dashboards";
import { cap, Head, Icon, State } from "./ui";
import "./style.css";

const PAGES = [["#/", "Command center", "home"], ["#/findings", "Findings", "bug"], ["#/evals", "Evals", "flask"], ["#/dashboards", "Official dashboards", "window"], ["#/defence", "Defence proof", "shield"], ["#/paths", "Attack paths", "path"], ["#/scorecard", "Scorecard", "target"], ["#/coverage", "Coverage", "grid"]] as const;
const RECORDS = [["#/schedules", "Schedules", "clock"], ["#/activity", "Activity", "list"], ["#/system", "System", "plug"], ["#/admin", "Administration", "people"]] as const;

const GROUPS: [string, string[]][] = [["Agent evals", ["promptfoo", "inspect", "deepeval"]], ["Agent attacks", ["garak", "pyrit", "mcp-inspector", "mcpscan"]], ["Websites", ["zap", "nuclei"]], ["Code and packages", ["semgrep", "gitleaks", "trivy", "osv", "syft", "modelscan"]]];
const LAST = { passed: "last run passed", failed: "last run found problems", error: "last run had an error" } as Record<string, string>;

function Palette({ tools, close }: { tools: Tool[]; close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null), [q, setQ] = useState(""), [at, setAt] = useState(0);
  const asked = useSettled(q.trim().slice(0, 100), 150), findings = useApi<Finding[]>(`/api/findings?limit=9&q=${encodeURIComponent(asked)}`);
  useEffect(() => { ref.current?.showModal(); }, []);
  const items = useMemo(() => {
    const all = [...PAGES.map(([href, text]) => ({ href, text, kind: "Page" })), ...RECORDS.map(([href, text]) => ({ href, text, kind: "Page" })), ...tools.map((t) => ({ href: `#/tool/${t.name}`, text: t.title, kind: "Tool" })),
      ...(/^\d+$/.test(q.trim()) ? [{ href: `#/run/${q.trim()}`, text: `Run ${q.trim()}`, kind: "Run" }] : []), ...(asked === q.trim() ? findings.data ?? [] : []).map((f) => ({ href: `#/finding/${f.id}`, text: `${f.title} ${f.refs.cve ?? ""}`, kind: "Finding" as const }))];
    const words = q.toLowerCase().split(/\s+/).filter(Boolean);
    return all.filter((i) => ["Run", "Finding"].includes(i.kind) || words.every((w) => i.text.toLowerCase().includes(w))).slice(0, 9);
  }, [q, asked, tools, findings.data]);
  const open = (href: string) => { ref.current?.close(); location.hash = href.slice(1); };
  return <dialog ref={ref} className="palette" onClose={close} aria-label="Search" onClick={(e) => { if (e.target === ref.current) ref.current?.close(); }}>
    <div className="search"><Icon name="search" /><input autoFocus role="combobox" aria-expanded="true" aria-controls="found" aria-activedescendant={items[at] ? `found-${at}` : undefined} aria-label="Search pages, tools, findings or a run number" placeholder="Search pages, tools, findings or a run number" value={q} onChange={(e) => { setQ(e.target.value); setAt(0); }}
      onKeyDown={(e) => { if (e.key === "ArrowDown") { e.preventDefault(); setAt((at + 1) % Math.max(1, items.length)); } if (e.key === "ArrowUp") { e.preventDefault(); setAt((at - 1 + items.length) % Math.max(1, items.length)); } if (e.key === "Enter" && items[at]) { e.preventDefault(); open(items[at].href); } }} /></div>
    <ul id="found" role="listbox" aria-label="Results">{items.map((i, n) => <li key={i.href} id={`found-${n}`} role="option" aria-selected={n === at} onPointerMove={() => setAt(n)} onClick={() => open(i.href)}><span>{i.text}</span><small>{i.kind}</small></li>)}</ul>{!items.length && <div className="empty">Nothing matches.</div>}</dialog>;
}

class Guard extends Component<{ children: ReactNode }, { broken: boolean }> {
  state = { broken: false };
  static getDerivedStateFromError() { return { broken: true }; }
  render() { return this.state.broken ? <div role="alert" className="note bad"><span>This page could not show the data it received. The raw evidence is still stored. <button className="link" onClick={() => this.setState({ broken: false })}>Try again</button></span></div> : this.props.children; }
}

/** Asks who this is before anything else is loaded. */
function Door() {
  const me = useApi<Me>("/api/me", 5000), [out, setOut] = useState(false);
  useEffect(() => { const f = () => setOut(true); addEventListener("pg-signed-out", f); return () => removeEventListener("pg-signed-out", f); }, []);
  if (out) return <main className="door"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 3.500 5.500v6c0 5 3.500 8.700 8.500 10.500 5-1.800 8.500-5.500 8.500-10.500v-6z" /><path d="m8 12 2.800 2.800L16 9.500" /></svg><h1>Proving Ground</h1><p>Sign in with your organisation account.</p><a className="btn primary" href="/auth/login">Sign in</a></main>;
  if (!me.data) return <main className="door"><State error={me.error} loading /></main>;
  setRole(me.data.role);
  return <App me={me.data} reload={me.reload} />;
}

function App({ me, reload }: { me: Me; reload: () => Promise<void> }) {
  const [hash, setHash] = useState(location.hash || "#/");
  const [theme, setTheme] = useStored("theme", matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  const [pins, setPins] = useStored<string[]>("pins", []);
  const [view, setView] = useStored<"analyst" | "executive">("view", "analyst");
  const [search, setSearch] = useState(false), [wall, setWall] = useState(false);
  const tools = useApi<Tool[]>("/api/tools", 30000), live = useApi<Overview>("/api/overview", 4000);
  useEffect(() => {
    let page = location.hash.split("?")[0];
    const move = () => { setHash(location.hash || "#/"); const next = location.hash.split("?")[0]; if (next !== page) { page = next; scrollTo(0, 0); document.getElementById("main")?.focus({ preventScroll: true }); } };
    const key = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setSearch(true); } };
    const full = () => setWall(!!document.fullscreenElement);
    addEventListener("hashchange", move); addEventListener("keydown", key); document.addEventListener("fullscreenchange", full);
    return () => { removeEventListener("hashchange", move); removeEventListener("keydown", key); document.removeEventListener("fullscreenchange", full); };
  }, []);
  useEffect(() => { document.documentElement.dataset.theme = theme; }, [theme]);
  useEffect(() => { document.querySelector('nav [aria-current="page"]')?.scrollIntoView({ block: "nearest", inline: "nearest" }); }, [hash, tools.data]);
  const [path, qs = ""] = hash.slice(1).split("?"), [, page = "", arg = ""] = path.split("/"), query = new URLSearchParams(qs);
  const here = `#/${page}${arg ? `/${arg}` : ""}`, busy = live.data?.live.length ?? 0;
  const link = (href: string, text: string, icon: string) => <a key={href} href={href} aria-current={here === href || (href === "#/findings" && page === "finding") ? "page" : undefined}><Icon name={icon} />{text}</a>;
  const list = tools.data ?? [], pinned = list.filter((t) => pins.includes(t.name)), newest = new Map<string, Run>();
  for (const r of [...(live.data?.eval ?? []), ...(live.data?.security ?? [])]) if ((newest.get(r.tool)?.id ?? 0) < r.id) newest.set(r.tool, r);
  const toolLink = (t: Tool) => { const r = newest.get(t.name); return <a key={t.name} href={`#/tool/${t.name}`} aria-current={here === `#/tool/${t.name}` ? "page" : undefined}>{t.title}{r && <i className={`dot ${r.status}`} title={cap(LAST[r.status] ?? "")}><span className="sr">, {LAST[r.status]}</span></i>}</a>; };
  const groups = [...GROUPS, ["More tools", list.map((t) => t.name).filter((n) => !GROUPS.some(([, g]) => g.includes(n)))] as [string, string[]]];
  const pin = (n: string) => setPins(pins.includes(n) ? pins.filter((x) => x !== n) : [...pins, n]);
  useEffect(() => { const name = page === "run" ? `Run ${arg}` : page === "finding" ? `Finding ${arg}` : page === "tool" ? list.find((t) => t.name === arg)?.title : [...PAGES, ...RECORDS].find(([h]) => h === here)?.[1]; document.title = `${name ?? "Not found"} | Proving Ground`; });
  return <div className={wall ? "app wall" : "app"}>
    <button className="skip" onClick={() => document.getElementById("main")?.focus()}>Skip to content</button>
    <nav aria-label="Main"><a className="brand" href="#/"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 3.5 5.5v6c0 5 3.5 8.7 8.5 10.5 5-1.800 8.500-5.500 8.500-10.500v-6z" /><path d="m8 12 2.800 2.800L16 9.500" /></svg>Proving Ground</a>
      {PAGES.map(([h, t, i]) => link(h, t, i))}{pinned.length > 0 && <h2>Pinned</h2>}{pinned.map(toolLink)}
      {groups.map(([title, names]) => { const mine = list.filter((t) => names.includes(t.name) && !pins.includes(t.name)); return mine.length > 0 && <Fragment key={title}><h2>{title}</h2>{mine.map(toolLink)}</Fragment>; })}<h2>Platform</h2>{RECORDS.filter(([h]) => h !== "#/admin" || me.role === "admin").map(([h, t, i]) => link(h, t, i))}</nav>
    <div className="page"><header className="top"><button className="find" onClick={() => setSearch(true)}><Icon name="search" /><span>Search</span><kbd>Ctrl K</kbd></button>
      <a className={busy ? "jobs on" : "jobs"} href="#/">{busy ? `${busy} ${busy === 1 ? "job" : "jobs"} in progress` : "No jobs running"}</a>
      {me.projects.length > 1 && <label className="project"><span className="sr">Project</span><select value={project()} onChange={(e) => choose(e.target.value)}><option value="">All projects</option>{me.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></label>}
      <div className="right"><Stop me={me} reload={reload} />{page === "" && <div className="switch" role="group" aria-label="View">{(["analyst", "executive"] as const).map((v) => <button key={v} aria-pressed={view === v} onClick={() => setView(v)}>{v === "analyst" ? "Analyst" : "Executive"}</button>)}</div>}
        {page === "" && <button className="btn ghost" onClick={() => void (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen())}><Icon name="expand" />{wall ? "Leave wall mode" : "Wall mode"}</button>}
        <button className="btn ghost" aria-label={theme === "dark" ? "Use light theme" : "Use dark theme"} title={theme === "dark" ? "Use light theme" : "Use dark theme"} onClick={() => setTheme(theme === "dark" ? "light" : "dark")}><Icon name={theme === "dark" ? "sun" : "moon"} /></button>
        {me.sign_on && <span className="me"><span title={me.name}>{me.name}<small>{cap(me.role)}</small></span><button className="btn ghost" onClick={() => void post<{ next: string }>("/auth/logout").then((r) => { location.href = r.next; })}>Sign out</button></span>}</div></header>
      <main id="main" tabIndex={-1}><Stopped me={me} reload={reload} />{!me.projects.length && <div className="note warn"><Icon name="warn" /><span>You are not a member of any project yet. Ask an administrator to add you.</span></div>}<Guard key={here}>{page === "" ? <Center view={view} /> : page === "findings" ? <Findings query={query} /> : page === "finding" ? <FindingPage key={arg} id={arg} /> : page === "evals" ? <Evals query={query} /> : page === "defence" ? <DefencePage query={query} /> : page === "paths" ? <Paths /> : page === "dashboards" ? <Dashboards /> : page === "coverage" ? <Coverage /> : page === "scorecard" ? <Scorecard /> : page === "tool" ? <ToolPage key={arg} name={arg} stopped={!!me.stopped} pinned={pins.includes(arg)} pin={() => pin(arg)} /> : page === "run" ? <RunPage key={arg} id={arg} /> : page === "activity" ? <Activity /> : page === "schedules" ? <Schedules /> : page === "system" ? <SystemPage me={me} /> : page === "admin" && me.role === "admin" ? <Admin me={me} reload={reload} /> : <Head title="Page not found" sub="Use the menu to find what you need." />}</Guard></main></div>
    {search && <Palette tools={list} close={() => setSearch(false)} />}</div>;
}

createRoot(document.getElementById("root")!).render(<StrictMode><Door /></StrictMode>);
