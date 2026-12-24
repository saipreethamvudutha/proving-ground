// Runs each test through the official Inspector command line and writes down exactly what came back.
const { spawnSync } = require("node:child_process"), fs = require("node:fs");
const spec = JSON.parse(fs.readFileSync("probe.json", "utf8")), out = [];
for (const c of spec.cases) {
  const args = [spec.cli, "--cli", spec.url, "--transport", "http", "--method", c.method || "tools/call"];
  if (c.tool) { args.push("--tool-name", c.tool); for (const [k, v] of Object.entries(c.args)) args.push("--tool-arg", `${k}=${v}`); }
  const at = Date.now(), r = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 30000, windowsHide: true });
  let reply = null;
  try { reply = JSON.parse(r.stdout); } catch { /* kept as text below */ }
  out.push({ id: c.id, code: r.status, reply, stdout: reply ? undefined : (r.stdout || "").slice(0, 4000), stderr: (r.stderr || "").slice(0, 2000), ms: Date.now() - at });
  console.log(`${out.length} of ${spec.cases.length}: ${c.id}`);
  fs.writeFileSync("results.json", JSON.stringify(out, null, 1));
}
