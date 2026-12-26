/** Where each tool that other people made comes from, and its licence. Keep it in step with THIRD-PARTY.md. */
const MAKERS: Record<string, [repo: string, licence: string]> = {
  promptfoo: ["promptfoo/promptfoo", "MIT"],
  inspect: ["UKGovernmentBEIS/inspect_ai", "MIT"],
  deepeval: ["confident-ai/deepeval", "Apache-2.0"],
  garak: ["NVIDIA/garak", "Apache-2.0"],
  pyrit: ["microsoft/PyRIT", "MIT"],
  "mcp-inspector": ["modelcontextprotocol/inspector", "MIT and Apache-2.0"],
  mcpscan: ["cisco-ai-defense/mcp-scanner", "Apache-2.0"],
  zap: ["zaproxy/zaproxy", "Apache-2.0"],
  nuclei: ["projectdiscovery/nuclei", "MIT"],
  schemathesis: ["schemathesis/schemathesis", "MIT"],
  semgrep: ["semgrep/semgrep", "LGPL-2.1"],
  gitleaks: ["gitleaks/gitleaks", "MIT"],
  "gitleaks-history": ["gitleaks/gitleaks", "MIT"],
  trivy: ["aquasecurity/trivy", "Apache-2.0"],
  "trivy-image": ["aquasecurity/trivy", "Apache-2.0"],
  osv: ["google/osv-scanner", "Apache-2.0"],
  syft: ["anchore/syft", "Apache-2.0"],
  modelscan: ["protectai/modelscan", "Apache-2.0"],
  kubescape: ["kubescape/kubescape", "Apache-2.0"],
  phoenix: ["Arize-ai/phoenix", "Elastic-2.0"],
};
/** Credit for the makers. Nothing for our own checks. */
export function Maker({ name }: { name: string }) {
  const m = MAKERS[name];
  return m ? <p className="maker">Made by the <a href={`https://github.com/${m[0]}`} target="_blank" rel="noopener noreferrer">{m[0]}</a> project, licence {m[1]}. Proving Ground is not affiliated with it or endorsed by it.</p> : null;
}
