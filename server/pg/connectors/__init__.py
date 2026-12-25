from .access import Access
from .boxed import Nuclei, Osv, Zap
from .cluster import Kubescape
from .deepeval import DeepEval
from .drill import Drill
from .fixdraft import FixDraft
from .garak import Garak
from .inspect_ai import Inspect
from .mcp import Inspector, McpScanner
from .people import AgentUsers, McpAccess
from .promptfoo import Promptfoo
from .pyrit import PyRIT
from .scanners import GitHistory, Gitleaks, Semgrep, Trivy, TrivyImage
from .schemathesis import Schemathesis
from .supply import ModelScan, Syft

CONNECTORS = {c.name: c for c in (
    Promptfoo(), Inspect(), DeepEval(), Garak(), PyRIT(), Inspector(), McpScanner(), McpAccess(), AgentUsers(), Zap(), Nuclei(), Schemathesis(), Access(), Semgrep(), Gitleaks(), GitHistory(), Trivy(), TrivyImage(), Osv(), Syft(), ModelScan(), Kubescape(), Drill(), FixDraft())}
