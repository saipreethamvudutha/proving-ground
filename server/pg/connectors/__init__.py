from .boxed import Nuclei, Osv, Zap
from .deepeval import DeepEval
from .garak import Garak
from .inspect_ai import Inspect
from .mcp import Inspector, McpScanner
from .promptfoo import Promptfoo
from .pyrit import PyRIT
from .scanners import GitHistory, Gitleaks, Semgrep, Trivy, TrivyImage
from .supply import ModelScan, Syft

CONNECTORS = {c.name: c for c in (
    Promptfoo(), Inspect(), DeepEval(), Garak(), PyRIT(), Inspector(), McpScanner(), Zap(), Nuclei(), Semgrep(), Gitleaks(), GitHistory(), Trivy(), TrivyImage(), Osv(), Syft(), ModelScan())}
