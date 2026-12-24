from .garak import Garak
from .inspect_ai import Inspect
from .promptfoo import Promptfoo
from .pyrit import PyRIT
from .scanners import Gitleaks, Semgrep, Trivy

CONNECTORS = {c.name: c for c in (Promptfoo(), Inspect(), Garak(), PyRIT(), Semgrep(), Gitleaks(), Trivy())}
