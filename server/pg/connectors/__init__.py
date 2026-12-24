from .garak import Garak
from .promptfoo import Promptfoo
from .scanners import Gitleaks, Semgrep, Trivy

CONNECTORS = {c.name: c for c in (Promptfoo(), Garak(), Semgrep(), Gitleaks(), Trivy())}
