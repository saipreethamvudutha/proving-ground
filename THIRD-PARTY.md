# Third-party software

Names and trademarks belong to their owners. None of these projects has endorsed Proving
Ground. The tools are downloaded from their own sources by `scripts/install_tools.sh` and
are not part of this repository. Licences were read from the packages or repositories on
2026-12-24. This list is not legal advice.

## Testing tools
| Tool | Version | Licence | Used as |
|---|---|---|---|
| Promptfoo | 0.126.0 | MIT | separate process |
| garak | 0.18.0 | Apache-2.0 | separate process |
| PyRIT | 1.2.1 | MIT | separate process |
| Inspect AI | 0.3.298 | MIT | separate process |
| DeepEval | 4.3.7 | Apache-2.0 | separate process |
| NeMo Guardrails | 0.25.0 | Apache-2.0 | separate process |
| Phoenix | 23.3.0 | **Elastic-2.0** | separate process, optional |
| MCP Inspector | 2.13.0 | see its LICENSE file: moving from MIT to Apache-2.0 | separate process |
| Cisco MCP Scanner | 4.8.9 | Apache-2.0 | separate process |
| Semgrep | 1.190.0 | LGPL-2.1-or-later | separate process |
| Semgrep rules | commit in `tools/semgrep-rules.commit` | **Semgrep Rules License 1.0** | downloaded data |
| Gitleaks | 8.30.1 | MIT | separate process |
| Trivy | 0.77.0 | Apache-2.0 | separate process |
| OSV-Scanner | digest in the installer | Apache-2.0 | container |
| Syft | 1.58.0 | Apache-2.0 | separate process |
| ModelScan | 0.8.8 | Apache-2.0 | separate process |
| ZAP | 2.17.1 | Apache-2.0 | container |
| Kubescape | 4.0.23 | Apache-2.0 | separate process |
| Kubescape regolibrary | 2.0.39 | Apache-2.0 | data, the rules of Kubescape |
| Schemathesis | 4.36.5 | MIT | separate process |
| Granite 4 (`tiny-h`) and Granite 3.2 Vision (2B) by IBM | through Ollama | Apache-2.0 | models, downloaded for the practice agent and the judges |
| Nuclei and its templates | 3.11.1 | MIT | container and downloaded data |

**Two need care before you offer this platform to others.** Phoenix may not be offered as a
managed service. The Semgrep rules may be used inside your company but not in a competing
service. Leave both out, or ask a lawyer.

## Services and base images
PostgreSQL (PostgreSQL License), Caddy (Apache-2.0), Keycloak (Apache-2.0, practice only),
OWASP Juice Shop (MIT, practice only), Python and Node.js official images on Debian.

## Data
CISA Known Exploited Vulnerabilities (public domain, CC0), EPSS scores by FIRST (free to use
with attribution), OSV database (licences of its sources, mostly CC-BY-4.0), Trivy database
(Apache-2.0 tool, data from public advisories). MITRE CWE and ATLAS and the OWASP Top 10 for LLM
Applications are referred to by number.

## Libraries in the server
LGPL-3.0-only: psycopg, psycopg-binary, fpdf2 (unchanged, replaceable). MPL-2.0: certifi.
All others use MIT, BSD, Apache-2.0, PSF-2.0 or MIT-CMU licences:
alembic, annotated-doc, annotated-types, anyio, cffi, click, colorama, cryptography, fastapi,
fonttools, h11, httpcore, httpx, idna, Mako, MarkupSafe, opentelemetry-api, packaging, pillow,
psutil, pycparser, pydantic, pydantic-core, pydantic-settings, PyJWT, python-dotenv,
SQLAlchemy, starlette, typing-inspection, typing-extensions, tzdata, uvicorn.
Only for tests: pytest, pytest-xdist, execnet, iniconfig, pluggy, Pygments.

## Libraries in the web interface
react, react-dom, scheduler (MIT). IBM Plex Sans, IBM Plex Mono and Red Hat Display fonts (OFL-1.1).
Only for building and tests: Vite, its React plugin and the React types (MIT), TypeScript and Playwright (Apache-2.0),
axe-core and its Playwright package (MPL-2.0).
