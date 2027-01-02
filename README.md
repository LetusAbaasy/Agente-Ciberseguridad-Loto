# Agente Ciberseguridad Loto

**English** | [Español](README.es.md)

<p align="center">
  <strong>Specialized cybersecurity agents for VS Code: GitHub Copilot and Cline</strong><br>
  Local, evidence-based workflows with human review.
</p>

<p align="center">
  <strong>14 agents</strong> · <strong>843 skills</strong> · <strong>Python 3.10+ (cross-platform, stdlib)</strong> · <strong>Apache-2.0 for original material</strong>
</p>

Agente Ciberseguridad Loto is a self-contained package for AppSec, SOC, DFIR, network security, GRC/auditing, CTI, CloudSec/DevSecOps, AI security, detection engineering, malware analysis, and Red/Purple Team exercises. `.github/agents`, `.github/skills`, and `.github/hooks` are canonical; `.clinerules` is the generated Cline mirror managed by `loto editors sync --editor cline`.

The project prioritizes local analysis and traceable evidence. Its instructions do not establish authorization, replace responsible human decision-makers, or launch scans by themselves. The canonical agent and skill inventory is [PROJECT-INVENTORY.json](docs/PROJECT-INVENTORY.json); regenerate it with `scripts\New-ProjectInventory.ps1`.

**Public project:** this copy retains only original project material and local references with reviewable provenance. JSON/OCR indexes may contain derived or historical data; review their classification and licensing before redistribution. Apache-2.0 does not cover third-party material not incorporated into the tree.

## Quick start

### Requirements

- Visual Studio Code with GitHub Copilot Chat or Cline configured to use the workspace.
- Python 3.10+ for the cross-platform `loto` CLI (Linux, macOS, and Windows); runtime XML parsing uses `defusedxml`.
- Windows PowerShell 5.1 only for legacy Windows compatibility scripts (optional).

### Cross-platform CLI

Install with `pipx` or `uv` when published; during development use `python -m pip install -e .`. The CLI operates on local files and does not launch scans or external queries by itself:

```powershell
loto doctor
loto profile fast-triage
loto init --profile fast-triage --output assessment.json
loto quick .\result.json --profile fast-triage --output .\loto-results
loto graph .\loto-results\assessment.json --output .\loto-results\graphs
loto rule generate sigma --title "Candidate rule" --output .\loto-results\rules\candidate.yml
loto rule validate sigma .\loto-results\rules\candidate.yml
loto mcp list
loto mcp show virustotal
loto mcp request virustotal --indicator CVE-2026-1234 --retention 7d --audit-output .\loto-local\mcp-requests.jsonl
loto mcp cache --cache-action status
loto export .\loto-results\assessment.json --format dashboard --output .\loto-results\dashboard-dual.html
loto export .\loto-results\assessment.json --format pdf --graph .\loto-results\graphs\graph.mmd --output .\loto-results\report.pdf
loto export .\loto-results\assessment.json --format docx --output .\loto-results\report.docx
loto editors check --root .
loto editors sync --root . --editor cursor --editor claude --editor windsurf --editor cline
loto install --source . --workspace .\target-workspace --profile Production --dry-run --all-editors
loto intel status
loto intel index-inventory .loto-local\inventory --encrypt
loto intel search-inventory "CVE-2026-1234"
loto intel ingest kev .\kev.json --encrypt
loto intel refresh --catalog-dir .loto-local\inventory\library --dry-run
loto intel lookup "CVE-2026-1234"
loto intel enrich .\assessment.json --db .loto-local\intel\loto-intel.sqlite --output .\assessment-enriched.json
loto ssvc .\assessment-enriched.json --policy .\docs\ssvc-policy.example.yaml --output .\assessment-prioritized.json
loto quick .\result.json --intel-db .loto-local\intel\loto-intel.sqlite --ssvc-policy .\docs\ssvc-policy.example.yaml --output .\loto-results
loto handoff write .\handoff.json --case-id CASE-001 --input .\payload.json --encrypt
loto sbom --root . --output .\loto-local\sbom.json
loto release-check --root . --output .\loto-local\release-check.json
loto report .\loto-results\assessment.json --output .\loto-results\report.md
loto privacy explain
loto privacy hook --host cline --event preToolUse --input .\event.json
```

The `intel` folder and `loto-intel.sqlite` are created lazily by a write operation from `loto intel`; they are not part of initial workspace creation. Their location follows the configured workspace.

An MCP request remains `approval-required` or `secure-channel-required` when the host does not provide a secure channel. By default, `loto mcp request` does not connect: it records destination, classification, minimization, retention, and result for the authorized host to decide execution. When explicitly opted in (`--execute` or `execute_request()` with `TransportPolicy(enabled=True)`), the transport adapter enforces HTTPS, strict destination allowlisting, private-host blocking (unless `--allow-private`), per-destination rate-limiting, exponential backoff (`Retry-After`), and TTL caching (`IndicatorCache`). The hook only covers URLs when the host executes it; it does not intercept shell, processes, other MCP servers, or tools without URLs.

External requests prepared by the CLI can require approval bound to identity, case, scope, destination, and expiry. To reduce friction, an approval may be reused within those boundaries using an explicit scope such as `{"indicator": "*", "purpose": "vulnerability lookup"}`; it does not enable other destinations, cases, purposes, or actions. The agent should proceed automatically within that boundary and ask again only when risk changes or mandatory information is missing. Connectors (`virustotal`, `shodan`, `github-advisories`, `wazuh`, `abuseipdb`, `misp`, `otx`, `urlhaus`, and `malwarebazaar`) enforce a destination allowlist and remain disabled by default (`enabled: False`), with optional API key lookup via `--api-key-env` and an optional local TTL indicator cache (`--cache`, `--cache-ttl`, `--no-cache`, and `loto mcp cache`). JSONL audit records use chained hashes and support verification and retention purging; this provides tamper evidence but does not replace access controls or an external signature.

The `assessment-1.1` contract (backward-compatible with `1.2` and `2.0` triage/origin extensions in `src/loto/data/assessment.schema.json`) and its compatibility policy are published in [.github/skills/defensive-validation/schemas](.github/skills/defensive-validation/schemas). Compatible older versions must be migrated explicitly. CI runs linting, global strict type checks (`mypy --strict` across `src/loto`), coverage, and dependency auditing; releases generate an SBOM and verifiable attestations through GitHub Actions.

`loto validate` formally applies the `assessment 1.1` schema and returns structured errors. `loto seal` creates a local integrity manifest and `loto verify` detects changes; the manifest does not encrypt or replace a backup. `loto provenance <file>` records origin, license, version, size, and SHA-256, but leaves redistribution pending human review. `loto import` and `loto quick` accept JSON/SARIF, CSV, Nmap XML, and JSON formats from tools such as Nuclei, Burp, ZAP, Wazuh, BloodHound, Gitleaks, Checkov, and Trivy; known secrets are redacted and no network connections are made. `loto intel` stores the local inventory index and offline catalogs (KEV, EPSS, NVD, OSV, and MITRE ATT&CK STIX 2.1) in SQLite + FTS5 (under `intel\loto-intel.sqlite` within the configured workspace; `.loto-local\intel\loto-intel.sqlite` when the workspace is `.loto-local`); `loto handoff` manages case handoffs (scheme 1.0, revisions, retention, and confirmed purge). Both support optional authenticated encryption at rest (`LOTOENC1`) via `--encrypt` and the `LOTO_ENCRYPTION_KEY` environment variable (or `--passphrase-env`). `loto library update` is never automatic and requires an explicit source, destination, and approval. `loto editors sync` manages Cursor, Claude, Windsurf, and `.clinerules` (Cline) in a single unified flow.

### Frictionless quick flow

Every command is local by default, never overwrites outputs, and returns JSON with the suggested next step. To initialize a reproducible case and continue without memorizing paths:

```powershell
loto doctor
loto case init .\case-001 --case-id CASE-001 --profile fast-triage
loto case inspect .\case-001
loto validate .\case-001\assessment.json
loto case verify .\case-001
loto parsers list
loto mcp list
loto mcp serve --root .
loto mcp request virustotal --indicator CVE-2026-1234 --audit-output .\case-001\audit\external.jsonl
```

`loto mcp serve --root <dir>` exposes a lightweight local, read-only JSON-RPC 2.0 MCP server over `stdio` or optional Streamable HTTP (`--transport http --host 127.0.0.1 --port 8765`, healthcheck at `/healthz`; ready-to-run rootless container in `Dockerfile` and `docker-compose.yml`). Registered in `.vscode/mcp.json`, `.mcp.json`, and `docs/mcp.example.json`, it provides **13 offline read-only tools** (`loto_validate`, `loto_import`, `loto_intel_lookup`, `loto_intel_enrich`, `loto_rule_validate`, `loto_graph`, `loto_case_inspect`, `loto_charts`, `loto_diff`, `loto_ssvc`, `loto_ssvc_evaluate`, `loto_sanitize_preview`, and `loto_trends`), **Resources** (`loto://case/<filename>`), and **Prompts** (`triage_executive`, `audit_vex_review`, `detection_engineering`). Optional terminal browsing is available via `agente-loto[tui]` (`src/loto/tui.py`). The 9 external connectors remain `enabled: False` by default; controlled CLI opt-in requires `--execute` (with `--approved`, `--secure-channel`, and optional `--allow-destination`, `--allow-private`, `--rate-limit`, `--max-retries`, `--timeout`, and `--api-key-env`), enforcing strict allowlisting, rate-limiting, exponential backoff (`Retry-After`), and TTL caching (`IndicatorCache`).

`loto case init` automatically creates the folder structure and initial manifest. `loto case verify` detects changes; `loto parsers list` shows supported formats, limits, and no-network/no-execution guarantees; `loto mcp request` only prepares or blocks a request unless `--execute` is explicitly provided. Approval, classification, minimization, visible destination, secure channel, and human review remain mandatory. The host hook does not provide global interception.

### Docker (MCP HTTP container)

Run the read-only local MCP HTTP server in a reproducible rootless container (`Dockerfile`, `docker-compose.yml`, `.dockerignore`). It runs as non-root user `loto` (UID/GID `10001`) with a read-only root filesystem, `tmpfs` `/tmp` (`noexec,nosuid,size=64m`), `cap_drop: [ALL]`, `no-new-privileges:true`, `/data` mounted read-only, and an automatic healthcheck against `/healthz` on port `8765`.

```powershell
docker compose build
docker compose up -d
docker compose ps
# Check /healthz on 127.0.0.1:8765 (expected: status = ok, server = loto-mcp, version = 1.2.0)
docker compose down
```

If `docker` is not recognized on Windows PowerShell, add Docker Desktop's `bin` folder (`C:\Program Files\Docker\Docker\resources\bin`) to your `PATH` or run the commands from WSL.

### Optional extras, schema, and modular architecture

- **Interactive TUI (`agente-loto[tui]`):** `pip install -e ".[tui]"` installs Textual for `src/loto/tui.py`, allowing you to browse findings, apply SSVC/VEX overrides, save updates, and trigger local LLM summaries (`loto llm summarize`).
- **Unicode PDF export (`agente-loto[pdf-unicode]`):** `pip install -e ".[pdf-unicode]"` adds WeasyPrint for `loto export --format pdf-unicode` (`src/loto/exporters/pdf_unicode.py`). Without WeasyPrint, it safely emits a printable UTF-8 `*.print.html` file with no network downloads.
- **PDF Unicode and UML:** `loto export --format pdf-unicode` generates a native dependency-free PDF fallback and embeds the complete UTF-8 report as an attached HTML file when WeasyPrint is unavailable. `loto graph <assessment> --format plantuml` exports a formal component UML model; `--format plantuml-sequence` exports a sequence view.
- **Schema `1.1` / `1.2` / `2.0`:** `src/loto/data/assessment.schema.json` remains backward-compatible with `1.1` while adding triage fields (`ssvc_decision`, `vex_status`, `vex_justification`, `sla_due_date`, deduplicated `sources`) and modern origins (`osv-scanner`, `terraform-plan`, `k8s-audit`, `cloudtrail`, `garak`, `pyrit`).
- **MCP reference config:** see [docs/mcp.example.json](docs/mcp.example.json) for all 13 read-only tools, Resources (`loto://case/<filename>`), Prompts (`triage_executive`, `audit_vex_review`, `detection_engineering`), and both `stdio` and Streamable HTTP transports.
- **Cross-platform manifest & package check:** `src/loto/manifest.py` (CRLF-normalized SHA-256 hashing with symlink rejection) and `src/loto/package_check.py` port the legacy PowerShell checks to Python. `scripts/Invoke-LotoPython.ps1` provides a thin PowerShell 5.1 wrapper for `doctor`, `validate`, `import`, `install`, `manifest-verify`, `manifest-create`, and `package-check`.
- **Configurable evidence backup:** `loto backup <source> --output <file> --dry-run --max-bytes 1073741824 --max-files 100000` previews and bounds evidence backups. Restore operations apply the same configurable byte and file limits.
- **Aggregated trends:** `loto trends assessment-a.json assessment-b.json --min-cases 2 --output trends.json` reports severity, status and CWE trends without finding IDs, identities or asset tracking.
- **DFIR timelines:** `loto timeline events.json events.jsonl --format stix --dedup-window 300 --correlate-window 300 --output timeline.json` exports UTC-normalized, deduplicated and correlated evidence timelines.
- **Case modeling and collaboration:** `loto case-model init case.json --case-id CASE-001`, `loto case-model entity case.json --type asset --label host-a`, and `loto collaborate review-request collaboration.json --primary-reviewer analyst-a --secondary-reviewer analyst-b` support directed relationships, evidence custody, comments and two-person review.
- **Rule version registry:** `loto rule register yara rule.yar --registry rules.json --rule-id RULE-1 --version 1.0.0`, `loto rule compare yara --registry rules.json --rule-id RULE-1 --left-version 1.0.0 --right-version 1.0.1`, and `loto rule regression yara --registry rules.json --rule-id RULE-1 --version 1.0.1 --fixtures fixtures.json`.
- **Modular domains & strict typing:** core monoliths live in `src/loto/exporters/`, `src/loto/parsers_domains/`, `src/loto/intel_domains/`, and `src/loto/cli_domains/`, while root modules (`exports.py`, `import_parsers.py`, `intel.py`, `cli.py`) stay as backward-compatible re-export facades. `pyproject.toml` enforces global `mypy` `strict = true` across `src/loto` (no `disable_error_code`).
- **Quality & verification:** run the test suite (including fuzzing/property tests in `tests/test_fuzz_parsers_sigma.py`, benchmarks in `tests/test_benchmarks.py`, and manifest/TUI/schema tests in `tests/test_manifest_and_tui.py`) and strict type checking locally:

```powershell
python -m mypy src/loto
$env:PYTHONPATH = "src"; python -m unittest discover -s tests -v
```

### Use agents with Copilot or Cline

Open this project directly as a workspace in VS Code. Copilot uses `.github`; Cline uses the `.clinerules` mirror. Do not edit both copies: update `.github` and regenerate the mirror when agents, skills, or hooks change:

```bash
python -m loto editors check --root . --editor cline
python -m loto editors sync --root . --editor cline
```

`.github` is the canonical source for agents, skills, and hooks; `.clinerules` is the generated Cline mirror. `hooks/TaskResume.ps1` only recovers a local handoff when Cline explicitly supplies the workspace and case; it does not search files or make external queries. Configure providers and models locally in Cline/LM Studio; do not store tokens or local preferences in the repository. The project owner reports a successful manual test with Cline, LM Studio, Hugging Face, and Nemotron 3 Nano 4B; versions, quantization, and parameters were not provided.

### Optional installation in another workspace (cross-platform)

From the package root, preview the operation (`--dry-run`), then install into an existing target workspace (Linux, macOS, or Windows, without requiring PowerShell 5.1):

```bash
python -m loto install --source . --workspace ./workspace-security --profile Lab --dry-run --all-editors
python -m loto install --source . --workspace ./workspace-security --profile Lab --all-editors
```

For legacy Windows PowerShell 5.1 compatibility, `scripts\Install-AgenteCiberseguridadLoto.ps1` and `scripts\Initialize-LotoWorkspace.ps1` remain available.

The installer places profiles in `.github` and a self-contained package copy in `.github/loto`; it does not copy files to the workspace root. Open that workspace in VS Code and select **Agente Ciberseguridad Loto** or a specialized profile. The copy contains private material and requires additional disk space; review rights before publishing it. For rollback and the local reference catalog, see [docs/INSTALL.md](docs/INSTALL.md).

### Try a request

Describe the goal and available context in Copilot Chat or Cline. For example:

- “Review this SARIF result and separate confirmed findings from pending ones.”
- “Help prioritize this SOC alert using the evidence I provide.”
- “Map these controls to NIST CSF 2.0, ISO/IEC 27001:2022, and PCI DSS 4.0.1 using the evidence I attach.”
- “How do I use Nmap?” — an educational query; it should not create artificial findings.

When a security task produces observations, profiles follow the shared validation and report-generation workflow. The host must allow file creation and Python `loto` CLI execution (or PowerShell on Windows) to produce the package; otherwise the agent must say so and must not claim it generated reports.

The test suite checks that profiles link to the shared procedure and that the Cline mirror matches the canonical source. These structural checks do not prove that every host loads the profiles or replace host permissions and controls.

### Guided workflow

Describe what you want to do; the agent explains the next step and asks only for missing information. A public lookup, reviewing server evidence, and sending traffic to an asset are different activities. The agent must state what it will do and what it can conclude without claiming access or tests it did not perform.

To execute an action through Loto, use the applicable authorization, the shared `execution-authorization.json` record, and the selected WSL or HexStrike channel. If a condition is missing or contradictory, the agent should identify it and help prepare a clarification for the responsible person. YAML and meeting records are optional unless required by the organization or task; a validated record does not independently authenticate approval or authorize targets. See [docs/PLANTILLAS.md](docs/PLANTILLAS.md) and [governance/SCAN-REQUEST-PROCEDURE.md](governance/SCAN-REQUEST-PROCEDURE.md).

### Local inventory

Store useful query files in the workspace's `inventory` folder, such as CVE advisories, emails, images, text, or CMDB exports. In Spanish-language workspaces the folder is named `inventario`. Agents can consult relevant files locally when needed, without executing their contents or sending them outside the workspace; reading depends on available formats and tools. If a file cannot be interpreted, the agent must say so and may request a readable version.

The inventory does not automatically verify or index files, establish authorization, encrypt data, or control permissions. Users decide what to store and how to protect it; avoid secrets and unnecessary data. Existing workspace files are preserved when the folder is created.

### Knowledge Library

The agent can update a local library of public knowledge catalogs such as CISA KEV, EPSS, and NVD. It uses `.loto-local\inventory\library` in English workspaces and `.loto-local\inventario\biblioteca` in Spanish workspaces. You can request it with: **“Update the Knowledge Library using the configured public sources and preserve the request history.”**

Before accessing the Internet, the agent reviews `chat-history` or `historial-chats`, reuses previously prepared sources, destination, scope, and restrictions, and asks only for missing approval or information. History reduces repeated questions but does not replace current approval or authorize new sources, destinations, or recurring schedules. Updates create local snapshots with manifests and hashes; purging starts as a dry-run and requires explicit approval before deletion. See [docs/KNOWLEDGE-LIBRARY-OPERATIONS.md](docs/KNOWLEDGE-LIBRARY-OPERATIONS.md) or [guía en español](docs/KNOWLEDGE-LIBRARY-OPERATIONS.es.md) for paths, exact sources, commands, retention, recovery, and validation.

## Specialized profiles and capabilities

| Profile (`.github/agents/`) | Primary focus | Key core skills & frameworks |
|---|---|---|
| `agente-ciberseguridad-loto.agent.md` | Universal coordination, vulnerability management, hardening, compliance, and response | `agent-orchestration`, `execution-coordination`, `defensive-validation`, `vulnerability-intelligence`; CVE/CWE/OWASP/CAPEC, CVSS v3.1/v4.0, EPSS, CISA KEV, SSVC, PoC vs. observed exploitation, NIST CSF 2.0, ISO/IEC 27001:2022 & 27002, CIS v8, MITRE ATT&CK & D3FEND |
| `appsec.agent.md` | Code, applications, APIs, threat modeling, OWASP ZAP, and Burp Suite | `api-security-assessment`, `offensive-reconnaissance`, `hexstrike-operations`; OWASP Top 10/ASVS/API Security, CWE, CAPEC |
| `blue-team.agent.md` | SOC, triage, threat hunting, SIEM/EDR, hardening, and defensive response | `soc-incident-triage`, `safe-threat-deobfuscation`, `soc-specialist-committee`, `detection-engineering`; Google SecOps/Chronicle, YARA-L/UDM, Sigma, YARA, ATT&CK |
| `dfir.agent.md` | Evidence preservation, chain of custody, memory/disk timelines, and forensics | `dfir-evidence`, `safe-threat-deobfuscation`, `malware-analysis`; AXIOM, FTK/FTK Imager, Volatility, Autopsy, KAPE, Velociraptor, Plaso |
| `red-team.agent.md` | Authorized adversary emulation and controlled lab validation | `offensive-reconnaissance`, `adversary-emulation-lab`, `hexstrike-operations`; MITRE ATT&CK & D3FEND |
| `purple-team.agent.md` | Joint Red/Blue exercises, ATT&CK/D3FEND coverage, and measurable control improvement | `adversary-emulation-lab`, `detection-engineering`, `threat-actor-intelligence`; MTTD/MTTC metrics and 10-step TTP validation |
| `network-security.agent.md` | Firewalls, segmentation, DNS/DNSSEC, VPN, perimeter, and WiFi | `offensive-reconnaissance`, `cloud-security`, `detection-engineering`; Fortinet, Palo Alto, Cisco, Huawei |
| `grc-auditoria.agent.md` | Governance, policies, risk matrices, questionnaires, and evidence-backed compliance audits | `compliance-assessment`, `cloud-security`, `vulnerability-intelligence`; ISO/IEC 27001:2022, PCI DSS 4.0.1, NIST CSF 2.0, Ley 1581 de 2012 (Colombia), plus specialized skills for NIST 800-30/RMF, SOC 2 Type 2, GDPR, HIPAA, CMMC Level 2, IEC 62443, and NERC CIP |
| `cti.agent.md` | Threat actors, campaigns, APTs, and defensive correlation | `threat-actor-intelligence`, `vulnerability-intelligence`, `safe-threat-deobfuscation`; MITRE ATT&CK STIX 2.1, Diamond Model, Cyber Kill Chain, MISP/OpenCTI |
| `cloudsec-devsecops.agent.md` | Cloud (AWS/Azure/GCP), Terraform, Kubernetes, containers, and CI/CD | `cloud-security`, `defensive-validation`; CIS benchmarks, Trivy, Grype, Checkov, RBAC |
| `ai-security.agent.md` | LLM apps, AI agents, RAG, tool poisoning, and MCP security | `ai-agent-security`, `execution-coordination`, `defensive-validation`; MITRE ATLAS, NIST AI RMF, prompt-injection red-teaming |
| `detection-engineering.agent.md` | Detection rules, field contracts, synthetic tests, and coverage | `detection-engineering`, `defensive-validation`, `threat-actor-intelligence`; Sigma, YARA, YARA-L, KQL, SPL, EQL, Suricata, Snort, WAF, ATT&CK/D3FEND |
| `malware-analysis.agent.md` | Static malware triage, artifact extraction, and safe deobfuscation | `malware-analysis`, `safe-threat-deobfuscation`, `dfir-evidence`; Ghidra, YARA, PE/ELF/APK/macro static analysis |
| `adversary-emulation-lab.agent.md` | Isolated Red/Purple Team lab exercises and safe control validation | `adversary-emulation-lab`, `vagrant-lab`, `threat-actor-intelligence`; Atomic Red Team, snapshots, inert emulation |

### Supported standards, frameworks, and risk metrics

- **Vulnerability & risk identifiers:** `CVE`, `CWE`, `OWASP` (Top 10, ASVS, API Security), and `CAPEC` structured per finding in `assessment 1.1`.
- **Scoring & prioritization:** `CVSS v3.1` (calculated from complete base vectors), `CVSS v4.0` (calculated locally from complete vectors using the MacroVector table in `src/loto/cvss4.py` or imported from source), `FIRST EPSS`, `CISA KEV` (including `due_date` clamping), and declarative `SSVC` (`Act`, `Attend`, `Track*`, `Track`) with custom YAML/JSON SLA policies (`loto ssvc`, `docs/ssvc-policy.example.yaml`).
- **Exploit & PoC intelligence:** explicitly distinguishes *public PoC*, *functional exploit*, and *observed exploitation*; never downloads or executes PoCs automatically.
- **Adversary & defense frameworks:** `MITRE ATT&CK` (STIX 2.1 validation and 10-step TTP schema), `MITRE D3FEND` (preventive/defensive mappings), and `MITRE ATLAS` + `NIST AI RMF` (for LLM/agent/MCP assessments).
- **Governance, audit & compliance:** `NIST CSF 2.0`, `NIST SP 800-30`, `NIST RMF`, `ISO/IEC 27001:2022`, `ISO/IEC 27002`, `CIS Controls v8`, `PCI DSS 4.0.1`, `Ley 1581 de 2012` (Colombia), plus specialized skills for `SOC 2 Type 2`, `GDPR`, `HIPAA`, `CMMC Level 2`, `IEC 62443`, and `NERC CIP`.
- **Note on ICONTEC / NTC standards:** ICONTEC/NTC texts are **not** preloaded or hardcoded in this package (nor does Loto certify compliance). `grc-auditoria` can map controls against **ICONTEC/NTC checklists or criteria supplied by the user** as evidence, without reproducing licensed standard texts.

The coordinator uses native delegation when the host provides it. A minimal protected case summary can preserve context between profiles without asking the user to repeat it. Selecting a profile does not by itself prove delegation. See [agent-orchestration](.github/skills/agent-orchestration/SKILL.md) and [docs/AGENTS-AND-WORKFLOWS.md](docs/AGENTS-AND-WORKFLOWS.md).

For analyst collaboration, [docs/COLLABORATION.md](docs/COLLABORATION.md) separates shareable content from sensitive evidence; it does not install or enable a shared platform.

## Main capabilities

- **Assessments and reports:** schema 1.1 with CVE/CWE, OWASP/CAPEC, CVSS v3.1/v4.0, EPSS, KEV, SSVC, ATT&CK, assets, evidence, residual risk, remediation, and per-finding governance.
- **Local import:** assessment 1.1 JSON; JSON with `findings[]`/`indicators[]`; standard CSV; SARIF; Nmap XML; Nessus `.nessus` XML; Burp XML; Wazuh JSON/JSONL alerts; partial BloodHound JSON v5/v6 objects and relationships; explicitly selected Legion headless JSON; OpenVAS/GVM XML; OWASP ZAP JSON; Nuclei JSONL; Trivy JSON vulnerabilities; Gitleaks; Checkov; IoC text; and EML. Importers omit some fields and have size/count limits; see [docs/VALIDATION.md](docs/VALIDATION.md).
- **Interactive offline graph:** `loto graph` generates an offline SVG Attack Path Graph (no CDN) linking `asset`, `finding`, `cwe`, `capec`, and `attack` nodes with severity/KEV/layer/choke-point filters, Brandes centrality, and Tarjan articulation points.
- **Historical comparison:** compares two local assessments without modifying them and reports candidate matches, new observations, unobserved results, and ambiguities. A missing result does not prove closure. See [docs/VALIDATION.md](docs/VALIDATION.md#historical-local-comparison).
- **Case sealing:** heuristic inspection of every file, verified manifest, and encrypted `age` backup; requires Windows and human review and blocks uninspectable formats. See [docs/VALIDATION.md](docs/VALIDATION.md#case-sealing-with-encrypted-backup).
- **Offline intelligence:** correlates CVEs with local SQLite + FTS5 catalogs (KEV, EPSS, NVD, OSV, and MITRE ATT&CK STIX 2.1) without sending data, including incremental ingestion (`added`, `updated`, `unchanged`, `skipped_older`) and `loto intel enrich`. See [docs/VALIDATION.md](docs/VALIDATION.md#offline-kev-epss-and-nvd-copies).
- **WSL bridge:** prepares and runs approved structured requests, captures output and hashes, and preserves errors. It includes a preparatory Nmap TCP-connect adapter; the bridge was tested with a synthetic utility without network access, not with scans. It does not isolate processes or validate scope by itself. HexStrike continues to use the host's MCP tools. See [docs/VALIDATION.md](docs/VALIDATION.md#structured-wsl-bridge).
- **Codebase Memory & Loto MCP:** documents external MCP configuration, local indexing, passive validation, graph queries, and limitations in the [Codebase Memory skill](.github/skills/codebase-memory-operations/SKILL.md). `.vscode/mcp.json` and `.mcp.json` register the native read-only local `loto` MCP stdio server (`python -m loto mcp serve`) with 13 offline tools (`loto_validate`, `loto_import`, `loto_intel_lookup`, `loto_intel_enrich`, `loto_rule_validate`, `loto_graph`, `loto_case_inspect`, `loto_charts`, `loto_diff`, `loto_ssvc`, `loto_ssvc_evaluate`, `loto_sanitize_preview`, and `loto_trends`). External MCP servers such as `codebase-memory` and `hexstrike-ai` are configured only in `.mcp.json` for compatible external clients and are not enabled in VS Code by default.
- **Verifiable package:** assessment JSON, Markdown report, PDF, DOCX, interactive HTML dashboard, and SHA-256 manifest, subject to human review.
- **Operational knowledge:** local search of verified user-supplied JSON/OCR references, vulnerability intelligence, and ATT&CK/STIX analysis with documented limitations.
- **SOC and DFIR:** triage, static indicator extraction, evidence preservation, and traceable procedures.
- **Cloud, Active Directory, and compliance:** local guides for cloud and IaC configuration, AD exports, and control assessments; they do not prove deployed state or certify compliance.
- **Local visualization:** Mermaid and SVG charts for diagrams, trends, heatmaps, and funnels.
- **Test governance:** templates and gates for scope, approval, limits, safe stopping, and rollback.
- **Continuity and privacy:** reviewed local case summaries and a local indicator filter before requesting approval for external lookups. The filter does not automatically intercept host tools; classification, minimization, visible destination, and approval still apply to every external query.
- **Diagnostics and inventory:** local reports on disk space, WSL, tools, and profile definitions; a local index for supported text documents. HTML reports and indexes may contain sensitive information.

### Guarantees and non-guarantees

| Area | Package guarantee | Non-guarantee / limit |
|---|---|---|
| Encoding | Validators reject invalid UTF-8, U+FFFD, mojibake, and accent substitutions; Spanish documentation is checked together with its English pair. | External files and the host console encoding are not corrected automatically. |
| Privacy | Prepared queries record classification, minimization, indicator, and destination; the hook returns pending approval for `web_fetch`. | The hook only examines `web_fetch` when the host executes it; it does not intercept shell, processes, other MCP servers, or other tools. |
| Provenance | Output marks public provenance as unverified when independent evidence is absent. | URL syntax, a domain, or a declared classification does not prove that a source is public or trustworthy. |
| Approval | External queries are blocked or left pending until the applicable host or responsible-person decision. | A local record, model response, or `permissionDecision` does not by itself authenticate authority, scope, or organizational authorization. |

### Import an existing result

The importer does not run the tool that produced a file. It processes only the specified local file. Portable correlation and dashboard helpers are available without external packages:

The experimental Python importer reads local scanner exports without PowerShell:

```sh
python3 scripts/loto_assessment_core.py import scan.xml --format nmap --output /path/to/private/assessment.json
```

The output file must be new and outside the public package or inside `.loto-local`. The importer checks the assessment schema, but does not yet perform the full PowerShell semantic validation; it rejects existing assessment inputs for that reason. It does not create the PowerShell importer's complete report, PDF, or encrypted backup. Keep the input and output private and review all results.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\New-SecurityAssessment.ps1 `
  -InputPath "$env:USERPROFILE\Downloads\nmap-output.xml" `
  -OutputDirectory "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\assessments\case-001" `
  -InputFormat auto `
  -Classification Confidencial
```

The output folder must be empty and outside the package, or inside `.loto-local` if the user chooses to keep the case in the local project copy. The script rejects other internal paths and links; locally available cloud files are supported. `.loto-local` is excluded from the project manifest and installer; Git ignore rules do not encrypt files or control their permissions. `-BackupEvidence` creates a local encrypted copy; it does not encrypt the original case file or replace a recoverable backup outside the device. See [docs/VALIDATION.md](docs/VALIDATION.md) for formats, calculated values, and limitations.

For the full workflow from the offline dashboard:

```powershell
python scripts\loto_assessment_core.py dashboard assessment.json --output assessment-dashboard.html
python scripts\loto_assessment_core.py diff old.json new.json --output diff-dashboard.html
python scripts\loto_assessment_core.py correlate assessment.json --output assessment-correlated.json
python scripts\loto_assessment_core.py validate-refs assessment.json --output reference-validation.json
python scripts\loto_assessment_core.py remediate assessment.json --output remediation
python scripts\loto_assessment_core.py build-deliverable updated-assessment.json
python scripts\loto_assessment_core.py doctor --output .loto-local\env-capabilities.json
```

The dashboard is a single offline HTML file: it does not open a server or load network resources. Review-state changes are exported as a new JSON download and must be validated before distribution. `remediate` writes declarative, human-reviewed remediation and re-test instructions; it never executes them. `build-deliverable` accepts the dashboard's downloaded JSON, regenerates the deliverable, and updates the manifest through the available local tooling. `doctor` records local capabilities only; it does not run scanners or external queries.

Initialize a workspace with an explicit governance profile:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Initialize-LotoWorkspace.ps1 -Workspace "$env:USERPROFILE\security-case" -Profile Lab
```

`Lab` is intended only for an isolated, declared CTF/lab scope: it removes interactive authorization friction while retaining audit metadata and does not authorize activity against external targets. `Production` preserves the existing authorization flow.

The VS Code task **Loto: synchronize rules and verify manifest** runs at folder open and is also available manually. It does not run on save. To install the blocking hook template on Windows, configure Git to use `.githooks` and review the first run:

```powershell
git config core.hooksPath .githooks
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .githooks\pre-commit.ps1 -Root .
```

For Linux and macOS, the executable `.githooks/pre-commit` uses Python 3.10 or later:

```sh
git config core.hooksPath .githooks
python3 scripts/loto_cline_sync.py sync --root . --plan
python3 scripts/loto_cline_sync.py sync --root .
python3 scripts/loto_cline_sync.py manifest --mode Create --root .
```

Review changes before creating the manifest. The hook synchronizes and checks the **working tree**, not the staged Git index; it neither stages files nor guarantees the committed content matches the manifest. Git hooks can be bypassed.

## Security and operational limits

- Importers are passive: they do not launch scanners, send traffic to targets, or query external reputation services.
- Every external indicator lookup requires confirmation. Do not send reports, evidence, internal data, credentials, or personal data.
- CVSS v3.1 is calculated when a complete vector is available. CVSS v4, EPSS, and KEV require source data or an approved query; ATT&CK, SSVC, residual risk, owner, and SLA require evidence and context.
- Arbitrary PDF/DOCX and private formats are not automatically interpreted. Missing information must be reported as pending, with human review preserved.
- The SHA-256 manifest detects changes to included files; it is not a digital signature or legal chain of custody.
- This package copy is Confidential because of its contents; case files created during use may have a different classification.

Review [docs/LIMITATIONS.md](docs/LIMITATIONS.md), [governance/GOVERNANCE.md](governance/GOVERNANCE.md), and [governance/ACTIVE-SCAN-CONTROLS.md](governance/ACTIVE-SCAN-CONTROLS.md) before using sensitive data or preparing active activity.

## Local validation

From the package root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Package.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Assessment.ps1 -Path assessment.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-SecurityAssessment.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoHandoff.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoExternalIndicatorCases.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoClineSync.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
```

Validators use synthetic data and run locally. Structural validation does not prove detection effectiveness or grant authorization. CI is defined in [`.github/workflows/validate.yml`](.github/workflows/validate.yml) and runs the portable CLI on Windows, Linux, and macOS with Python 3.10, 3.11, 3.12, and 3.13. It also validates scripts with Windows PowerShell 5.1 and PowerShell 7, and builds and installs wheel and sdist in virtual environments outside the repository. To reproduce the portable portion locally:

```powershell
python -m pip install --no-deps -e .
python -B -m unittest discover -s tests -p 'test_*.py'
python -B -m unittest discover -s scripts -p 'test_loto_*.py'
python -m loto.cli doctor
```

The diagnostic remembers authorized DFIR folders, including approved removable-drive paths; the index queries local files and the gateway prepares public lookups. The path is stored under `%LOCALAPPDATA%\AgenteCiberseguridadLoto\diagnostics` with a private ACL; it does not prove the drive is connected or protect its contents. The encrypted portable backup using `age` can be verified and restored to a new folder; it requires an interactive console and a strong password kept securely. A real copy and restore were verified on Windows with an interactively entered password. Commands, limitations, and the host protocol still pending are documented in [docs/VALIDATION.md](docs/VALIDATION.md).

The Copilot privacy hook attempts to inspect only `web_fetch` URLs when the host runs it; it does not intercept processes, shell, other MCP servers, or other tools. For Cline, `.github/hooks/PreToolUse.ps1` (mirrored to `.clinerules/hooks/PreToolUse.ps1` via `loto editors sync --editor cline`) and `loto privacy hook --host cline` filter outbound URLs locally and return `cancel: true` for private IPs, internal domains, credentials, query strings, and fragments; they likewise do not intercept shell or tools without URLs. Before every external query, classify and minimize the data, show the indicator and destination, and obtain applicable approval; syntax does not prove public provenance.

## Documentation and project structure

| Resource | Purpose |
|---|---|
| [`.github/agents/`](.github/agents/) | Main agent and thirteen specialized profiles |
| [`.github/skills/`](.github/skills/) | 843 skills, schemas, procedures, and utilities |
| [`.clinerules/agents/`](.clinerules/agents/) | Generated Cline agent mirror |
| [`.clinerules/skills/`](.clinerules/skills/) | Generated Cline skills mirror |
| [`governance/`](governance/) | Governance and active-test requests |
| [`docs/AGENTS-AND-WORKFLOWS.md`](docs/AGENTS-AND-WORKFLOWS.md) | Agents, skills, MCP server, SSVC/SLA, graph, and canonical usage flows |
| [`docs/INSTALL.md`](docs/INSTALL.md) | Installation, local JSON/OCR references, and rollback |
| [`docs/VALIDATION.md`](docs/VALIDATION.md) | Validators, assessments, and result imports |
| [`docs/SANDBOX.md`](docs/SANDBOX.md) | Offline Docker command sandbox and its limits |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) | Technical limits and pending human decisions |
| [`docs/PLANTILLAS.md`](docs/PLANTILLAS.md) | Word template index and usage criteria |
| [`docs/ATTACK-INTELLIGENCE.md`](docs/ATTACK-INTELLIGENCE.md) | ATT&CK/STIX search and validation |
| [`docs/COLLABORATION.md`](docs/COLLABORATION.md) | Proposed secure collaboration workflow; no deployment |
| [`docs/SECURITY-AUDIT-INTEGRATION.md`](docs/SECURITY-AUDIT-INTEGRATION.md) | Harness compatibility and assessment |
| [`assessment.json`](assessment.json) | Historical example assessment 1.1, snapshot dated 2026-11-20; refresh and review before publication |
| [`MANIFEST.sha256.json`](MANIFEST.sha256.json) | Package hashes, excluding the manifest itself |

This copy retains local JSON/OCR references and historical Kali observations. OCR must be checked against the source document and syntax against the actual installation. See [docs/PUBLICATION.md](docs/PUBLICATION.md).

For tool questions, the document knowledge skill can consult a second private index of locally verified reference cards. A card or inventoried package does not guarantee the current version or provide a complete manual; verify syntax against the actual environment. See [docs/INSTALL.md](docs/INSTALL.md).

Optionally, `scripts/Export-WslToolReferences.ps1` inventories tool names and manual references in a WSL Debian/Kali distribution; it requires Python 3, `man`, and `dpkg-query` inside that distribution. It does not run tools or copy manuals. Optional WSL dependencies are not required by package validators.

## Contributing

Review [CONTRIBUTING.md](CONTRIBUTING.md), run the validations above, and update the manifest when distributable content changes. Contributions must not add secrets, evidence, personal data, or third-party material without verifiable licensing and attribution.

## Credits

- **Author:** Sergio Martinez — [@LetusAbaasy](https://github.com/LetusAbaasy).
- **Repository:** [Agente-Ciberseguridad-Loto](https://github.com/LetusAbaasy/Agente-Ciberseguridad-Loto).
- **License:** [Apache-2.0](LICENSE) for original material. See [NOTICE](NOTICE), [CITATION.cff](CITATION.cff), and [third-party notices](docs/THIRD-PARTY-NOTICES.md).
