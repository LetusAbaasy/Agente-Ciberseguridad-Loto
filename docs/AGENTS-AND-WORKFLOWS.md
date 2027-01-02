[English](AGENTS-AND-WORKFLOWS.md) | [Español](AGENTS-AND-WORKFLOWS.es.md)

# Agents, Skills, and Usage Workflows

**Distribution classification:** Public  
This guide documents the end-to-end operational flows for the **14 canonical agents**, the **843 canonical skills**, the local read-only **MCP stdio server**, the **interactive offline Attack Path Graph**, the **SSVC/SLA policy engine**, and **incremental threat intelligence ingestion**.

`.github/agents`, `.github/skills`, and `.github/hooks` are the single source of truth. Generated editor mirrors (including `.clinerules`) must always be synchronized with `loto editors sync --editor cline` rather than edited by hand.

## 1. Orchestration Architecture

Every request enters through **Agente Ciberseguridad Loto** (coordinator) or directly through one of the 13 specialized profiles. The coordinator applies [`agent-orchestration`](../.github/skills/agent-orchestration/SKILL.md) and [`execution-coordination`](../.github/skills/execution-coordination/SKILL.md):

1. **Classify data and context** (`Pública`, `Interna`, `Confidencial`, `Restringida`; default `Confidencial`).
2. **Determine activity type**: educational query, passive local evidence review, document preparation, public indicator lookup, or authorized active execution.
3. **Select minimum profile(s)**: one primary profile plus supporting profiles only when a real dependency exists.
4. **Discover and activate relevant skills** in parallel when independent—never load the entire 843-skill catalog at once.
5. **Resolve the workspace** via `scripts\Resolve-LotoWorkspace.ps1 -RequireResultsDirectory` (or `loto case init` / `loto case inspect`) before persisting outputs.
6. **Validate and consolidate** facts vs. inferences, confidence, ATT&CK mappings, contradictions, limitations, and pending human decisions.

| Agent file | Profile | Primary focus | Key core skills |
|---|---|---|---|
| `agente-ciberseguridad-loto.agent.md` | Agente Ciberseguridad Loto | Universal coordinator, triage, governance, and reporting | `agent-orchestration`, `execution-coordination`, `defensive-validation`, `vulnerability-intelligence` |
| `appsec.agent.md` | AppSec | Code, APIs, OWASP, ASVS, ZAP/Burp | `api-security-assessment`, `offensive-reconnaissance`, `hexstrike-operations` |
| `blue-team.agent.md` | Blue Team | SOC, triage, hunting, SIEM/EDR, detection | `soc-incident-triage`, `safe-threat-deobfuscation`, `soc-specialist-committee`, `detection-engineering` |
| `dfir.agent.md` | DFIR | Preservation, chain of custody, timelines, forensics | `dfir-evidence`, `safe-threat-deobfuscation`, `malware-analysis` |
| `red-team.agent.md` | Red Team | Authorized emulation and lab validation | `offensive-reconnaissance`, `adversary-emulation-lab`, `hexstrike-operations` |
| `purple-team.agent.md` | Purple Team | Joint Red/Blue exercises, ATT&CK/D3FEND coverage | `adversary-emulation-lab`, `detection-engineering`, `threat-actor-intelligence` |
| `network-security.agent.md` | Seguridad de Red | Firewalls, segmentation, DNS, VPN, WiFi | `offensive-reconnaissance`, `cloud-security`, `detection-engineering` |
| `grc-auditoria.agent.md` | GRC / Auditoría | Policies, risk matrices, compliance evidence | `compliance-assessment`, `cloud-security`, `vulnerability-intelligence` |
| `cti.agent.md` | Threat Intelligence (CTI) | Actors, campaigns, and defensive correlation | `threat-actor-intelligence`, `vulnerability-intelligence`, `safe-threat-deobfuscation` |
| `cloudsec-devsecops.agent.md` | CloudSec / DevSecOps | AWS/Azure/GCP, Terraform, Kubernetes, CI/CD | `cloud-security`, `defensive-validation` |
| `ai-security.agent.md` | AI Security / Agent Security | LLM, agents, MCP, MITRE ATLAS, NIST AI RMF | `ai-agent-security`, `execution-coordination`, `defensive-validation` |
| `detection-engineering.agent.md` | Detection Engineering | Sigma, YARA, YARA-L, SIEM, IDS/EDR rules | `detection-engineering`, `defensive-validation`, `threat-actor-intelligence` |
| `malware-analysis.agent.md` | Malware Analysis | Static malware and artifact triage | `malware-analysis`, `safe-threat-deobfuscation`, `dfir-evidence` |
| `adversary-emulation-lab.agent.md` | Adversary Emulation Lab | Isolated Red/Purple lab exercises | `adversary-emulation-lab`, `vagrant-lab`, `threat-actor-intelligence` |

## 2. Canonical Usage Flows

### Flow A — Vulnerability / CVE Intelligence
1. Resolve local knowledge first (`loto intel lookup` and `loto intel search-inventory`).
2. Check packaged skills/documentation.
3. For current CVEs requiring public sources, run `scripts\Test-LotoExternalIndicator.ps1` and follow CNA/NVD → vendor advisory → CISA KEV/CERT → FIRST EPSS.
4. Enrich local findings (`loto intel enrich`), prioritize with `loto ssvc`, and export Markdown, `assessment.json`, interactive graph, dashboard, and PDF.

### Flow B — SOC Incident Triage with Suspicious Content
1. **Static deobfuscation first:** `safe-threat-deobfuscation` on inert local copies only (never execute samples).
2. **Triage second:** `soc-incident-triage` for provisional severity, indicators, and containment options.
3. **Committee review third:** `soc-specialist-committee` before any high-impact go/no-go recommendation.
4. **Evidence preservation:** involve **DFIR** (`dfir-evidence`) if chain of custody or `Restringida` data is involved.

### Flow C — Authorized Active Testing (WSL or HexStrike)
1. Validate workspace profile (`Lab`, `fast-triage`, or `Production`) via `scripts\Resolve-LotoWorkspace.ps1`.
2. Verify `execution-authorization.json` using `scripts\Test-ExecutionAuthorization.ps1 -Path <path> -Channel wsl|hexstrike`.
3. In `fast-triage`, remain local and passive only. In `Production`, require explicit approval per case, scope, destination, and window.
4. In `Lab`, stay strictly inside the declared isolated, reversible laboratory scope.

### Flow D — Cross-Profile Continuity (Handoffs)
Use `loto handoff` (schema 1.0, revisions, 30-day default retention, confirmed purge, optional `LOTOENC1` encryption via `--encrypt` and `LOTO_ENCRYPTION_KEY`) or legacy `scripts\Invoke-LotoHandoff.ps1`. Never store secrets or `Restringida` evidence in handoffs.

### Flow E — Structured DFIR/SOC Timelines and Review
1. Build a UTC-normalized timeline with `loto timeline`; use explicit deduplication and correlation windows.
2. Preserve provenance and enrichment history; correlation does not imply causality.
3. Model entities and directed relationships with `loto case-model`.
4. Record evidence custody, comments, decisions, and two-person review with `loto collaborate`.
5. Validate, version, compare and fixture-test Sigma, YARA and Suricata rules with `loto rule`.
6. Export STIX, JSONL, CSV-safe reports, OpenVEX or ticket templates only after human review.

## 3. Native CLI & Offline Intelligence Workflows

### Local Read-Only MCP Server (`loto mcp serve`)
Both `.vscode/mcp.json` and `.mcp.json` register the stdlib-only local MCP server:

```bash
loto mcp serve --root .
```

Exposed read-only tools:
- `loto_validate` — validates an `assessment 1.1` JSON file against schema rules.
- `loto_import` — previews importing a supported scanner/log export without writing to disk.
- `loto_intel_lookup` — cross-queries the local SQLite + FTS5 intelligence database.
- `loto_rule_validate` — structurally validates detection rules (Sigma, YARA, etc.).
- `loto_graph` — builds the Attack Path Graph model and Mermaid representation.
- `loto_case_inspect` — inspects case folder structure and status.
- `loto_intel_enrich`, `loto_charts`, `loto_diff`, `loto_ssvc`, `loto_ssvc_evaluate`, `loto_sanitize_preview`, and `loto_trends` provide the remaining read-only capabilities.

For external indicators, `loto mcp request` prepares audited JSONL requests and remains disabled by default (`enabled: False`). Active HTTPS execution requires explicit opt-in (`--execute`, `--approved`, `--secure-channel`), enforcing destination allowlisting, private-host blocking (unless `--allow-private`), rate limiting, exponential backoff (`Retry-After`), and `IndicatorCache` TTL caching.

### Incremental Intelligence & Enrichment (`loto intel`)
```bash
loto intel ingest kev .\kev.json --encrypt
loto intel refresh --catalog-dir .loto-local\inventory\library --dry-run
loto intel enrich .\assessment.json --db .loto-local\intel\loto-intel.sqlite --output .\assessment-enriched.json
```
Incremental ingestion reports `added`, `updated`, `unchanged`, and `skipped_older` counts across KEV, EPSS, NVD, OSV, and STIX 2.1 (override with `--full`).

### Declarative SSVC & SLA Policy Engine (`loto ssvc`)
Use [`ssvc-policy.example.yaml`](ssvc-policy.example.yaml) as a starting template:
```bash
loto ssvc .\assessment-enriched.json --policy .\docs\ssvc-policy.example.yaml --output .\assessment-prioritized.json
loto quick .\result.json --intel-db .loto-local\intel\loto-intel.sqlite --ssvc-policy .\docs\ssvc-policy.example.yaml --output .\loto-results
```
Supports YAML/JSON policies using Python stdlib only, `asset_overrides`, CISA KEV `due_date` clamping, and `--auto-ssvc` / `--ssvc-overwrite`.

### Interactive Offline Attack Path Graph (`loto graph`)
```bash
loto graph .\loto-results\assessment.json --output .\loto-results\graphs
```
Generates an offline SVG graph (no CDN) connecting `asset`, `finding`, `cwe`, `capec`, and `attack` nodes, with severity/KEV/layer/choke-point filters, zoom/pan, node inspector, Brandes betweenness centrality, and Tarjan articulation points.

## 4. Editor Sync & Verification Checklist

After modifying any file in `.github/agents`, `.github/skills`, or `.github/hooks`:

```bash
python -m loto editors check --root . --editor cline
python -m loto editors sync --root . --editor cline
python -B -m unittest discover -s tests -p "test_*.py"
python -B -m unittest discover -s scripts -p "test_loto_*.py"
```

On Windows, also run:

```powershell
.\scripts\Test-RepositoryConsistency.ps1
.\scripts\Test-LotoTextEncoding.ps1 -Path 'README.es.md,README.md,docs' -Recurse -Documentation
.\scripts\Test-Assessment.ps1 -Path assessment.json
.\scripts\Update-Manifest.ps1 -Mode Verify
```
