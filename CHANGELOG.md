# Changelog

All notable changes to **Agente Ciberseguridad Loto** (`agente-loto`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Ed25519-signed external approvals (`loto approval sign|verify`) with identity/case/scope/destination/expiry binding and an opt-in `loto mcp request --require-signed-approval` enforcement path. Public-key trust, identity proof, and revocation remain organizational responsibilities.
- Offline Docker command sandbox (`loto sandbox run`) with no network or host mounts, non-root execution, resource/input/output limits, timeout cleanup, and synthetic CLI coverage. This is container isolation, not a certified hostile-code boundary.
- Central profile-policy evaluation for connector queries: `loto mcp request --profile` gates external requests, and the `lab` profile requires a valid Ed25519 approval bound to the request.
- Cross-platform and DFIR/SOC modules (`4db30be8`): aggregate trend analytics (`src/loto/trends.py`) and read-only MCP tool `loto_trends` (expanding MCP server to **13** read-only tools at `HEAD`), PlantUML component/sequence export (`src/loto/graph_export.py`), case modeling (`src/loto/case_model.py`), two-person collaboration/custody (`src/loto/case_collaboration.py`), and versioned rule registry (`src/loto/rule_registry.py`).
- Offline CLI extended modules (`35f8109c`): `compliance` (including `ley-1581-co`), `navigator` (MITRE ATT&CK Navigator 4.5 layers), `gate` (CI/CD risk gate with baseline comparison), `cti-export` (STIX 2.1 and MISP), `sla` (`check` / `metrics`), `rule-test`, `timeline`, `ui`, `watch`, and `sign`, plus Python hooks (`scripts/loto_hooks.py`) and test coverage (`tests/test_extended_features.py`).
- Additional modules and verification tooling (`11a9e0f5`): `src/loto/encoding_guard.py` (UTF-8/mojibake detector), `scripts/check_dashboard_js.py`, `src/loto/dedupe.py`, `src/loto/exporters/bundle.py`, `src/loto/exporters/suite.py`, and `src/loto/signing.py`.

### Changed
- Enhanced `src/loto/timeline.py` (`4db30be8`) with UTC timestamp normalization, configurable deduplication windows, entity correlation (without inferring causality), provenance metadata, enrichment history, and STIX 2.1 / JSONL exports alongside JSON, CSV, and offline HTML.
- Added native PDF fallback with embedded UTF-8 HTML in `src/loto/exporters/pdf_unicode.py` (`4db30be8`) when WeasyPrint is unavailable, and configurable size/file limits plus dry-run preview in `src/loto/backup.py`.
- Synchronized documentation (`README.md`, `README.es.md`, `docs/AGENTS-AND-WORKFLOWS(.es).md`, `docs/mcp.example.json`, `docs/SANDBOX(.es).md`, `docs/COLLABORATION(.es).md`, `docs/LIMITATIONS(.es).md`) and canonical/mirror agent and skill definitions in `.github/` and `.clinerules/`.

### Fixed
- Docker read-only SQLite/workspace handling, `watcher.py` `parse_input` invocation, and UTF-8 BOM reads across `src/loto/` and `scripts/` (`35f8109c`).
- Dashboard JS newline escaping in f-strings, Attack Path Graph header button placement, critical+high KPI filter, Spanish localization for PDF/UA and SVG labels, and 5×5 risk matrix slide with landscape print CSS in `deck.html` (`11a9e0f5`).

## [1.2.0] - 2026-12-27

### Added
- Reproducible rootless container packaging (`Dockerfile`, `docker-compose.yml`, `.dockerignore`) for `loto mcp serve --transport http` with read-only root filesystem, `tmpfs` `/tmp`, dropped capabilities, and `/healthz` healthcheck.
- Optional **Textual TUI** (`src/loto/tui.py`, extra `agente-loto[tui]`) to browse findings, apply in-memory/saved SSVC and VEX overrides, and trigger local LLM summaries (`loto llm summarize`).
- Cross-platform Python manifest engine (`src/loto/manifest.py`) porting `Update-Manifest.ps1` and `Test-Manifest.ps1` with CRLF-normalized SHA-256 hashing and symlink rejection.
- Fuzzing / property-based test suite (`tests/test_fuzz_parsers_sigma.py`) for `osv-scanner`, `terraform-plan`, `k8s-audit`, `cloudtrail`, `garak`/`pyrit` parsers and `transpile_sigma`, plus performance benchmarks (`tests/test_benchmarks.py`) for `intel` FTS5 bulk ingest/lookup and `graph` choke-point / `simulate_node_removal` scaling.
- Reference MCP example (`docs/mcp.example.json`) documenting all 12 read-only tools, Resources (`loto://case/*`), Prompts (`triage_executive`, `audit_vex_review`, `detection_engineering`), and both `stdio` and HTTP transports.
- Cross-platform package validation core (`src/loto/package_check.py`) and thin PowerShell 5.1 wrapper (`scripts/Invoke-LotoPython.ps1`) delegating `doctor`, `validate`, `import`, `install`, `manifest-verify`, `manifest-create`, and `package-check` to Python.
- `publish-pypi` Trusted Publishing job in `.github/workflows/release.yml`, plus `optional-extras` (`[tui]`, `[pdf-unicode]`, `[crypto]`) and `docker` `/healthz` CI validation jobs in `.github/workflows/validate.yml`.
- Interactive offline SVG charts panel (`render_interactive_charts_panel` in `src/loto/charts.py`) with tabs, hover tooltips, theme toggle, and SVG export without external CDNs.

### Changed
- Extracted the 4 remaining monoliths into domain modules (`src/loto/exporters/_exports_impl.py`, `src/loto/parsers_domains/_import_parsers_impl.py`, `src/loto/intel_domains/_intel_impl.py`, `src/loto/cli_domains/_cli_impl.py`) while keeping root modules (`exports.py`, `import_parsers.py`, `intel.py`, `cli.py`) as backward-compatible re-export facades.
- Enabled global `mypy` `strict = true` in `pyproject.toml` across `src/loto` (removed `disable_error_code` and redundant `[[tool.mypy.overrides]]`). Verified with `python -m mypy src/loto`, the project test suite, and rootless container build/healthcheck (`agente-loto-mcp:local`, `/healthz` returning `status: ok`).
- Extended `src/loto/data/assessment.schema.json` (backward-compatible with `1.1`, adding `1.2` / `2.0`) to formalize triage fields (`ssvc_decision`, `vex_status`, `vex_justification`, `sla_due_date`, deduplicated `sources`) and modern `origin` values (`osv-scanner`, `terraform-plan`, `k8s-audit`, `cloudtrail`, `garak`, `pyrit`, etc.).
- Enhanced `src/loto/exporters/pdf_unicode.py` with PDF/UA-1 variant support (when available in WeasyPrint) and full semantic accessibility landmarks (`<caption>`, `scope`, ARIA roles, skip link, and document metadata).
- Updated `scripts/Update-Manifest.ps1` to delegate to `scripts/Invoke-LotoPython.ps1` (`src/loto/manifest.py`) when Python is available, with automatic fallback to native PowerShell and an opt-out `-LegacyPowerShell` switch.
- Raised branch coverage threshold in `.github/workflows/validate.yml` (`quality` job) from `50%` to `65%`.
- Synchronized `README.md`, `README.es.md`, `docs/LIMITATIONS.md`, and `docs/LIMITATIONS.es.md` (documenting the `pdf-unicode` WeasyPrint / UTF-8 HTML print fallback route).

## [1.1.1] - 2026-12-26

### Fixed
- Emitted valid **CycloneDX 1.5** JSON in `loto sbom` (`src/loto/security.py`): removed invalid root `type` and added `serialNumber`, `version`, `timestamp`, and file hash components to fix GitHub `attest-sbom` validation errors.
- Updated `.github/workflows/release.yml` (`SHA256SUMS` generation and `subject-path` pattern for `dist/agente_loto-*`) and expanded unit coverage in `tests/test_cli_mvp.py`.
- Minor formatting alignment in `docs/THIRD-PARTY-NOTICES.md`.

## [1.1.0] - 2026-12-26

### Added
- Native read-only local **MCP stdio server** (`src/loto/mcp_server.py`, `loto mcp serve --root <dir>`) with 6 read-only tools (`loto_validate`, `loto_import`, `loto_intel_lookup`, `loto_rule_validate`, `loto_graph`, `loto_case_inspect`), registered in `.vscode/mcp.json` and `.mcp.json` with zero external dependencies.
- Controlled opt-in **transport adapter** in `src/loto/integrations.py` (`TransportPolicy`, `TransportResponse`, `DestinationRateLimiter`, `UrllibTransport`, `execute_request`, and per-connector request profiles) with rate-limiting, exponential backoff (`Retry-After`), strict destination allowlist/SSRF guards, integrated `IndicatorCache` TTL caching, and explicit CLI opt-in (`loto mcp request --execute`).
- Interactive offline SVG **Attack Path Graph** (`src/loto/graph.py`) without CDNs: adds `CWE`, `CAPEC`, and `MITRE ATT&CK` nodes, severity/KEV/layer/choke-point filters, zoom/pan, node inspector, Brandes betweenness centrality, and Tarjan articulation point choke-point detection. Linked directly from `dashboard.html` in `loto quick`.
- Declarative **SSVC & SLA policy engine** (`src/loto/ssvc.py`) supporting YAML/JSON policies with stdlib parsing, asset overrides, CISA KEV `due_date` clamping, sample template (`docs/ssvc-policy.example.yaml`), standalone `loto ssvc` command, and `loto quick` integration (`--ssvc-policy`, `--auto-ssvc`, `--ssvc-overwrite`).
- Incremental/differential ingestion (`added`, `updated`, `unchanged`, `skipped_older`) and `--full` override across KEV, EPSS, NVD, OSV, and STIX 2.1 in `loto intel ingest` and `loto intel refresh` (now including `--osv`).
- Automatic local finding correlation (`enrich_assessment()`, `loto intel enrich`, and `--intel-db` in `loto import` / `loto quick`) against local SQLite + FTS5 indices while preserving `assessment 1.1` schema validity.
- New canonical skill **`security-awareness-audit`** (`.github/skills/security-awareness-audit/SKILL.md`) bringing the catalog to **843 skills**, covering ISO/IEC 27032:2023 cybersecurity awareness, ISO 19011:2018 internal auditing, aggregated campaign metrics and SVG/Mermaid infographics, modern threat topics grounded in external sources, and controlled phishing simulations in Azure (Microsoft Defender Attack Simulation Training) and GCP/Google Workspace.
- Native **ICONTEC / NTC** reference guide (`.github/skills/compliance-assessment/references/icontec-ntc.md`) linked from `compliance-assessment` for Colombian standards scoping, evidence checklists, and cross-framework alignment without reproducing licensed NTC texts.
- Native offline **DFIR parsers** (`src/loto/import_parsers.py`, exposed in CLI `loto` and read-only MCP `loto_import`): `pcap` (`.pcap`/`.pcapng`/`.cap`, bounded packet/flow/port inspection), `pdf` (structure, metadata, active tokens, bounded stream decompression), `docx` (safe OOXML/ZIP inspection without macros), `forensic_image` (E01/L01/RAW/DD/IMG headers, partitions, and filesystem signatures), `memory_dump` (Windows Crash Dump, ELF Core, LiME headers and bounded ASCII IoC scan), `proprietary` (UFDR `report.xml` and FTK AD1 signature detection), and full **multipart MIME** traversal in `email` (`.eml`) with attachment SHA-256 metadata.
- Expanded **Trivy JSON** support in both `scripts/New-SecurityAssessment.ps1` and `src/loto/import_parsers.py`: imports `Misconfigurations`, `Secrets` (match value omitted and redacted locally as `[REDACTED]`), and `Licenses` alongside `Vulnerabilities`.

### Changed
- Standardized YAML frontmatter (`name`, `description`, `domain`, `subdomain`, `tags`, `nist_csf`, `mitre_attack`) across all **14 canonical agents** in `.github/agents/` and synchronized mirrors in `.clinerules/agents/`.
- Updated `CONTRIBUTING.md` and `CONTRIBUTING.es.md` with the canonical `.github/` editing workflow, `.clinerules/` synchronization and parity checks, inventory regeneration (`scripts/New-ProjectInventory.ps1`), encoding/consistency validations, and manifest classification guidance.
- Aligned `docs/PUBLICATION.es.md` (release tree exclusion wording), `governance/GOVERNANCE.es.md` (link label to `SCAN-REQUEST-PROCEDURE.es.md`), and `docs/THIRD-PARTY-NOTICES(.es).md` (repository classification aligned to `Pública`).
- Updated live skill counts from `842` to **843** across `README.md`, `README.es.md`, `docs/AGENTS-AND-WORKFLOWS(.es).md`, `docs/AUDIT-REPORT(.es).md`, `docs/VALIDATION(.es).md`, and regenerated `docs/PROJECT-INVENTORY.json` and `MANIFEST.sha256.json`.

## [1.0.0] - 2026-12-26

### Added
- Stable semantic release reflecting the complete catalog of **14 specialized agents** and **842 Spanish-localized cybersecurity skills**.
- Portable, zero-dependency offline CLI (`loto`) installable via `pip`, `pipx`, or `uv` across Python 3.10–3.13 on Windows, Linux, and macOS.
- Declarative external integration templates (`src/loto/integrations.py`) disabled by default with mandatory approval, allowlisted destinations, URL minimization, and local TTL indicator cache (`IndicatorCache`).
- Explicit, auditable assessment schema migration (`1.0` → `1.1`) with preserved/transformed/omitted field reporting and profile policies (`lab`, `fast-triage`, `production`).
- Privacy-aware external URL hooks (`PreToolUse` / `sessionStart`) for Cline and Copilot and workspace installation helpers.
- PyPI Trusted Publishing job (`publish-pypi`) in `.github/workflows/release.yml` triggered on version tags (`v*`).
- Local mock integration test suite covering schema migration (`1.0` → `1.1`) and approval/rejection flows in `integrations.py`.

### Changed
- Bumped package version from `0.1.0` to `1.0.0` in `pyproject.toml`, `src/loto/__init__.py`, and `CITATION.cff`, and derived SBOM component version dynamically from `loto.__version__`.
- Enriched `pyproject.toml` with PyPI metadata (`keywords`, `classifiers`, and `[project.urls]`).

### Fixed
- Removed duplicate `python -m loto.cli doctor` execution inside the `portable-cli` job in `.github/workflows/validate.yml`.

## [0.1.0] - 2026-12-04

### Added
- Initial package baseline (`agente-loto`), assessment schema `1.1`, manifest integrity verification, offline intelligence core, and validation workflows.
