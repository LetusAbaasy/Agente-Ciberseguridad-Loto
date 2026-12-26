# Changelog

All notable changes to **Agente Ciberseguridad Loto** (`agente-loto`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
