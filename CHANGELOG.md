# Changelog

All notable changes to **Agente Ciberseguridad Loto** (`agente-loto`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
