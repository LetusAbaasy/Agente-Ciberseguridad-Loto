[English](AUDIT-REPORT.md) | [Español](AUDIT-REPORT.es.md)

# Loto Cybersecurity Agent Audit Report

**Historical report classification:** Public; the current project is Confidential and private.  
**Scope:** local `.github` reference in read-only mode and `Agente-Ciberseguridad-Loto` package.  
**Method:** inventory, hash comparison, reference review, minimization, dependency substitution, and offline validation.  
**Public lookup for this update:** the `mitre-attack` organization and `attack-stix-data` and `attack-data-model` repositories were verified using safe host tools; the STIX collection was neither downloaded nor incorporated.

> This report records previous audits. The current private project includes third-party Mindmaps with the operator's declared authorization for private copying, indexes, and Kali observations. The statements and counts below describe the previous state, not approval for current publication. See [LIMITATIONS.md](LIMITATIONS.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Current project state

The current state, distinct from the historical checks listed below, contains 10 profiles and 17 skills. It includes additional importers, GRC/CTI/CloudSec profiles, Cloud/Active Directory/compliance skills, diagnostics and inventory, handoffs, portable backup, historical comparison, local intelligence, and a prepared WSL bridge.

Actual loading in VS Code/Copilot, complete hook integration, automatic execution of scan adapters, recurring real downloads, and Linux/macOS portability are not approved or verified by this report. Consult [VALIDATION.md](VALIDATION.md) and [LIMITATIONS.md](LIMITATIONS.md) for the current operational state.

## Private-project update

- 505 Mindmap files authorized for private copying were incorporated, excluding the original Git history. Their SHA-256 hashes were compared with the originals.
- The `mindmap-knowledge` skill includes a portable collection index, 52 cards, and two snapshots of 159 WSL references each. Indexes are verified against their local sources.
- OCR extraction preserves 3,753 fragments from 425 sources; three extensionless files were recorded as unsupported. It was migrated from an older index without hashes: the baseline detects later changes but does not guarantee historical OCR correspondence; originals must be reviewed.
- Local structural validation checked 104 PDF files with pypdf and 317 images with Pillow. Three additional images exceeded Pillow's pixel limit; their blocks and PNG CRCs were verified without decoding. Six others generated size warnings. These tests are neither visual review nor proof of absence of malicious content.
- `wsl-operations` provides an alternative when MCP does not expose a capability, without bypassing denials or governance gates. In that historical review, seven agents referenced it.
- Installation and effective loading on a Copilot host, distribution rights beyond declared private use, and validity of WSL observations require human review.

## Historical public-preparation state

The source package is prepared for Public distribution under Apache-2.0. `NOTICE`, `CITATION.cff`, and `docs/PUBLICATION.md` attribute original material to Sergio Martinez (`@LetusAbaasy`) and link the repository. That license covers only original material with verifiable rights; it does not turn notices or acknowledgments into permission to redistribute third-party material.

In that review, the local Mindmap collection had no verifiable license, so its files and metadata were excluded from the planned public package. The current private copy is governed by the operator's declared authorization and the limitations stated at the beginning of this report.

Records produced using templates must be classified according to their content and may be Confidential or Restricted. Source-repository Public status does not reduce controls over those records.

The comparison with Cloudflare `security-audit-skill` is recorded in [`SECURITY-AUDIT-INTEGRATION.md`](SECURITY-AUDIT-INTEGRATION.md). It is complementary for deep code audits but was not imported: it adds Node.js and requires an operating-system sandbox that this package does not provide. The persistent harness is unnecessary for the current workflow.

## Historical audit summary

The initial audit recorded seven agents and seven skills. The 2026-11-26 addendum documents an eighth referenced skill. APT group and TTP intelligence was added with validation against MITRE ATT&CK STIX, a ten-step schema per technique, and offline scripts without incorporating an obsolete dataset. Python, Node, browser, remote-feed, and out-of-package-path dependencies were replaced with PowerShell 5.1 scripts, local sources, and relative paths. It also added a numbered general authorization record, a synthetic OWASP ZAP specialist example, seven OOXML templates for the controlled cycle, local governance, and offline validators. The latest expansion versions the assessment as 1.1 and structures every finding identification, risk, asset, reproduction, exploitation, remediation, and governance field. The observation that Copilot was the only compatible host corresponds to that historical audit: commit `5ab6c29` later added Cline files. The owner reports manually testing Cline with LM Studio, Hugging Face, and Nemotron 3 Nano 4B; that test does not automatically validate hooks or privacy controls. Microsoft Word is not required to validate DOCX files.

## Findings and treatment

| ID | Severity | Fact | Treatment |
|---|---:|---|---|
| LOTO-001 | Medium | The original canvas imports a Node SDK without a reproducible manifest or pinned version. | Excluded; unnecessary for the seven agents. |
| LOTO-002 | Medium | The local Mindmap material did not declare a verifiable license. | Excluded files and derived metadata during public-preparation work; retained original operational controls and optional local inventory generation. |
| LOTO-003 | Medium | Installation and validation required Python; PDF export required a browser. | Replaced with Windows PowerShell 5.1 scripts; added local PDF export without browser, Office, or external converter. |
| LOTO-004 | Medium | Vulnerability intelligence requires current sources, but exclusively local mode could not validate package-absent data. | Implemented staged resolution: local → packaged documentation → external Public source; limited egress to Public identifiers over HTTPS and failed closed without primary evidence. |
| LOTO-005 | Low | Assessment and documentation contained absolute paths from the source machine. | Converted to `local:` identifiers and internal relative paths. |
| LOTO-006 | Low | No installer existed without a default-overwrite behavior. | Added conflict preflight, `-WhatIf`, and explicit `-Force`. |
| LOTO-007 | Informational | Skill templates contain instructional placeholders. | Validator detects and classifies them as intentional warnings. |
| LOTO-008 | High | No complete documentary cycle existed for request, scope, execution, evidence, findings, and closure. | Added seven Word templates, index, and usage matrix. |
| LOTO-009 | High | A DOCX could be mistaken for sufficient authorization for an active test. | Added `scan-request.template.yml`, local record, and governance gates; only `nmap-tcp-connect-version` and `httpx-probe` are initially enabled. |
| LOTO-010 | Medium | No DOCX validation existed without Office. | Added ZIP/OOXML, XML, macro-absence, and minimum-field validation with local PowerShell/.NET. |
| LOTO-011 | Medium | The local `.github` reference lacked the expected YAML/governance. | Created a minimal package-native version; its adoption as canonical source awaits human decision. |
| LOTO-012 | High | The agent mentioned ATT&CK but could not search APT groups, verify group → technique relationships, or require uniform TTP sequences. | Added `threat-actor-intelligence`, JSON schema, local STIX search, mapping validator, and steps 1–10 for every technique in reports, terminal, hunting, incidents, and exercises. |
| LOTO-013 | Medium | Agents lacked a common layer for diagrams, mind maps, charts, or aggregated behavioral analytics. | Added `data-visualization`, Mermaid templates, JSON schema, local SVG generator for five formats, and privacy, quality, and traceability controls. |
| LOTO-014 | Informational | Code-audit analysis lacked a persistent ledger and structured independent findings validation. | Assessed Cloudflare `security-audit-skill`; documented compatibility, limits, and reasons to retain it as an optional reference without importing code or changing dependencies. |
| LOTO-015 | Medium | The findings schema and report did not structure CAPEC, SSVC, per-finding ATT&CK, severity adjustment, complete asset context, exploitation, or governance fields. | Migrated assessment to 1.1 with mandatory blocks, justified unknown values, reference validation, and negative tests; the Word report now contains all requested sections. |

## Historical package components

- 7 definitions under `.github/agents`.
- 11 skills under `.github/skills`, including three SOC triage, static deobfuscation, and specialist-review skills.
- Assessment schema, ATT&CK schema, and original operational controls. Mindmap catalogs and inventories are not distributed without verifiable permission.
- PowerShell scripts for installation, OOXML generation, PDF export, SVG visualizations, package/assessment/rules/DOCX/governance/SOC validation, manifesting, and local inventory generation.
- README, INSTALL, VALIDATION, LIMITATIONS, AUDIT-REPORT, template index, assessment, and manifest.
- Modernized authorization record, synthetic OWASP ZAP example, and 7 new OOXML DOCX templates.
- `scan-request.template.yml` template and four governance documents.
- License, notices, citation, publication guide, and Cloudflare integration assessment.
- OOXML generator and DOCX/governance PowerShell validators.

The exact inventory, size, and SHA-256 values are in `MANIFEST.sha256.json`.

## Historical verification of the Public package

Validated with Windows PowerShell 5.1.26100.9818:

- `Test-Package.ps1`: `validated`; 7 agents, 11 skills, 74 files, 21 PowerShell scripts, 0 Python/Node files, and 0 errors. Remaining warnings are documented instructional markers in `SKILL.md`.
- `Test-Assessment.ps1`: `validated`, with no errors or warnings.
- The package ran and validated `Test-Governance.ps1`, `Test-MindmapKnowledge.ps1`, `Test-Docx.ps1`, `Test-PdfExport.ps1`, `Test-Visualization.ps1`, and `Test-SocTriage.ps1`.
- `Update-Manifest.ps1`: SHA-256 verified for 73 working-tree files; `Pública` classification, human review required, no `.git` paths or derived Mindmap metadata.
- Windows PowerShell 5.1 parser accepted all 21 scripts.
- A GitHub Actions workflow was added to run validation on Windows PowerShell; it was not run remotely from this local tree.
- The Cloudflare review was static and pinned to a commit. GitHub reported successful CodeQL for that commit, but the external project's Node.js tests were not executed.

The 1.1 schema requires for each finding CVE/CWE/OWASP/CAPEC identifiers, CVSS/EPSS/KEV, SSVC, asset and controls, ATT&CK, analysis and evidence, exploit intelligence, scope and false positives, inherent/adjusted/residual risk, remediation and retest, owner/SLA/status/ticket, compliance, and traceability. Assertions that cannot be made are recorded with status and justification; they are not populated with fictional data.

Actual loading in VS Code/Copilot, visual DOCX review, and human inspection of Git history and releases before publication remain pending.

## Justified exclusions in the historical package

- Experimental extension Node/SDK dependency: excluded from the self-contained package.
- Python scripts: unnecessary additional runtime.
- HTML/CSS rendering and remote content: browser, Office, and external converters excluded; the included native renderer produces a modern PDF from Markdown without executing HTML or loading external resources.
- Persistent ATT&CK STIX collection: excluded to avoid stale data and preserve portability; the operator may supply a dated and hashed official bundle.
- Mindmap files and metadata: excluded due to lack of a verifiable license.
- Personal data, secrets, evidence, general files, or Restricted content: out of scope and not copied.

## Historical validation of the previous package

The following results document a prior state and do not represent validation of the current private project. Use the current [`VALIDATION.md`](VALIDATION.md) workflow and GitHub Actions workflow to check each change.

- Syntax analysis: 17 PowerShell scripts with no errors.
- PDF export: multipage PDF 1.4, corporate header, classification, typographic hierarchy, lists, quotes, tables, code blocks, accents, footer, `startxref`, and SHA-256 validated without external dependencies.
- Visualization: SVG bar, line, pie, heatmap, and funnel validated; safe XML, classification, source, absence of external resources, hash, and negative inconsistent-heatmap test.
- Assessment: validated with no errors.
- Mindmap catalog and inventory: locally tested and excluded from the Public package of that state due to lack of verifiable license.
- Installer: 28 files copied to a temporary destination, including PDF components and complete visualization skill under `.github`.
- Conflict: second installation without `-Force` failed and left the count unchanged.
- Package validator: 7 agents, 7 skills, 0 Python files, 0 Node.js files, 0 errors.
- ATT&CK intelligence: 55,277,605-byte official Enterprise ATT&CK bundle and SHA-256 `539A843A7B53ED9749740B2123DDDAE3726B1A4831841C32ACA740B011B910B5`; APT29/G0016 search returned 66 techniques; G0016 → T1003.002 ten-step mapping validated; negative test failed closed.
- 10 DOCX: ZIP/OOXML and main XML verified; 7 new templates with minimum fields and no macros.
- 2 exact copies: SHA-256 matched external originals at copy time.
- Governance: exact YAML name, files, and minimum keys verified.
- Manifest: created and verified after changes were finalized.

Functional testing in VS Code/Copilot, visual review in Microsoft Word, and approval of the canonical governance source remain pending with the target team.

## Confidence and residual risk

- **High:** inventory, relative paths, JSON, PowerShell scripts, links, and hashes.
- **Medium:** installer behavior in corporate Windows environments with specific policies.
- **Not locally validated:** loading agents in the corporate Copilot version.

Review of every Public release, overwrite behavior, production use, active tests, and risk acceptance require human decision.

## Addendum: HexStrike operational knowledge

**Date:** 2026-11-26  
**Classification:** Public  
**Public source consulted:** `0x4m4/hexstrike-ai`, v6.0, commit `d689933ff579d839c676c82b231f8e98326c5f04`; static review of README, MCP client, Flask server, and dependencies.  
**Confidence:** High for behavior visible in that commit; exposure, configuration, and runtime version were not determined by code review.

- Added the eighth skill `.github/skills/hexstrike-operations/SKILL.md` for architecture, MCP use, REST API, health interpretation, upstream/runtime discrepancies, deployment, and safe implementation.
- Loto, Red Team, and AppSec reference it for HexStrike-related tasks.
- The skill records snapshot facts: Flask bound to `0.0.0.0`, generic command endpoint executed with `shell=True`, Python execution and file/process-management functions, and absence of authentication middleware in reviewed files. Exposure of a real instance was not verified; impact depends on network and configuration.
- This package's governance continues to disable HexStrike for active actions. The skill does not enable scans or replace human authorization.
- `Test-Package.ps1` detects `ReparsePoint` and the validator policy is not weakened to ignore links.
- A hydrated local package copy passed `Test-Package.ps1`: 7 agents, 8 skills, 64 files, zero errors; only expected instructional-marker warnings remained. The copy's manifest was verified, and after copying it to the OneDrive package, direct size/SHA-256 comparison confirmed 63/63 files. Official validator execution directly on the OneDrive folder remains limited by `ReparsePoint` attributes.

## Historical addendum: SOC triage and safe static analysis

- `soc-incident-triage`, `safe-threat-deobfuscation`, and `soc-specialist-committee` were integrated as local skills. The coordinator and Blue Team route by request type; DFIR uses static analysis only on authorized copies.
- `Extract-StaticIndicators.ps1` and `Measure-SocSeverity.ps1` are local PowerShell 5.1 tools: static analysis limited to inert text and a support score with seven weighted factors. They do not execute samples, use the network, or emit decoded content.
- SOC tests were added for transformations and indicator extraction, limits, malformed input, and five score bands; committee perspectives are not presented as real specialist participation and do not replace human decisions.
- The coordinator requires static deobfuscation → SOC triage → committee for complete cases with suspicious content; `Test-Package.ps1` validates references and that order.
- Remote enrichment remains optional, read-only, and limited to Public indicators; artifacts are not uploaded and internal data is not exposed.
- `Test-SocTriage.ps1` validated 30 utility and limit cases; `Test-Assessment.ps1` validated the assessment with no errors.
- A hydrated local copy passed `Test-Package.ps1`: 7 agents, 11 skills, 70 files, 20 PowerShell scripts, zero Python/Node, and zero errors; warnings correspond only to anticipated instructional markers. Execution on the OneDrive folder remains limited by `ReparsePoint` attributes, rejected by design.
