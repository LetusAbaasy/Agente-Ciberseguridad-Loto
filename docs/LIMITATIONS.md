[English](LIMITATIONS.md) | [Español](LIMITATIONS.es.md)

# Limitations and Human Decisions Pending

**Distribution classification:** Public package; private case data remains excluded

## Technical limitations

- Effective loading of agents and skills depends on the VS Code, GitHub Copilot, or Cline version and configuration. The project owner reports a manual Cline test with LM Studio, Hugging Face, and Nemotron 3 Nano 4B; versions and parameters are unknown, and the package cannot reproduce the local configuration automatically.
- `.github/agents` and `.github/skills` are the canonical source. The synchronizer generates Cline mirrors; parity testing detects drift but does not establish that the host loads every profile or skill. Actual invocation depends on host capabilities, permissions, and configuration.
- Native delegation depends on the host, and local handoff depends on Windows write access and ACLs; locks and reviews only coordinate processes that use `Invoke-LotoHandoff.ps1`. Path checks are not atomic against concurrent external changes. Handoff does not encrypt files, does not guarantee they are free of secrets, and can only be saved to an approved destination.
- `Test-LotoExternalIndicator.ps1` does not intercept or block arbitrary host calls. `public_confirmed` is a classification supplied by the operator or agent, not independent provenance or authorization proof; correct classification and configured internal domains must be checked before requesting approval.
- The WSL bridge executes separate arguments but is not a sandbox: it does not verify that the program respects the target, declared limits, or output format. Terminating `wsl.exe` does not guarantee termination of processes inside WSL. Approvals, versions, and origin are statements, not authentication; MCP integration and one-click tasks are not implemented.
- The Copilot hook attempts to filter only `web_fetch` when executed by the host; it does not intercept shell, processes, other MCP tools, or unrelated tools. The Cline hook `.github/hooks/PreToolUse.ps1` (mirrored to `.clinerules/hooks/PreToolUse.ps1` via `loto editors sync --editor cline`) and the `loto privacy hook --host cline` subcommand filter outbound URLs locally and return `cancel: true` for private IPs, internal domains, credentials, query strings, or fragments; they do not intercept shell or tools without URLs. The reported Cline/LM Studio/Hugging Face inference test does not validate hooks. Before every external query, classify and minimize data, show the indicator and destination, and obtain applicable approval; syntax does not prove public provenance. A hook timeout may permit the call; it is not a firewall.
- `Invoke-LotoPublicQuery.ps1` covers only HTTPS GET for an indicator passed as a parameter; it does not intercept other tools or replace host output controls. Prior DNS checking does not pin the address used by HTTP and it may change before connection; TLS validates the provider name. The source path and provenance must be reviewed before sending, and the response may contain untrusted content.
- Diagnostics indicate present definitions, not loaded agents, and incorporate HexStrike health only when the host provides a response. It can reuse up to 16 DFIR paths stored with a private ACL; disconnected drives are reported. The report contains paths but establishes neither ACL nor encryption. Available disk space and directory readability do not guarantee write permission.
- The inventory index duplicates text in a local JSON with a private, unencrypted ACL. It accepts UTF-8 TXT, LOG, CSV, JSON, XML, and EML, with size limits and partial coverage. It compares found text to the current source but neither authenticates the complete index nor guarantees detection of omissions or concurrent changes. It does not execute files or send content.
- Portable backup uses `age` and a Loto-specific format. The encrypted file is verified through decryption and hashes; besides synthetic plugin tests, a real copy and restoration were verified with interactive input on Windows. Restore writes decrypted content to a private-ACL temporary folder, then renames it on completion; it does not preserve original ACLs, alternate streams, or all NTFS metadata. It does not protect the original or guarantee consistency against concurrent external changes. If the approved location cannot support the required ACL, it fails. Protection depends on the password and its retention; an empty password may cause `age` to generate and display one.
- Hand-offs are stored in the case private folder and marked for purge after applicable retention, 30 days of inactivity by default. Purge requires confirmation and does not delete reports or evidence. Existing DPAPI backup protects only the local copy, depends on the same user/machine, does not protect the original, and does not replace an independently recoverable backup.
- Windows PowerShell 5.1 is used for self-contained installation and validation on Windows via `scripts/Install-AgenteCiberseguridadLoto.ps1`. The cross-platform `loto install` subcommand (`src/loto/installer.py`) complements that script to install workspaces on Linux, macOS, and Windows without requiring PowerShell 5.1; real execution on Linux/macOS hosts remains pending operational validation. Copying only agents or skills leaves dependencies behind.
- Tools mentioned by profiles—SIEM, EDR, firewalls, AXIOM, FTK, ZAP, Burp, and others—are not included. Validate them locally before asserting syntax or capability.
- The project may retain JSON/OCR indexes derived from locally supplied documents; verify provenance, accuracy, classification, and licensing before distribution.
- The local inventory records paths, sizes, and hashes; it does not contain source commands, copy their content, or guarantee that sources are complete or current.
- Exact syntax must be confirmed using the installed version and help. No catalog can guarantee that a command “does not escape” as tools evolve.
- Local search queries included cards and snapshots. A hash confirms only that the local card matches the index, not that a remote installation retains the same version. Indexes do not guarantee coverage of every Kali or Parrot command.
- The document knowledge index was migrated from a version without hashes: the current baseline does not verify that historical OCR extraction matches the current original. New extractions record source hash and method per fragment; historical provenance remains `unknown`. Always check the file or page before citing.
- Some document knowledge images exceed Pillow's preventive size limit: six generate warnings and three exceed the default error limit. Size does not prove maliciousness, but decoding or OCR may consume substantial memory; do not disable limits without assessing resources and risks.
- Optional WSL inventory records tool references, versions, and hashes of available manuals but neither copies manuals nor queries every name variant. It uses Python 3, `man`, and `dpkg-query` from the indicated distribution; it does not test availability in other distributions or guarantee a tutorial for tools without a local manual.
- Vulnerability intelligence contains no current feeds. Search in this order: local sources, packaged documentation, and external Public sources; fail closed when the host cannot provide safe web querying or primary sources cannot confirm a datum.
- Public KEV, EPSS, and NVD updates require approval; Windows scheduling is experimental and has been tested only by simulation. Local enrichment does not authenticate the provider or confirm affectedness; DNS checking does not prevent every possible resolution race.
- `scripts/New-SecurityAssessment.ps1` converts assessment 1.1 JSON, JSON with `findings[]`/`indicators[]`, standard-column CSV, SARIF, Nmap XML, Nessus, Burp XML, Wazuh JSON/JSONL alerts, BloodHound JSON v5/v6 subsets, explicit Legion headless JSON, OpenVAS/GVM XML, OWASP ZAP JSON, Nuclei JSONL, Trivy JSON vulnerabilities, IoC text, and EML. Variant coverage is partial and tested only with synthetic examples. Trivy results containing secrets, configurations, or licenses are rejected; it does not automatically interpret arbitrary PDF/DOCX or private formats.
- A valid Nmap XML with no open ports is imported conservatively as a verifiable empty-coverage record (`record_type: "empty-coverage"`, `severity: "not_determined"`). Absence of open ports does not prove safety, closure, full coverage, or lack of vulnerabilities; keep the original XML and review it manually.
- The importer is passive and local: it does not launch scanners, visit URL/targets, or query IoC providers. External lookup requires confirmation for each query, and only an authorized Public indicator may be sent.
- The generator permits outputs outside the package or inside `.loto-local`, rejects other internal paths and links, and accepts locally available CLOUD points. `.loto-local` is excluded from the project manifest and installer; `.gitignore` neither encrypts nor guarantees privacy. Optional backup encrypts only the copy with DPAPI for the current user and machine; it does not protect the original or provide recovery independent of the machine. Permissions, retention, and approved location remain system- and operator-dependent.
- CVSS v3.1 is calculated from a complete base vector and compared with the input score. CVSS v4.0 is imported from a source; EPSS and KEV require source values or approved external lookup. ATT&CK/SSVC are not inferred from text alone. Adjusted risk, owner, and SLA require owner context and policies.
- EML review is limited to available headers/results and local indicator extraction. It does not verify mailbox existence, send mail, query DNS automatically, or by itself determine whether a message is malicious.
- The DFIR inventory identifies candidates by extension, not every program or its compressed contents, licenses, signatures, or operation. Its output contains private paths. Local DFIR analysis extracts metadata, UTF-8 text, EML headers, or limited EVTX events; it does not process complete MIME, PCAP, E01/RAW images, RAM, or private commercial formats. EVTX is tested with a simulated reader; real compatibility depends on the record and Windows. None of these operations encrypts results or replaces chain of custody.
- DFIR inventory recovery restores only JSON previously saved in `.loto-local\dfir-reports`; it does not synchronize external changes, restore programs, or include data in standalone installations, Git, or the manifest. Protect and back up that private folder separately.
- The package does not include a persistent MITRE ATT&CK collection. Reproducible group and TTP searches require an official STIX 2.1 bundle preserved by the operator with date and SHA-256, or a safe host HTTPS query to official sources.
- An ATT&CK relationship confirms an association in the collection consulted; it does not by itself prove attribution for an incident, observed execution, or defensive coverage.
- ATT&CK scripts validate structure, objects, relationships, tactics, and ten-step sequences; they do not replace analytical review, case telemetry, or detection validation in SIEM/EDR.
- Each vulnerability analysis generates a modern PDF from Markdown using the included PowerShell exporter. It renders headers, classification, headings, paragraphs, lists, quotes, code, tables, and pagination with standard PDF fonts and WinAnsi encoding. It does not include remote images, arbitrary HTML, external fonts, or tagged PDF/UA accessibility.
- Mermaid depends on the renderer available in VS Code/Copilot; if the host does not render it, the source remains valid and reviewable but must be exported with an approved corporate tool.
- The local SVG generator supports bars, lines, pie, heatmap, and funnel. It does not implement interactive dashboards, web telemetry, individual tracking, geographic maps, or formal UML rendering.
- Rule validation is structural; it does not replace compilation or testing on the real platform.
- Secret and marker search is heuristic and requires human review.
- The SHA-256 manifest is not a digital signature or legal chain of custody.
- The manifest, installer, package validator, indexer, and generator accept locally available CLOUD points and reject links; other tools retain their own controls and may reject them. Path checks are not atomic against concurrent changes.
- DOCX validation confirms OOXML structure and minimum visible fields; it does not check identity, signatures, approver authority, content accuracy, or validity.
- YAML validation checks a minimal static template and does not replace a complete YAML parser or cycle record.
- The general authorization record is a modernized template with empty fields and does not establish authorization by itself. The OWASP ZAP example retains synthetic data and does not authorize execution.
- No DOCX or YAML executes Nmap, HTTPX, Nuclei, HexStrike, or another tool; active testing requires a current record and governance controls.

## Excluded components

- Experimental canvas: requires Node.js and an unversioned SDK in the source.
- Original Python scripts: replaced by PowerShell 5.1 to avoid another runtime.
- Third-party repositories and their Git histories are excluded; document knowledge images and PDFs are included only for the declared private use.
- Personal data, secrets, evidence, general Downloads files, and Restricted content.
- Persistent feeds, remote catalogs, ATT&CK collections, connectors, binaries, and external packages. One-off queries to Public sources depend on host-safe web tools.

## Human decisions pending

1. Review and approve every Public release of the package.
2. Confirm compatibility with the corporate VS Code/Copilot version.
3. Review conflicts before using `-Force` during installation.
4. Review any catalog expansion for licensing, originality, and classification.
5. Approve web tools and domains for Public sources that may be used when local or packaged evidence is insufficient.
6. Validate rules and changes on real platforms before production.
7. Designate owner, requester, approver, custodian, and reviewer for each cycle.
8. Approve location, access, retention, distribution, and deletion of Confidential records.
9. Define the corporate mechanism for valid signing/approval and revocation.
10. Approve limits, window, telemetry, safe stop, and rollback before any active test.
11. Decide whether the governance documents created in the package will be canonical, since no pre-existing template was found in the local `.github` reference.
