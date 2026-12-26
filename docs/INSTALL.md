[English](INSTALL.md) | [Español](INSTALL.es.md)

# Local Installation

**Distribution classification:** Public package; private case data remains excluded

## Functional prerequisites

- Visual Studio Code and GitHub Copilot Chat or Cline configured to use the workspace.
- Python 3.10+ (standard library) for cross-platform installation and sync via `loto`.
- Windows PowerShell 5.1 only as legacy compatibility for `.ps1` scripts on Windows.

## Direct use with Copilot

Open this project's root as a workspace in VS Code. Agents, skills, governance, documentation, and scripts are already included and retain their relative paths; copying them to another directory is unnecessary. Confirm that the profiles appear in Copilot Chat.

## Direct use with Cline

Open the project root as a workspace and use the definitions in `.clinerules/agents`, `.clinerules/skills`, and `.clinerules/hooks`. Shared content remains in `.github`; after editing it, update and verify the mirror with the cross-platform CLI:

```bash
python -m loto editors check --root . --editor cline
python -m loto editors sync --root . --editor cline
```

On Windows, the legacy scripts `scripts\Sync-LotoClineRules.ps1` and `scripts\Test-LotoClineSync.ps1` remain available.

The project owner reports a successful manual test with Cline, LM Studio, a Hugging Face model, and Nemotron 3 Nano 4B. Configure provider, endpoint/model, and credentials in the host's local preferences; do not add tokens, private endpoints, or personal configuration files to the repository. No versions or parameters for the test were recorded, and this inference test does not validate the privacy hook.

## Cross-platform installation in another workspace (`loto install`)

From the package root, on Linux, macOS, or Windows (without requiring PowerShell 5.1):

```bash
python -m loto install --source . --workspace "./target-workspace" --profile Production --dry-run --all-editors
python -m loto install --source . --workspace "./target-workspace" --profile Production --all-editors
```

Default behavior:

- requires the target workspace to exist and checks every conflict before copying;
- cancels without modifying the workspace if any destination file already exists (unless `--force` is passed);
- creates only necessary internal folders;
- installs agents, skills, hooks, and workflows in `.github`, and a complete package copy in `.github/loto`;
- does not write outside `.github` except editor rule files when `--sync-editor` or `--all-editors` is requested.

On Windows PowerShell 5.1, the legacy script `scripts\Install-AgenteCiberseguridadLoto.ps1` (with `-WhatIf`) remains available.

`--force` / `-Force` permits overwriting conflicts, but requires human review, backup or version control, and a rollback plan. It is not the default.

## Manual installation for Copilot

Use `loto install` (or `Install-AgenteCiberseguridadLoto.ps1` on Windows) to keep references and the package copy together. Copying only `.github/agents` or `.github/skills` is not a complete installation. Then open or reload the workspace and confirm that the profiles appear. Operational validation of `loto install` on Linux/macOS hosts remains pending.

## Local document knowledge compendium lookup

The skill includes the collection authorized for this private project, its index, and Kali cards and snapshots. The installer copies this data into skills and `.github/loto`; review destination space, permissions, and rights. Do not publish or redistribute the content without additional authorization. The agent's `governance`, `docs`, and `scripts` paths resolve from `.github/loto`, not from the terminal working directory.

Consult the included portable indexes:

```powershell
$skill = ".github\skills\document-knowledge"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$skill\scripts\Search-DocumentIndex.ps1" -Query "how to use httpx" -IndexPath "$skill\knowledge\tool-references\guides-index.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$skill\scripts\Search-DocumentIndex.ps1" -Query "how to use nmap" -IndexPath "$skill\knowledge\tool-references\wsl-v2-index.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$skill\scripts\Search-DocumentIndex.ps1" -Query "nmap" -IndexPath "$skill\knowledge\tool-references\wsl-v2-index.json"
```

Historical JSON/OCR indexes may lack source hashes. The baseline checks later changes but does not prove historical correspondence; open the source document and confirm its content. `wsl-v1-index.json` is retained for historical comparison; WSL paths, versions, and hashes do not guarantee current state.

To regenerate the included card and snapshot indexes after editing:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Update-ToolReferenceIndexes.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Create -Classification Confidencial
```

To build a JSON/OCR index from user-supplied authorized documents, use `Build-DocumentIndex.ps1` with Tesseract and Poppler available or specified with `-TesseractPath`, `-PdfInfoPath`, `-PdfToTextPath`, and `-PdfToPpmPath`. Review omissions and regenerate the manifest afterward.

The following commands create additional indexes for other authorized collections outside the project; they do not replace the included index automatically.

Local requirements for extracting text from PDFs and images:

- Tesseract OCR, with required language data (for example, `eng` or `eng+spa`);
- Poppler (`pdfinfo`, `pdftotext`, and `pdftoppm`) for PDFs and scanned pages;
- Windows PowerShell 5.1; no additional PowerShell modules are required.

Executables must be in `PATH` or supplied with `-TesseractPath`, `-PdfInfoPath`, `-PdfToTextPath`, and `-PdfToPpmPath`. The user installs them from an approved source and provides paths; scripts do not access the Internet or download dependencies.

When installing the package or initializing the workspace, output includes `OcrDependencies` or `ocr_dependencies`: it checks the four executables and the `eng` model in the current Windows environment without installing or blocking project use if they are missing. To also check Spanish:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Test-DocumentKnowledgeEnvironment.ps1 -DependenciesOnly -OcrLanguages eng+spa
```

Diagnostics inspect executables available in `PATH` and Tesseract languages; they do not test OCR quality or guarantee that every program is needed for every file. Images require Tesseract; text PDFs require `pdfinfo` and `pdftotext`, while scanned PDFs also require `pdftoppm` and Tesseract. WSL and Windows have separate installations. After installing or changing environment variables, restart VS Code or open a new terminal. [Tesseract's official documentation](https://tesseract-ocr.github.io/tessdoc/Installation.html) explains models and links the UB Mannheim Windows installer.

Generate the index outside the repository and source folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Build-DocumentIndex.ps1 -SourceRoot "$env:USERPROFILE\Downloads\document knowledge" -OutputPath "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\document-catalog\document-catalog-content-index.json" -OcrLanguages eng
```

Search terms of interest; results include path and page when available:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Search-DocumentIndex.ps1 -Query "nmap service detection" -IndexPath "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\document-catalog\document-catalog-content-index.json"
```

Local verified-tool cards can be kept in a private folder separate from the compendium and queried with their own index:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Build-DocumentIndex.ps1 -SourceRoot "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\knowledge\kali-guides" -OutputPath "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\knowledge\kali-guides-index.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Search-DocumentIndex.ps1 -Query "how to use httpx" -IndexPath "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\knowledge\kali-guides-index.json"
```

These external paths are optional and distinct from included cards. Search output presents the indexed hash and `source_integrity`; a modified or missing source must not be cited as current. A matching hash verifies only the local file, not the version of a remote tool installation. Dated cards must be compared with the real environment and kept private. Do not interpret every name in a Kali or Parrot tool list as installed.

To inventory tools requested in an active Debian/Kali WSL distribution, with Python 3, `man`, and `dpkg-query` installed in that distribution, generate a new private empty directory:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Export-WslToolReferences.ps1 -Distribution kali-linux -OutputDirectory "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\knowledge\kali-wsl-references-v2"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Build-DocumentIndex.ps1 -SourceRoot "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\knowledge\kali-wsl-references-v2" -OutputPath "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\knowledge\kali-wsl-references-v2-index.json"
```

The first command rejects an existing directory: use another name for a new snapshot and preserve or archive the previous one; provide the new path when searching. Collection uses package metadata, `man -w`, and hashes of available manuals and package documents; it does not execute tools or copy manuals. Cards are dated references, not complete tutorials. Consult sources available in WSL when responding and compare hashes; if no suitable source exists or the tool is not found under that name, say so. The index is specific to the consulted distribution and does not prove Parrot coverage.

After adding or modifying sources, update only affected entries (SHA-256 comparison). The previous index copy is preserved as a `.bak.YYYYMMDDTHHMMSSfffZ` backup:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Update-DocumentIndex.ps1 -SourceRoot "$env:USERPROFILE\Downloads\document knowledge"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Test-DocumentKnowledgeEnvironment.ps1 -SourceRoot "$env:USERPROFILE\Downloads\document knowledge"
```

The first update of an old v1 index creates a hash baseline without reindexing documents or detecting historical changes. Missing sources remain inside the index and are reported; originals are not deleted. If a modified file exceeds limits or cannot be processed, update fails without replacing the previous index. Local diagnostics show dependencies, OCR languages, age, and discrepancies; they do not install or download tools.

Indexes contain derived text and are classified Confidential: the included copy is authorized only for the private project; do not publish or distribute it without rights review. OCR may lose labels, arrows, and visual relationships; open the original file to confirm context. Coverage is limited to existing collection materials. Search does not execute commands or grant authorization; for exact syntax, compare against the installed version's help.

## Controlled external lookup

- The original operational controls are included and queried with `Search-Catalog.ps1`. The included derived document knowledge index is for the private project only.
- For firsthand reading without text extraction, use the optional metadata inventory from a **legally authorized** document knowledge folder outside both the package and source folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Update-DocumentInventory.ps1 -SourceRoot "$env:USERPROFILE\Downloads\document knowledge" -OutputPath "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\document-catalog\inventory.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github\skills\document-knowledge\scripts\Search-Catalog.ps1 -Query "wireshark" -InventoryPath "$env:LOCALAPPDATA\AgenteCiberseguridadLoto\document-catalog\inventory.json"
```

- The script records paths, sizes, and hashes; it does not copy or analyze images or PDFs. The consulted collection declares no redistribution license. Do not add this metadata to a public repository.
- Vulnerability intelligence searches local sources first, then packaged skills/documentation, and finally Public Internet sources when the host has safe web tooling.
- The `data-visualization` skill is installed under `.github` and can generate Mermaid or local SVG. For SVG, use its input JSON and `New-DataVisualization.ps1`; it requires no browser or data transmission.
- The package does not include a browser, API client, or feeds. For an explicit request to validate a current vulnerability, the agent may automatically query general catalogs, the identified vendor, CERT/CSIRT, KEV, and EPSS over HTTPS using only Public identifiers after running the local filter; it must not send internal evidence or query unrelated vendors.
- Tools mentioned by agents are not part of the package. Their absence limits execution, not profile loading.
- Do not add secrets, evidence, or personal data to the package or external queries. This package copy is Confidential; each work record must be classified according to its content.

## WSL alternative to HexStrike

The user chooses WSL or HexStrike and agents apply `execution-coordination`. The target and action must be authorized; denials are not bypassed by changing channels. Installing the project does not install Kali or tools in WSL.

Configure and approve the common record described in [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.md). The template is delivered disabled and does not authorize destinations; the validator checks only structure and declared validity.

Starting with a greeting such as “Hello,” the main agent introduces itself briefly and starts guidance: it reuses the configured workspace or asks where to create it if none exists. The selected location contains templates and fictional examples, authorizations, results, and inventory; the project retains its path and folder language in `.loto-local\workspace.json`. Inside the project, the workspace must be under `.loto-local`; it may also be outside. `.loto-local` is excluded from the installer and package manifest and ignored by Git, but is neither encrypted nor have its permissions restricted automatically.

An absolute external folder is valid even on the same drive as the project; it does not need to be inside `.loto-local`. Write permission is required; links are rejected and locally available CLOUD points are accepted. If the agent continues to request an internal subfolder, verify that it is using the current package and reload VS Code; an earlier installation contains independent copies that must be updated.

After workspace selection, the agent asks what to do if the task is not yet stated and explains relevant templates. It guides every step in plain language and requests only the next necessary datum. It may assist completion using answers supplied by the user, but does not sign or invent authorizations. A template is not required for an informational query. Host permissions, tool availability, and target authorization remain necessary where applicable.

All profiles share proactive guidance for questions, skills, inventory, and execution: they reuse context, anticipate needs, present relevant options, and report observed status during delays or errors. These are instructions for the agent, not a guarantee of host behavior. For a new workspace the wizard asks for `Lab` or `Production` unless already selected. In manual use `-Profile` selects it; a new workspace defaults to `Production` if omitted. When a new workspace is initialized without `-Profile`, the wizard asks whether to use `Lab` or `Production` and displays the selected policy. Installation and initialization show the profile, its description, and the effective policy in their JSON output so the user can verify it before continuing. To change it for the same workspace, run the initializer with its existing path and `-Profile Lab` or `-Profile Production`; other fields are preserved. `Lab` enables broad automation only inside an isolated, authorized, and reversible laboratory; it does not authorize production or third-party systems. `Production` keeps per-operation validations and approvals. `authorization_mode` reports the applicable regime, and the agent must stop when laboratory conditions or required approvals are missing.

The agent uses the explicitly chosen language or infers it from a clear greeting; if unclear, it asks. It explains the choice before creating folders. In Spanish, folders are named `plantillas`, `autorizaciones`, `resultados`, `inventario`, and `historial-chats`; in English, `templates`, `authorizations`, `results`, `inventory`, and `chat-history`. Under `inventario` or `inventory`, it also creates `dfir`. Every folder name is lowercase. The stored language determines later paths even if the conversation changes language. Template names and content are not translated. In manual use, `-Language es` or `-Language en` selects folders; if omitted for a new workspace, Spanish is used.

The template folder receives seven DOCX forms, three JSON/YAML templates, and Mermaid examples. Authorizations receive a completed DOCX with a fictional OWASP ZAP case; real approvals and authorization records remain there. In results, agents store case reports, execution logs, outputs, sanitized evidence, and hashes, unless the user indicates another location. Examples are not approvals. The JSON record is delivered disabled and the agent guides completion with real data.

Under `inventario` or `inventory`, the user may save documents, emails, images, or CMDB exports for local queries. Only relevant files compatible with available tools are read; the agent reports errors and does not execute content. There is no automatic indexing, verification, encryption, or permission management; control sensitive data and access.

Reinitializing an existing workspace adds missing files without overwriting or deleting prior ones; old copies remain where they were. An existing inventory folder with uppercase characters is renamed to lowercase while preserving its content. If a case requires evidence, a subfolder may be created inside its results folder, without imposing additional folders on every user.

To change the workspace later, ask the agent and confirm the new path: the initializer accepts `-ChangeWorkspace`. It does not move or delete files from the previous workspace.

## Local laboratories

To inventory VirtualBox machines and Vagrant boxes and prepare Ubuntu or Windows laboratories, see [VAGRANT-LABS.md](./VAGRANT-LABS.md). With confirmation, the agent may install Vagrant and VirtualBox if missing and deploy machines. The user installs external DFIR tools and provides their paths.

## Local forensic analysis

The DFIR profile asks only for missing data: target, authorization, verified copy, format, destination, and tool. Before executing external software, it requests confirmation for the specific operation; see [`dfir-evidence`](../.github/skills/dfir-evidence/SKILL.md) controls.

`scripts\New-DfirToolInventory.ps1` inventories candidates by extension without executing programs or opening archives. `-Paths` specifies authorized absolute paths and `-OutputPath` specifies a new file outside sources; `-MaxDepth` and `-MaxFiles` limit traversal, while `-ReadVersion` and `-ComputeHash` are optional. `partial`, incidents, and omitted directories require review. The inventory may reveal private names and paths: the folder does not encrypt or configure permissions.

The initializer restores previously saved JSON reports in the project's `.loto-local\dfir-reports` to `inventario\dfir` or `inventory\dfir`, without copying executables or overwriting files. If an existing file differs, it returns `initialized_with_conflicts` and its path. The agent saves new restorable reports there first and then runs the initializer to copy them to the workspace. External modifications are not synchronized automatically, and results in other folders are not backed up. `.loto-local` is unencrypted and excluded from Git, manifest, and installer; a standalone installation does not receive those reports automatically.

`scripts\Invoke-DfirFileInspection.ps1` accepts `-InputPath`, `-OutputPath`, and `-Format metadata|text|eml|evtx`. It operates on a file copy, does not overwrite output, and records SHA-256 before and after; it accepts `-WhatIf`. Text and EML require UTF-8 and cannot exceed 10 MiB. EML exports headers only without decoding; EVTX uses `Get-WinEvent` and `-MaxEvents` from 1 to 1,000 (100 by default). PCAP, E01/RAW, RAM, and commercial formats require compatible external tools and approval; they are not analyzed by this script. The EVTX reader has not been tested with every file or Windows version.

## SOC triage use

The Loto Cybersecurity Agent routes alerts and response to `soc-incident-triage` and the Blue Team profile. For inert text and indicator extraction, use `safe-threat-deobfuscation`; DFIR participates when evidence must be preserved. `soc-specialist-committee` structures a review with disagreements before high-impact decisions, but it does not execute actions or replace human approval.

For a complete technical case with suspicious content, the order is static deobfuscation → SOC triage → committee before a high-impact recommendation. Without suspicious content, begin directly with triage. For a point request—for example, classifying an alert—the corresponding skill may be used without invoking every other skill.

`Extract-StaticIndicators.ps1` and `Measure-SocSeverity.ps1` run locally with PowerShell 5.1. They require no Python, execute no samples, and use no network. Treat IOCs as candidates and the score as guidance; use the institutional matrix, record uncertainty, and review `docs/VALIDATION.md` before testing.

## Word templates and governance

Microsoft Word is not required to verify the package. DOCX files are standard OOXML and are validated with `scripts\Test-Docx.ps1`. Word may later be used to complete an approved working copy.

Keep `docs/word-templates` and `governance` together. Templates are used when the organization or task requires them; they are not necessary for every coordinated execution. Consult [`SCAN-REQUEST-PROCEDURE.md`](../governance/SCAN-REQUEST-PROCEDURE.md). Package installation grants no authorization over assets.

## Rollback

If installed in a new workspace, close VS Code and remove only copied files under `.github`, including `.github/loto`. If prior files existed or `-Force` was used, restore the backup or revert through version control. Rollback requires review by the workspace owner.
