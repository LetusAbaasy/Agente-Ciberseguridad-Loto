[Español](KNOWLEDGE-LIBRARY-OPERATIONS.es.md) | **English**

# Knowledge Library operations

This guide documents the local, approval-gated feed workflow implemented by [`scripts/loto_feed_update.py`](../scripts/loto_feed_update.py). It does not grant authorization to access systems or change retention policy.

## Locations and scope

The workspace language determines the library path:

- English: `.loto-local\inventory\library`
- Spanish: `.loto-local\inventario\biblioteca`

Use the path resolved by the workspace configuration; do not create a second language-specific library. The updater accepts an existing destination outside the package or under `.loto-local`; it rejects other package paths.

The configured public sources are exactly:

| Name | URL |
|---|---|
| CISA Known Exploited Vulnerabilities (KEV) | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| EPSS current distribution | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` |
| NVD CVE API 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` |

The updater validates HTTPS, public DNS, approved redirects, size/time limits, and catalog freshness. NVD is paged and may take longer or encounter provider quotas.

## Chat history and approval

Before an Internet request, review `chat-history` (English) or `historial-chats` (Spanish) when available. Reuse only previously prepared context: sources, destination, scope, restrictions, and purpose. History reduces repeated questions; it is not proof that the current request is approved. It cannot approve a new source, destination, redirect, data use, or recurring schedule. Obtain current approval for the requested operation.

A one-time download requires explicit approval for the selected sources, destination, and any exact redirect. A recurring Windows schedule requires separate approval for recurrence, sources, redirects, destination, task name, and time. Scheduling is Windows-only, daily, experimental, and not created during installation.

## Prepare, update, and purge

`prepare` is a no-network preview and prints the selected sources, destination, transmitted request description, and whether approval is required:

```powershell
python scripts\loto_feed_update.py prepare --output .loto-local\inventory\library --sources kev epss nvd
```

After reviewing the output and granting one-time approval, `update` downloads and atomically publishes a new `snapshot-YYYYMMDDTHHMMSSZ-xxxxxxxx` directory:

```powershell
python scripts\loto_feed_update.py update --output .loto-local\inventory\library --sources kev epss nvd --approve-download
```

Use `--approve-redirect <exact-https-url-without-query>` only for a redirect that was reviewed and approved. The request sends catalog GETs, not indicators, assessments, evidence, credentials, or chat history; the provider can observe the client IP and ordinary request metadata.

`purge` is a dry run unless `--approve-delete` is supplied:

```powershell
python scripts\loto_feed_update.py purge --output .loto-local\inventory\library
python scripts\loto_feed_update.py purge --output .loto-local\inventory\library --retention-days epss=30 --retention-days nvd=30 --retention-days kev=90 --approve-delete
```

Defaults are EPSS 30 days, NVD 30 days, and KEV 90 days. The purge protects the newest valid snapshot overall and the newest valid snapshot containing each source. It rejects links, junctions, malformed snapshot names, and unsafe entries. Save and review the dry-run JSON before any deletion.

For a recurring Windows schedule, prepare first, then use explicit recurring approval:

```powershell
python scripts\loto_feed_update.py schedule --output .loto-local\inventory\library --sources kev epss nvd --task-name Loto-feeds --start-time 07:00 --approve-recurring
python scripts\loto_feed_update.py status --task-name Loto-feeds
python scripts\loto_feed_update.py disable --task-name Loto-feeds --approve-disable
```

Existing tasks are not overwritten. Verify task state and permissions; real registration and execution depend on the Windows scheduler account and have not been established by this documentation.

## Privacy and minimization

Select only required catalogs. Do not put indicators, case data, personal data, credentials, or internal URLs in feed requests or command arguments. Keep the destination access-controlled and local. Public provenance does not make local snapshots non-sensitive: manifests include source metadata, timestamps, page hashes, and limitations. A SHA-256 hash detects local change; it does not authenticate the provider, prove integrity in transit, or establish legal chain of custody.

## Snapshots, manifests, hashes, and recovery

Each successful update writes feed data and `snapshot.json` in a staging directory, then renames the completed directory into place. The manifest records version, download time, source metadata, source/destination URLs, freshness, and per-page NVD hashes. NVD is stored as `nvd.sqlite`; KEV as `kev.json`; EPSS as `epss.csv.gz`.

Treat the manifest and dry-run purge output as checkpoints. If an update or purge fails, do not manually delete the newest valid snapshot: preserve it, rerun `prepare` or `purge` dry-run, inspect the JSON error, and retry after correcting the cause. A failed staging directory is cleaned up by the updater; an interrupted deletion may require restoring the remaining valid snapshot from an approved backup. Recovery is local and does not recreate a missing provider response.

## Storage sizing

The updater enforces a 128 MiB maximum for each downloaded response, while NVD is accumulated in SQLite pages. Actual snapshot size depends on provider content and selected sources. Measure the destination before and after an update and reserve space for the new snapshot plus the existing retained snapshots and temporary staging data:

```powershell
Get-ChildItem .loto-local\inventory\library -Force -Recurse | Measure-Object -Property Length -Sum
Get-PSDrive -Name (Get-Location).Drive.Name
```

Do not infer capacity from a single run; NVD pagination and catalog growth can change requirements.

## Troubleshooting

- **Destination rejected:** use an existing folder outside the package or below `.loto-local`; remove links/junctions and check permissions.
- **Approval error:** rerun `prepare`; add only the explicit approval flag matching the reviewed operation.
- **Redirect rejected:** inspect the exact HTTPS destination and pass it with `--approve-redirect`; do not approve a query-bearing redirect.
- **HTTP, timeout, size, quota, or stale-catalog error:** retry later, select fewer sources, or review the provider response. Do not treat a failed run as a published snapshot.
- **NVD pagination/integrity error:** keep the last valid snapshot, retry the full update, and do not combine partial pages manually.
- **Purge proposes unexpected entries:** inspect the dry-run JSON and manifests; deletion is not performed without `--approve-delete`.
- **Scheduled task unavailable:** scheduling is Windows-only; check `status`, task permissions, exact Python path, and whether the task already exists.

## Offline SQLite + FTS5 intelligence store and handoffs (`loto` CLI)

When the `loto` CLI is installed, prefer it over the legacy PowerShell/Python helpers for local indexing, cross-catalog lookups, and case handoffs (database stored under `intel\loto-intel.sqlite` within the configured workspace):

```powershell
# Optional passphrase for authenticated encryption at rest (LOTOENC1)
$env:LOTO_ENCRYPTION_KEY = "<strong-passphrase>"

loto intel index-inventory .loto-local\inventory --encrypt
loto intel search-inventory "CVE-2026-1234"
loto intel ingest kev .\kev.json --encrypt
loto intel ingest epss .\epss.csv.gz --encrypt
loto intel ingest nvd .\nvd.sqlite --encrypt
loto intel ingest osv .\osv-dir --encrypt
loto intel ingest stix .\enterprise-attack.json --encrypt
loto intel refresh --catalog-dir .loto-local\inventory\library --dry-run
loto intel lookup "CVE-2026-1234"
loto intel status

loto handoff write .\handoff.json --case-id CASE-001 --input .\payload.json --encrypt
loto handoff inspect .\handoff.json --case-id CASE-001
loto handoff read .\handoff.json --case-id CASE-001
loto handoff purge .\handoff.json --case-id CASE-001 --expected-revision 2 --confirm
```

The `intel` folder and `loto-intel.sqlite` are not created when the workspace is initialized; they are created lazily when a write operation opens the `loto intel` database (for example, `ingest`, `index-inventory`, or `refresh` without `--dry-run`). `status`, `lookup`, and `refresh --dry-run` do not create the database. The path comes from the configured workspace; without a workspace, it defaults to `.loto-local\intel\loto-intel.sqlite` relative to the current directory.

Use `--passphrase-env VARIABLE` if you store the passphrase under a different variable name. Without `--encrypt`, the SQLite store and handoffs remain plaintext locally. Legacy fallbacks (`scripts\Invoke-LotoInventoryIndex.ps1`, `scripts\loto_offline_intelligence.py`, and `scripts\Invoke-LotoHandoff.ps1`) remain available when the `loto` CLI is not installed.

## Validation

From the repository root, these checks are local and use synthetic transport for updater tests:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-Package.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Test-LotoExternalIndicatorCases.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\Update-Manifest.ps1 -Mode Verify
python scripts\loto_feed_update.py prepare --output .loto-local\inventory\library --sources kev epss nvd
python scripts\loto_feed_update.py purge --output .loto-local\inventory\library
```

The last two commands are safe previews; `update` and `schedule` access or configure external services only after their respective approvals. See [package validation](VALIDATION.md) for the broader validation record and limitations.
