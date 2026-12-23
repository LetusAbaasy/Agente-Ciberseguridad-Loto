[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$rootPath = [IO.Path]::GetFullPath($Root)
. (Join-Path $rootPath 'scripts\Loto.SafePaths.ps1')
$searchScript = Join-Path $rootPath '.github\skills\document-knowledge\scripts\Search-Catalog.ps1'
$inventoryScript = Join-Path $rootPath '.github\skills\document-knowledge\scripts\Update-DocumentInventory.ps1'
$buildIndexScript = Join-Path $rootPath '.github\skills\document-knowledge\scripts\Build-DocumentIndex.ps1'
$updateIndexScript = Join-Path $rootPath '.github\skills\document-knowledge\scripts\Update-DocumentIndex.ps1'
$testEnvironmentScript = Join-Path $rootPath '.github\skills\document-knowledge\scripts\Test-DocumentKnowledgeEnvironment.ps1'
$searchDocumentScript = Join-Path $rootPath '.github\skills\document-knowledge\scripts\Search-DocumentIndex.ps1'
$errors = New-Object Collections.Generic.List[string]
$optionalChecks = New-Object Collections.Generic.List[string]
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('document-knowledge-test-' + [guid]::NewGuid().ToString('N'))

try {
    $sourceRoot = Join-Path $tempRoot 'source'
    $localRoot = Join-Path $tempRoot 'local'
    $null = New-Item -ItemType Directory -Path $sourceRoot -Force
    $null = New-Item -ItemType Directory -Path $localRoot -Force
    $notesPath = Join-Path $sourceRoot 'nmap\notes.md'
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $notesPath) -Force
    [IO.File]::WriteAllText($notesPath, 'Nmap locally indexed reference. Version, service discovery, and port scan details.', (New-Object Text.UTF8Encoding($false)))
    $competitorPath = Join-Path $sourceRoot 'Enumeration\search.md'
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $competitorPath) -Force
    [IO.File]::WriteAllText($competitorPath, ((('nmap discovery ') * 10) + 'zaproxy test reference'), (New-Object Text.UTF8Encoding($false)))

    $defaultOutput = & $searchScript -Query 'unmatched-local-term' 2>&1
    $defaultResult = ($defaultOutput -join "`n") | ConvertFrom-Json
    if ($defaultResult.local_metadata_loaded -ne $false -or [int]$defaultResult.indexed_topics -ne 0 -or [int]$defaultResult.inventoried_files -ne 0) { $errors.Add('default_search_loaded_unprovided_metadata') }

    $inventoryPath = Join-Path $localRoot 'inventory.json'
    $inventoryOutput = & $inventoryScript -SourceRoot $sourceRoot -OutputPath $inventoryPath 2>&1
    $inventoryResult = Get-Content -LiteralPath $inventoryPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([int]$inventoryResult.file_count -ne 2 -or @($inventoryResult.records).Count -ne 2) { $errors.Add('local_inventory_generation') }
    if (-not (Test-Path -LiteralPath $inventoryPath -PathType Leaf)) { $errors.Add('local_inventory_missing') }

    $catalogPath = Join-Path $localRoot 'catalog.json'
    $catalog = [ordered]@{
        version = 'test'
        record_count = 1
        records = @([ordered]@{ topic = 'sample-map'; category = 'test'; aliases = @('synthetic'); tags = @('local-only') })
    }
    [IO.File]::WriteAllText($catalogPath, ($catalog | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
    $withLocalOutput = & $searchScript -Query 'sample-map' -CatalogPath $catalogPath -InventoryPath $inventoryPath 2>&1
    $withLocalResult = ($withLocalOutput -join "`n") | ConvertFrom-Json
    if ($withLocalResult.local_metadata_loaded -ne $true -or @($withLocalResult.source_matches).Count -ne 1 -or @($withLocalResult.source_files).Count -ne 1) { $errors.Add('explicit_local_metadata_search') }

    $invalidCatalogPath = Join-Path $localRoot 'invalid-catalog.json'
    $invalidCatalog = [ordered]@{ version = 'test'; record_count = 2; records = @([ordered]@{ topic = 'mismatch'; category = 'test'; aliases = @(); tags = @() }) }
    [IO.File]::WriteAllText($invalidCatalogPath, ($invalidCatalog | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
    $invalidRejected = $false
    try { $null = & $searchScript -Query 'mismatch' -CatalogPath $invalidCatalogPath 2>&1 } catch { $invalidRejected = $true }
    if (-not $invalidRejected) { $errors.Add('invalid_local_catalog_not_rejected') }

    $invalidInventoryPath = Join-Path $localRoot 'invalid-inventory.json'
    $invalidInventory = [ordered]@{ file_count = 0; records = @([ordered]@{ path = 'sample-map.pdf' }) }
    [IO.File]::WriteAllText($invalidInventoryPath, ($invalidInventory | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
    $invalidInventoryRejected = $false
    try { $null = & $searchScript -Query 'sample-map' -InventoryPath $invalidInventoryPath 2>&1 } catch { $invalidInventoryRejected = $true }
    if (-not $invalidInventoryRejected) { $errors.Add('invalid_local_inventory_not_rejected') }

    $packagedKnowledge = Join-Path $rootPath '.github\skills\document-knowledge\knowledge'
    $packagedIndexes = @(
        @{ index = 'tool-references\guides-index.json'; source = 'guides' },
        @{ index = 'tool-references\wsl-v1-index.json'; source = 'wsl-v1' },
        @{ index = 'tool-references\wsl-v2-index.json'; source = 'wsl-v2' }
    )
    foreach ($packaged in $packagedIndexes) {
        $packagedPath = Join-Path $packagedKnowledge $packaged.index
        $data = Get-Content -LiteralPath $packagedPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]$data.source_root -ne $packaged.source -or [int]$data.chunk_count -ne @($data.records).Count) {
            $errors.Add("packaged_index_format:$($packaged.index)")
            continue
        }
        $sourceDir = Join-Path (Split-Path -Parent $packagedPath) $packaged.source
        $indexedPaths = @{}
        foreach ($entry in @($data.indexed_sources)) {
            $relative = ([string]$entry.source_path).Replace('\','/')
            if ([IO.Path]::IsPathRooted($relative) -or @($relative -split '/') -contains '..' -or $indexedPaths.ContainsKey($relative)) {
                $errors.Add("packaged_index_source_path:$($packaged.index):$relative")
                continue
            }
            $indexedPaths[$relative] = $true
            $sourceFile = Join-Path $sourceDir ($relative -replace '/', [IO.Path]::DirectorySeparatorChar)
            if (-not (Test-Path -LiteralPath $sourceFile -PathType Leaf)) {
                $errors.Add("packaged_index_source_missing:$($packaged.index):$relative")
            } else {
                Assert-SafePath -Path $sourceFile
                if ((Get-FileHash -LiteralPath $sourceFile -Algorithm SHA256).Hash -ne [string]$entry.sha256) {
                    $errors.Add("packaged_index_source_changed:$($packaged.index):$relative")
                }
            }
        }
        foreach ($record in @($data.records)) {
            $relative = ([string]$record.source_path).Replace('\','/')
            if (-not $indexedPaths.ContainsKey($relative)) { $errors.Add("packaged_index_record_without_source:$($packaged.index):$relative") }
        }
    }

    $indexPath = Join-Path $localRoot 'document-catalog-content-index.json'
    $buildOutput = & $buildIndexScript -SourceRoot $sourceRoot -OutputPath $indexPath 2>&1
    $buildResult = ($buildOutput -join "`n") | ConvertFrom-Json
    if ($buildResult.status -ne 'created' -or $buildResult.network_access -ne $false -or [int]$buildResult.chunk_count -lt 1) { $errors.Add('local_content_index_generation') }
    $builtIndex = Get-Content -LiteralPath $indexPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([int]$builtIndex.index_version -ne 2 -or @($builtIndex.indexed_sources).Count -ne 2) { $errors.Add('source_metadata_generation') }
    if (-not (Test-Path -LiteralPath $indexPath -PathType Leaf)) { $errors.Add('local_content_index_missing') }

    $contentSearchOutput = & $searchDocumentScript -Query 'escaneo de puertos nmap' -IndexPath $indexPath 2>&1
    $contentSearchResult = ($contentSearchOutput -join "`n") | ConvertFrom-Json
    if ($contentSearchResult.status -ne 'matches_found' -or @($contentSearchResult.results).Count -lt 1) { $errors.Add('local_content_search') }
    elseif ($contentSearchResult.results[0].source_exists -ne $true -or $contentSearchResult.results[0].source_path -ne 'nmap/notes.md' -or $contentSearchResult.results[0].source_integrity -ne 'matches_index' -or $contentSearchResult.commands_executed -ne $false) { $errors.Add('local_content_relevance_or_source_reference') }
    if ($contentSearchResult.results[0].extraction_provenance -ne 'matches_source' -or
        $contentSearchResult.results[0].extraction_method -ne 'text' -or
        $contentSearchResult.results[0].source_sha256_at_extraction -ne (Get-FileHash -LiteralPath $notesPath -Algorithm SHA256).Hash) { $errors.Add('extraction_provenance') }
    $wrongToolOutput = & $searchDocumentScript -Query 'legion usage options command' -IndexPath $indexPath 2>&1
    $wrongToolResult = ($wrongToolOutput -join "`n") | ConvertFrom-Json
    if ($wrongToolResult.status -ne 'no_matches') { $errors.Add('generic_terms_match_wrong_tool') }
    $zapAliasOutput = & $searchDocumentScript -Query 'usos de zapproxy' -IndexPath $indexPath 2>&1
    $zapAliasResult = ($zapAliasOutput -join "`n") | ConvertFrom-Json
    if ($zapAliasResult.status -ne 'matches_found' -or $zapAliasResult.results[0].source_path -ne 'Enumeration/search.md') { $errors.Add('zapproxy_alias_not_found') }

    $portableSet = Join-Path $localRoot 'portable-set'
    $null = New-Item -ItemType Directory -Path $portableSet
    Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $portableSet 'references') -Recurse
    $portableIndex = Get-Content -LiteralPath $indexPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $portableIndex.source_root = 'references'
    $portableIndexPath = Join-Path $portableSet 'index.json'
    [IO.File]::WriteAllText($portableIndexPath, ($portableIndex | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $relocatedSet = Join-Path $localRoot 'relocated-set'
    Move-Item -LiteralPath $portableSet -Destination $relocatedSet
    $portableIndexPath = Join-Path $relocatedSet 'index.json'
    $portableSearch = (& $searchDocumentScript -Query 'nmap' -IndexPath $portableIndexPath | ConvertFrom-Json)
    if ($portableSearch.results[0].source_path -ne 'nmap/notes.md' -or $portableSearch.results[0].source_integrity -ne 'matches_index') { $errors.Add('portable_index_relocation') }
    Push-Location $relocatedSet
    try {
        $relativeIndexSearch = (& $searchDocumentScript -Query 'nmap' -IndexPath '.\index.json' | ConvertFrom-Json)
        if ($relativeIndexSearch.results[0].source_integrity -ne 'matches_index') { $errors.Add('relative_index_path') }
    } finally { Pop-Location }
    [IO.File]::AppendAllText((Join-Path $relocatedSet 'references\nmap\notes.md'), ' changed', (New-Object Text.UTF8Encoding($false)))
    $portableChanged = (& $searchDocumentScript -Query 'nmap' -IndexPath $portableIndexPath | ConvertFrom-Json)
    if ($portableChanged.results[0].source_integrity -ne 'changed') { $errors.Add('portable_index_changed_source') }
    if ($portableChanged.results[0].extraction_provenance -ne 'source_not_verified') { $errors.Add('changed_extraction_provenance') }
    foreach ($record in $portableIndex.records) {
        [void]$record.PSObject.Properties.Remove('source_sha256_at_extraction')
        [void]$record.PSObject.Properties.Remove('extraction_method')
    }
    [IO.File]::WriteAllText($portableIndexPath, ($portableIndex | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $legacySearch = (& $searchDocumentScript -Query 'nmap' -IndexPath $portableIndexPath | ConvertFrom-Json)
    if ($legacySearch.results[0].extraction_provenance -ne 'unknown') { $errors.Add('legacy_provenance_not_unknown') }
    $portableIndex.source_root = '..\source'
    [IO.File]::WriteAllText($portableIndexPath, ($portableIndex | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $relativeTraversalRejected = $false
    try { $null = & $searchDocumentScript -Query 'nmap' -IndexPath $portableIndexPath } catch { $relativeTraversalRejected = $true }
    if (-not $relativeTraversalRejected) { $errors.Add('portable_index_traversal_not_rejected') }

    [IO.File]::AppendAllText($notesPath, ' FTP enumeration reference.', (New-Object Text.UTF8Encoding($false)))
    $staleOutput = & $searchDocumentScript -Query 'nmap' -IndexPath $indexPath 2>&1
    $staleResult = ($staleOutput -join "`n") | ConvertFrom-Json
    $staleReference = @($staleResult.results | Where-Object { $_.source_path -eq 'nmap/notes.md' } | Select-Object -First 1)
    if ($staleReference.Count -ne 1 -or $staleReference[0].source_integrity -ne 'changed') { $errors.Add('changed_source_not_reported') }
    $newNotesPath = Join-Path $sourceRoot 'ftp\reference.md'
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $newNotesPath) -Force
    [IO.File]::WriteAllText($newNotesPath, 'FTP protocol and service notes.', (New-Object Text.UTF8Encoding($false)))
    $updateOutput = & $updateIndexScript -SourceRoot $sourceRoot -IndexPath $indexPath 2>&1
    $updateResult = ($updateOutput -join "`n") | ConvertFrom-Json
    if ($updateResult.status -ne 'updated' -or [int]$updateResult.changed_files -ne 2 -or [int]$updateResult.unchanged_files -ne 1 -or $updateResult.source_files_deleted -ne $false) { $errors.Add('incremental_update') }
    $backupFiles = @(Get-ChildItem -LiteralPath $localRoot -File -Filter 'document-catalog-content-index.json.bak.*' -ErrorAction SilentlyContinue)
    if ($backupFiles.Count -ne 1) { $errors.Add('incremental_backup_created') }
    $ftpSearchOutput = & $searchDocumentScript -Query 'ftp protocol' -IndexPath $indexPath 2>&1
    $ftpSearchResult = ($ftpSearchOutput -join "`n") | ConvertFrom-Json
    if ($ftpSearchResult.status -ne 'matches_found' -or $ftpSearchResult.results[0].source_path -ne 'ftp/reference.md') { $errors.Add('incremental_new_file_search') }
    $unchangedOutput = & $updateIndexScript -SourceRoot $sourceRoot -IndexPath $indexPath 2>&1
    $unchangedResult = ($unchangedOutput -join "`n") | ConvertFrom-Json
    if ($unchangedResult.status -ne 'up_to_date' -or [int]$unchangedResult.changed_files -ne 0 -or $unchangedResult.backup_created -ne $false) { $errors.Add('incremental_noop_update') }
    $environmentOutput = & $testEnvironmentScript -SourceRoot $sourceRoot -IndexPath $indexPath -MaxAgeDays 3650 2>&1
    $environmentResult = ($environmentOutput -join "`n") | ConvertFrom-Json
    if ($environmentResult.status -ne 'ready' -or $environmentResult.network_access -ne $false -or $environmentResult.files_modified -ne $false) { $errors.Add('local_environment_diagnostic') }

    $largeNotesPath = Join-Path $sourceRoot 'large\notes.md'
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $largeNotesPath) -Force
    [IO.File]::WriteAllBytes($largeNotesPath, (New-Object byte[] (1MB + 1)))
    $indexHashBeforeRejectedUpdate = (Get-FileHash -LiteralPath $indexPath -Algorithm SHA256).Hash
    $oversizeRejected = $false
    try { $null = & $updateIndexScript -SourceRoot $sourceRoot -IndexPath $indexPath -MaxFileSizeMB 1 2>&1 } catch { $oversizeRejected = $true }
    $indexHashAfterRejectedUpdate = (Get-FileHash -LiteralPath $indexPath -Algorithm SHA256).Hash
    if (-not $oversizeRejected -or $indexHashAfterRejectedUpdate -ne $indexHashBeforeRejectedUpdate) { $errors.Add('failed_incremental_update_preserves_index') }
    Remove-Item -LiteralPath $largeNotesPath -Force

    $legacyIndex = Get-Content -LiteralPath $indexPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $legacyRecordCount = @($legacyIndex.records).Count
    $legacyIndex.index_version = 1
    [void]$legacyIndex.PSObject.Properties.Remove('indexed_sources')
    [IO.File]::WriteAllText($indexPath, (($legacyIndex | ConvertTo-Json -Depth 8) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
    $migrationOutput = & $updateIndexScript -SourceRoot $sourceRoot -IndexPath $indexPath 2>&1
    $migrationResult = ($migrationOutput -join "`n") | ConvertFrom-Json
    $migratedIndex = Get-Content -LiteralPath $indexPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($migrationResult.status -ne 'migrated_legacy_index' -or @($migratedIndex.records).Count -ne $legacyRecordCount -or [int]$migratedIndex.index_version -ne 2) { $errors.Add('legacy_index_migration_preserves_records') }
    $backupFiles = @(Get-ChildItem -LiteralPath $localRoot -File -Filter 'document-catalog-content-index.json.bak.*' -ErrorAction SilentlyContinue)
    if ($backupFiles.Count -ne 2) { $errors.Add('legacy_migration_backup_created') }

    $migratedIndex.records += [pscustomobject]@{ id = @($migratedIndex.records).Count + 1; source_path = 'removed\legacy.md'; page = $null; ocr_confidence = $null; text = 'Preserved legacy source content.' }
    $migratedIndex.chunk_count = @($migratedIndex.records).Count
    $migratedIndex.indexed_sources += [pscustomobject]@{ source_path = 'removed/legacy.md'; size_bytes = 32; last_write_utc = '2025-01-01T00:00:00.0000000Z'; sha256 = ('A' * 64); ocr_confidence = $null }
    [IO.File]::WriteAllText($indexPath, (($migratedIndex | ConvertTo-Json -Depth 8) + "`r`n"), (New-Object Text.UTF8Encoding($false)))
    $missingOutput = & $updateIndexScript -SourceRoot $sourceRoot -IndexPath $indexPath 2>&1
    $missingResult = ($missingOutput -join "`n") | ConvertFrom-Json
    $preservedIndex = Get-Content -LiteralPath $indexPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($missingResult.status -ne 'sources_missing_preserved' -or [int]$missingResult.missing_sources_preserved -ne 1 -or @($preservedIndex.records | Where-Object { $_.source_path -eq 'removed\legacy.md' }).Count -ne 1) { $errors.Add('missing_source_content_preserved') }
    $backupFiles = @(Get-ChildItem -LiteralPath $localRoot -File -Filter 'document-catalog-content-index.json.bak.*' -ErrorAction SilentlyContinue)
    if ($backupFiles.Count -ne 3) { $errors.Add('missing_source_backup_created') }

    $batchIndexPath = Join-Path $localRoot 'batch-index.json'
    $batchIndex = Get-Content -LiteralPath $indexPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($record in @($batchIndex.records | Where-Object { $_.source_path -ne 'removed\legacy.md' })) {
        [void]$record.PSObject.Properties.Remove('source_sha256_at_extraction')
    }
    [IO.File]::WriteAllText($batchIndexPath, ($batchIndex | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $batchResult = (& $updateIndexScript -SourceRoot $sourceRoot -IndexPath $batchIndexPath -ReindexUnverified -MaxFilesPerRun 1 | ConvertFrom-Json)
    $batchUpdated = Get-Content -LiteralPath $batchIndexPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($batchResult.changed_files -ne 1 -or $batchResult.pending_files -lt 1 -or
        @($batchUpdated.records | Where-Object { $_.PSObject.Properties['source_sha256_at_extraction'] -and $_.source_sha256_at_extraction }).Count -lt 1 -or
        @($batchUpdated.records | Where-Object { -not $_.PSObject.Properties['source_sha256_at_extraction'] }).Count -lt 1) { $errors.Add('incremental_unverified_batch') }

    $fakeOcrSource = Join-Path $tempRoot 'fake-ocr-source'
    $null = New-Item -ItemType Directory -Path $fakeOcrSource
    [IO.File]::WriteAllText((Join-Path $fakeOcrSource 'synthetic.png'), 'synthetic image placeholder')
    $fakeOcr = Join-Path $localRoot 'fake-tesseract.cmd'
    $fakeOcrCode = @'
@echo off
if "%~1"=="--list-langs" (
  echo List of available languages ^(1^):
  echo eng
  exit /b 0
)
if "%~nx1"=="mutating.png" >> "%~1" echo mutation
> "%~2.txt" echo synthetic OCR reference
> "%~2.tsv" echo conf	text
>> "%~2.tsv" echo 92	synthetic
exit /b 0
'@
    [IO.File]::WriteAllText($fakeOcr, $fakeOcrCode, (New-Object Text.UTF8Encoding($false)))
    $diagnosticTools = @{ TesseractPath = $fakeOcr; PdfInfoPath = $fakeOcr; PdfToTextPath = $fakeOcr; PdfToPpmPath = $fakeOcr }
    $dependenciesReady = (& $testEnvironmentScript -DependenciesOnly @diagnosticTools | ConvertFrom-Json)
    if ($dependenciesReady.status -ne 'ready' -or $dependenciesReady.index_path -ne '' -or
        $dependenciesReady.network_access -ne $false -or $dependenciesReady.files_modified -ne $false) { $errors.Add('dependencies_only_ready') }
    $missingLanguage = (& $testEnvironmentScript -DependenciesOnly -OcrLanguages 'eng+spa' @diagnosticTools | ConvertFrom-Json)
    if ($missingLanguage.status -ne 'attention_required' -or
        @($missingLanguage.checks | Where-Object { $_.name -eq 'ocr_languages' -and $_.status -eq 'error' }).Count -ne 1) { $errors.Add('dependencies_only_missing_language') }
    $fakeOcrIndex = Join-Path $localRoot 'fake-ocr-index.json'
    $null = & $buildIndexScript -SourceRoot $fakeOcrSource -OutputPath $fakeOcrIndex -TesseractPath $fakeOcr
    $fakeOcrSearch = (& $searchDocumentScript -Query 'synthetic OCR' -IndexPath $fakeOcrIndex | ConvertFrom-Json)
    if ($fakeOcrSearch.results[0].extraction_method -ne 'image_ocr' -or
        $fakeOcrSearch.results[0].extraction_provenance -ne 'matches_source' -or
        [double]$fakeOcrSearch.results[0].ocr_confidence -ne 92) { $errors.Add('synthetic_ocr_provenance') }
    $fakeData = Get-Content -LiteralPath $fakeOcrIndex -Raw -Encoding UTF8 | ConvertFrom-Json
    $fakeData.records[0].source_sha256_at_extraction = ('0' * 64)
    [IO.File]::WriteAllText($fakeOcrIndex, ($fakeData | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $fakeOcrSearch = (& $searchDocumentScript -Query 'synthetic OCR' -IndexPath $fakeOcrIndex | ConvertFrom-Json)
    if ($fakeOcrSearch.results[0].extraction_provenance -ne 'inconsistent') { $errors.Add('inconsistent_ocr_provenance') }
    [IO.File]::WriteAllText((Join-Path $fakeOcrSource 'mutating.png'), 'synthetic image placeholder')
    $previousIndexHash = (Get-FileHash -LiteralPath $fakeOcrIndex -Algorithm SHA256).Hash
    $mutationRejected = $false
    try { $null = & $buildIndexScript -SourceRoot $fakeOcrSource -OutputPath $fakeOcrIndex -TesseractPath $fakeOcr }
    catch { if ($_.Exception.Message -match 'durante la') { $mutationRejected = $true } else { throw } }
    if (-not $mutationRejected -or (Get-FileHash -LiteralPath $fakeOcrIndex -Algorithm SHA256).Hash -ne $previousIndexHash) {
        $errors.Add('source_changed_during_extraction')
    }

    $tesseractCommand = Get-Command 'tesseract' -CommandType Application -ErrorAction SilentlyContinue
    if ($null -eq $tesseractCommand) {
        $knownTesseractPath = Join-Path $env:ProgramFiles 'Tesseract-OCR\tesseract.exe'
        if (Test-Path -LiteralPath $knownTesseractPath -PathType Leaf) { $tesseractPath = $knownTesseractPath } else { $tesseractPath = '' }
    } else {
        $tesseractPath = $tesseractCommand.Source
    }
    if ([string]::IsNullOrWhiteSpace($tesseractPath)) {
        $optionalChecks.Add('ocr_reproducibility:skipped:tesseract_not_installed')
    } else {
        $languageOutput = @(& $tesseractPath --list-langs 2>&1)
        if ($LASTEXITCODE -ne 0 -or @($languageOutput | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^\s*eng\s*$' }).Count -eq 0) {
            $optionalChecks.Add('ocr_reproducibility:skipped:english_model_unavailable')
        } else {
            try {
                Add-Type -AssemblyName System.Drawing -ErrorAction Stop
                $ocrSourceRoot = Join-Path $tempRoot 'ocr-source'
                $null = New-Item -ItemType Directory -Path $ocrSourceRoot -Force
                $ocrImagePath = Join-Path $ocrSourceRoot 'diagram.png'
                $bitmap = New-Object -TypeName System.Drawing.Bitmap -ArgumentList @(1400, 260)
                $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
                $font = New-Object -TypeName System.Drawing.Font -ArgumentList @('Arial', 64, [System.Drawing.FontStyle]::Bold)
                try {
                    $graphics.Clear([System.Drawing.Color]::White)
                    $graphics.DrawString('NMAP SERVICE PORT 443', $font, [System.Drawing.Brushes]::Black, 30, 70)
                    $bitmap.Save($ocrImagePath, [System.Drawing.Imaging.ImageFormat]::Png)
                } finally {
                    $font.Dispose()
                    $graphics.Dispose()
                    $bitmap.Dispose()
                }
                $ocrIndexPath = Join-Path $localRoot 'ocr-content-index.json'
                $ocrBuildOutput = & $buildIndexScript -SourceRoot $ocrSourceRoot -OutputPath $ocrIndexPath -TesseractPath $tesseractPath -OcrLanguages 'eng' 2>&1
                $ocrBuildResult = ($ocrBuildOutput -join "`n") | ConvertFrom-Json
                $ocrIndex = Get-Content -LiteralPath $ocrIndexPath -Raw -Encoding UTF8 | ConvertFrom-Json
                $ocrConfidence = $ocrIndex.indexed_sources[0].ocr_confidence
                if ($ocrBuildResult.status -ne 'created' -or $ocrBuildResult.ocr_used -ne $true -or @($ocrIndex.records).Count -lt 1 -or $null -eq $ocrConfidence) {
                    $errors.Add('reproducible_ocr_index_or_confidence')
                } else {
                    $ocrSearchOutput = & $searchDocumentScript -Query 'nmap service' -IndexPath $ocrIndexPath 2>&1
                    $ocrSearchResult = ($ocrSearchOutput -join "`n") | ConvertFrom-Json
                    if ($ocrSearchResult.status -ne 'matches_found' -or $ocrSearchResult.results[0].source_path -ne 'diagram.png' -or $null -eq $ocrSearchResult.results[0].ocr_confidence) {
                        $errors.Add('reproducible_ocr_search_quality')
                    } else {
                        $optionalChecks.Add('ocr_reproducibility:validated')
                    }
                }
            } catch {
                $errors.Add('reproducible_ocr_unexpected:' + $_.Exception.Message)
            }
        }
    }

    $packageOutputPath = Join-Path $rootPath ('.document-catalog-test-' + [guid]::NewGuid().ToString('N') + '.json')
    $packageOutputRejected = $false
    try { $null = & $inventoryScript -SourceRoot $sourceRoot -OutputPath $packageOutputPath 2>&1 } catch { $packageOutputRejected = $true }
    if (-not $packageOutputRejected -or (Test-Path -LiteralPath $packageOutputPath)) { $errors.Add('package_inventory_output_not_blocked') }

    $sourceOutputRejected = $false
    try { $null = & $inventoryScript -SourceRoot $sourceRoot -OutputPath (Join-Path $sourceRoot 'inventory.json') 2>&1 } catch { $sourceOutputRejected = $true }
    if (-not $sourceOutputRejected -or (Test-Path -LiteralPath (Join-Path $sourceRoot 'inventory.json'))) { $errors.Add('source_inventory_output_not_blocked') }

    $packageIndexPath = Join-Path $rootPath ('.document-catalog-index-test-' + [guid]::NewGuid().ToString('N') + '.json')
    $packageIndexRejected = $false
    try { $null = & $buildIndexScript -SourceRoot $sourceRoot -OutputPath $packageIndexPath 2>&1 } catch { $packageIndexRejected = $true }
    if (-not $packageIndexRejected -or (Test-Path -LiteralPath $packageIndexPath)) { $errors.Add('package_content_index_output_not_blocked') }

    $sourceIndexPath = Join-Path $sourceRoot 'document-catalog-content-index.json'
    $sourceIndexRejected = $false
    try { $null = & $buildIndexScript -SourceRoot $sourceRoot -OutputPath $sourceIndexPath 2>&1 } catch { $sourceIndexRejected = $true }
    if (-not $sourceIndexRejected -or (Test-Path -LiteralPath $sourceIndexPath)) { $errors.Add('source_content_index_output_not_blocked') }
} catch {
    $errors.Add('unexpected:' + $_.Exception.Message)
} finally {
    if (Test-Path -LiteralPath $tempRoot -PathType Container) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}

$result = [ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    checks = @('metadata_optional_by_default','explicit_local_metadata_only','catalog_integrity','inventory_generation','local_content_index','local_content_search','portable_indexes_and_sources','relative_index_path','incremental_update','legacy_index_migration','missing_source_preservation','local_environment_diagnostic','package_output_blocked','source_output_blocked','package_index_output_blocked','source_index_output_blocked')
    optional_checks = $optionalChecks.ToArray()
    errors = @($errors)
}
$result | ConvertTo-Json -Depth 5
if ($errors.Count -gt 0) { exit 1 }
