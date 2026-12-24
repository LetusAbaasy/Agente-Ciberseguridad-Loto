[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('loto-workspace-test-' + [Guid]::NewGuid().ToString('N'))

try {
    $package = Join-Path $temp 'package'
    $scriptDir = Join-Path $package 'scripts'
    $governance = Join-Path $package 'governance'
    $documents = Join-Path $package 'docs\word-templates'
    $visualTemplates = Join-Path $package '.github\skills\data-visualization\templates'
    $workspace = Join-Path $temp 'workspace'
    New-Item -ItemType Directory -Path $scriptDir, $governance, $documents, $visualTemplates -Force | Out-Null
    foreach ($name in @('execution-authorization.template.json','wsl-execution-request.template.json','scan-request.template.yml','observability-authorization.template.json')) {
        Copy-Item -LiteralPath (Join-Path $Root "governance\$name") -Destination $governance
    }
    Copy-Item -LiteralPath (Join-Path $Root '.github\skills\data-visualization\templates\mermaid-diagrams.md') -Destination $visualTemplates
    Get-ChildItem -LiteralPath (Join-Path $Root 'docs\word-templates') -Filter '0*.docx' -File | Copy-Item -Destination $documents
    Copy-Item -LiteralPath (Join-Path $Root 'docs\word-templates\Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx') -Destination $documents
    $initializer = Join-Path $scriptDir 'Initialize-LotoWorkspace.ps1'
    Copy-Item -LiteralPath (Join-Path $Root 'scripts\Initialize-LotoWorkspace.ps1') -Destination $initializer
    Copy-Item -LiteralPath (Join-Path $Root 'scripts\Loto.SafePaths.ps1') -Destination $scriptDir
    $diagnosticDir = Join-Path $package '.github\skills\document-knowledge\scripts'
    New-Item -ItemType Directory -Path $diagnosticDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $Root '.github\skills\document-knowledge\scripts\Test-DocumentKnowledgeEnvironment.ps1') -Destination $diagnosticDir
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace -WhatIf
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $workspace)) { throw 'whatif_changed_workspace' }
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace -Profile Production
    if ($LASTEXITCODE -ne 0) { throw 'initialization_failed' }
    $result = ($raw -join "`n") | ConvertFrom-Json
    if ($result.status -ne 'initialized') { throw 'initialization_status' }
    if ($result.authorization_mode -ne 'production_authorization_required') { throw 'production_authorization_mode' }
    if ($result.ocr_dependencies.status -notin @('ready', 'attention_required') -or
        @($result.ocr_dependencies.checks | Where-Object { $_.name -in @('tesseract','pdfinfo','pdftotext','pdftoppm','ocr_languages') }).Count -ne 5) { throw 'ocr_diagnostic_missing' }
    $originalPath = $env:PATH
    try {
        $env:PATH = $temp
        $raw = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace
        $missingResult = ($raw -join "`n") | ConvertFrom-Json
        if ($LASTEXITCODE -ne 0 -or $missingResult.status -ne 'initialized' -or
            $missingResult.ocr_dependencies.status -ne 'attention_required' -or
            @($missingResult.ocr_dependencies.checks | Where-Object { $_.name -eq 'tesseract' -and $_.status -eq 'error' }).Count -ne 1) { throw 'missing_ocr_should_not_block_workspace' }
    } finally { $env:PATH = $originalPath }
    foreach ($name in @('plantillas\execution-authorization.template.json','plantillas\wsl-execution-request.template.json','plantillas\observability-authorization.template.json','plantillas\scan-request.template.yml','plantillas\mermaid-diagrams.md','plantillas\01_Penetration_Test_Vulnerability_Authorization.es.docx','plantillas\07_Closure_Reversal_Revocation.es.docx','autorizaciones\Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx','resultados','inventario','inventario\dfir')) {
        if (-not (Test-Path -LiteralPath (Join-Path $workspace $name))) { throw "workspace_missing:$name" }
    }
    if ($result.inventory -cne (Join-Path $workspace 'inventario')) { throw 'inventory_path_not_reported' }
    if ($result.dfir_inventory -cne (Join-Path $workspace 'inventario\dfir')) { throw 'dfir_inventory_path_not_reported' }
    $folderNames = @(Get-ChildItem -LiteralPath $workspace -Directory | ForEach-Object { $_.Name })
    foreach ($name in @('plantillas','autorizaciones','resultados','inventario')) {
        if ($folderNames -cnotcontains $name) { throw "spanish_folder_case:$name" }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $documentsInWorkspace = @(Get-ChildItem -LiteralPath (Join-Path $workspace 'plantillas') -Filter '0*.docx' -File)
    if ($documentsInWorkspace.Count -ne 7) { throw 'workspace_form_count' }
    foreach ($document in $documentsInWorkspace) {
        $zip = [IO.Compression.ZipFile]::OpenRead($document.FullName)
        try {
            $reader = New-Object IO.StreamReader($zip.GetEntry('word/document.xml').Open())
            try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
            if (-not $text.Contains('Ejemplo ficticio de llenado')) { throw "template_example_missing:$($document.Name)" }
        } finally { $zip.Dispose() }
    }
    if (Test-Path -LiteralPath (Join-Path $workspace 'autorizaciones\execution-authorization.json')) { throw 'unexpected_authorization' }
    if (@(Get-ChildItem -LiteralPath (Join-Path $workspace 'resultados') -Force).Count -ne 0) { throw 'unexpected_results' }
    $template = Join-Path $workspace 'plantillas\execution-authorization.template.json'
    [IO.File]::WriteAllText($template, 'preserve')
    $example = Join-Path $workspace 'autorizaciones\Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx'
    $exampleHash = (Get-FileHash -LiteralPath $example -Algorithm SHA256).Hash
    $inventoryFile = Join-Path $workspace 'inventario\input.txt'
    [IO.File]::WriteAllText($inventoryFile, 'preserve inventory')
    $dfirFile = Join-Path $workspace 'inventario\dfir\existing.txt'
    [IO.File]::WriteAllText($dfirFile, 'preserve dfir')
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace
    if ($LASTEXITCODE -ne 0 -or [IO.File]::ReadAllText($template) -ne 'preserve' -or (Get-FileHash -LiteralPath $example -Algorithm SHA256).Hash -ne $exampleHash) { throw 'existing_template_overwritten' }
    if ([IO.File]::ReadAllText($inventoryFile) -ne 'preserve inventory') { throw 'existing_inventory_overwritten' }
    if ([IO.File]::ReadAllText($dfirFile) -ne 'preserve dfir') { throw 'existing_dfir_overwritten' }
    $config = Join-Path $package '.loto-local\workspace.json'
    $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
    $settings | Add-Member -NotePropertyName 'custom_setting' -NotePropertyValue 'preserved'
    [IO.File]::WriteAllText($config, ($settings | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace -Profile Lab -WhatIf
    if ($LASTEXITCODE -ne 0 -or (Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).profile -ne 'Production') { throw 'profile_whatif_changed_config' }
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace -Profile Lab
    $result = ($raw -join "`n") | ConvertFrom-Json
    $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $result.profile -ne 'Lab' -or $result.authorization_mode -ne 'lab_authorization_required' -or
        $settings.profile -ne 'Lab' -or $settings.custom_setting -ne 'preserved' -or $settings.audit_required -ne $true) { throw 'profile_change_not_saved_or_fields_lost' }
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace
    if ($LASTEXITCODE -ne 0 -or (($raw -join "`n") | ConvertFrom-Json).profile -ne 'Lab') { throw 'saved_profile_not_reused' }
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace -Profile Production
    if ($LASTEXITCODE -ne 0 -or (Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).profile -ne 'Production') { throw 'profile_change_back_failed' }
    Rename-Item -LiteralPath (Join-Path $workspace 'inventario') -NewName 'inventory-case-fixture'
    Rename-Item -LiteralPath (Join-Path $workspace 'inventory-case-fixture') -NewName 'Inventario'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace -WhatIf
    $folderNames = @(Get-ChildItem -LiteralPath $workspace -Directory | ForEach-Object { $_.Name })
    if ($LASTEXITCODE -ne 0 -or $folderNames -cnotcontains 'Inventario') { throw 'inventory_case_whatif_changed' }
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $workspace
    $folderNames = @(Get-ChildItem -LiteralPath $workspace -Directory | ForEach-Object { $_.Name })
    if ($LASTEXITCODE -ne 0 -or $folderNames -cnotcontains 'inventario' -or
        [IO.File]::ReadAllText($inventoryFile) -ne 'preserve inventory') { throw 'inventory_case_migration_failed' }
    $different = Join-Path $temp 'different'
    $ErrorActionPreference = 'Continue'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different 2>&1
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath $different)) { throw 'workspace_changed_without_confirmation' }
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different -ChangeWorkspace -WhatIf
    $config = Join-Path $package '.loto-local\workspace.json'
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $different) -or ((Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).workspace -ne $workspace)) { throw 'workspace_change_whatif' }
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different -ChangeWorkspace
    if ($LASTEXITCODE -ne 0 -or ((Get-Content -LiteralPath $config -Raw | ConvertFrom-Json).workspace -ne $different) -or [IO.File]::ReadAllText($template) -ne 'preserve') { throw 'workspace_change_failed' }
    $legacyInventory = Join-Path $different 'inventario'
    Remove-Item -LiteralPath (Join-Path $legacyInventory 'dfir')
    Remove-Item -LiteralPath $legacyInventory
    [IO.File]::WriteAllText($legacyInventory, 'not a directory')
    $ErrorActionPreference = 'Continue'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different 2>&1
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -eq 0 -or [IO.File]::ReadAllText($legacyInventory) -ne 'not a directory') { throw 'inventory_file_conflict_not_rejected' }
    Remove-Item -LiteralPath $legacyInventory
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $legacyInventory 'dfir') -PathType Container)) { throw 'legacy_inventory_not_created' }
    $dfirConflict = Join-Path $legacyInventory 'dfir'
    Remove-Item -LiteralPath $dfirConflict
    [IO.File]::WriteAllText($dfirConflict, 'not a directory')
    $ErrorActionPreference = 'Continue'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different 2>&1
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -eq 0 -or [IO.File]::ReadAllText($dfirConflict) -ne 'not a directory') { throw 'dfir_file_conflict_not_rejected' }
    Remove-Item -LiteralPath $dfirConflict
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different -WhatIf
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $dfirConflict)) { throw 'dfir_upgrade_whatif_changed' }
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $dfirConflict -PathType Container)) { throw 'dfir_upgrade_failed' }
    $ErrorActionPreference = 'Continue'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace 'relative-folder' 2>&1
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -eq 0) { throw 'relative_workspace_accepted' }
    [IO.File]::WriteAllText($config, ([ordered]@{ schema_version = '1.0'; workspace = $different } | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different
    if ($LASTEXITCODE -ne 0 -or (($raw -join "`n") | ConvertFrom-Json).language -ne 'es') { throw 'legacy_config_language' }
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $different -Profile Lab
    $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $settings.profile -ne 'Lab' -or $settings.schema_version -ne '1.0') { throw 'legacy_profile_change_failed' }
    $english = Join-Path $temp 'english'
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $english -Language en -ChangeWorkspace
    if ($LASTEXITCODE -ne 0) { throw 'english_workspace_failed' }
    $result = ($raw -join "`n") | ConvertFrom-Json
    $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
    if ($result.language -ne 'en' -or $settings.language -ne 'en') { throw 'english_language_not_saved' }
    if ($result.inventory -cne (Join-Path $english 'inventory')) { throw 'english_inventory_path_not_reported' }
    if ($result.dfir_inventory -cne (Join-Path $english 'inventory\dfir') -or -not (Test-Path -LiteralPath $result.dfir_inventory -PathType Container)) { throw 'english_dfir_not_created' }
    $folderNames = @(Get-ChildItem -LiteralPath $english -Directory | ForEach-Object { $_.Name })
    foreach ($name in @('templates','authorizations','results','inventory')) {
        if ($folderNames -cnotcontains $name) { throw "english_folder_case:$name" }
    }
    foreach ($name in @('templates\execution-authorization.template.json','templates\wsl-execution-request.template.json','templates\observability-authorization.template.json','templates\scan-request.template.yml','templates\mermaid-diagrams.md','authorizations\Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx','results','inventory')) {
        if (-not (Test-Path -LiteralPath (Join-Path $english $name))) { throw "english_workspace_missing:$name" }
    }
    $englishInventoryFile = Join-Path $english 'inventory\input.txt'
    [IO.File]::WriteAllText($englishInventoryFile, 'preserve english inventory')
    Rename-Item -LiteralPath (Join-Path $english 'inventory') -NewName 'inventory-case-fixture'
    Rename-Item -LiteralPath (Join-Path $english 'inventory-case-fixture') -NewName 'Inventory'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $english
    $folderNames = @(Get-ChildItem -LiteralPath $english -Directory | ForEach-Object { $_.Name })
    if ($LASTEXITCODE -ne 0 -or $folderNames -cnotcontains 'inventory' -or
        [IO.File]::ReadAllText($englishInventoryFile) -ne 'preserve english inventory') { throw 'english_inventory_case_migration_failed' }
    if (@(Get-ChildItem -LiteralPath (Join-Path $english 'templates') -Filter '0*.docx' -File).Count -ne 7 -or
        (Test-Path -LiteralPath (Join-Path $english 'authorizations\execution-authorization.json'))) { throw 'english_workspace_content' }
    if (Test-Path -LiteralPath (Join-Path $english 'plantillas')) { throw 'unexpected_spanish_folder' }
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $english
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath (Join-Path $english 'plantillas'))) { throw 'saved_language_not_reused' }
    $ErrorActionPreference = 'Continue'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $english -Language es 2>&1
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath (Join-Path $english 'plantillas'))) { throw 'language_changed_silently' }
    $seed = Join-Path $package '.loto-local\dfir-reports'
    New-Item -ItemType Directory -Path (Join-Path $seed 'nested') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $seed 'tools.json'), '{"fixture":1}')
    [IO.File]::WriteAllText((Join-Path $seed 'nested\report.json'), '{"fixture":2}')
    [IO.File]::WriteAllText((Join-Path $seed 'nested\program.exe'), 'not executable')
    $recovery = Join-Path $temp 'recovery'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $recovery -Language es -ChangeWorkspace -WhatIf
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $recovery)) { throw 'dfir_restore_whatif_changed' }
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $recovery -Language es -ChangeWorkspace
    $result = ($raw -join "`n") | ConvertFrom-Json
    $restored = Join-Path $recovery 'inventario\dfir'
    if ($LASTEXITCODE -ne 0 -or $result.dfir_reports_restored.Count -ne 2 -or
        [IO.File]::ReadAllText((Join-Path $restored 'nested\report.json')) -ne '{"fixture":2}' -or
        (Test-Path -LiteralPath (Join-Path $restored 'nested\program.exe'))) { throw 'dfir_restore_invalid' }
    Remove-Item -LiteralPath $restored -Recurse -Force
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $recovery
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $restored 'tools.json'))) { throw 'dfir_recreation_failed' }
    [IO.File]::WriteAllText((Join-Path $restored 'tools.json'), '{"local":true}')
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $initializer -Workspace $recovery
    $result = ($raw -join "`n") | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $result.status -ne 'initialized_with_conflicts' -or
        $result.dfir_reports_conflicts.Count -ne 1 -or [IO.File]::ReadAllText((Join-Path $restored 'tools.json')) -ne '{"local":true}') { throw 'dfir_report_conflict_not_reported' }
    [ordered]@{ status = 'validated'; checks = @('whatif','template_creation','no_approval_created','existing_files_preserved','profile_change_and_reuse','profile_whatif','profile_fields_preserved','legacy_profile_change','authorization_mode','lowercase_folder_names','inventory_creation','dfir_creation_and_preservation','dfir_conflict','dfir_upgrade_whatif','dfir_report_restore','dfir_report_recreation','dfir_report_conflict','dfir_executables_excluded','inventory_preserved','inventory_case_whatif','inventory_case_migration','inventory_conflict','legacy_inventory_upgrade','workspace_conflict','explicit_workspace_change','relative_path_rejected','legacy_config','english_folders','saved_language_reused','language_conflict'); errors = @() } | ConvertTo-Json
} catch {
    [ordered]@{ status = 'failed'; errors = @($_.Exception.Message) } | ConvertTo-Json
    exit 1
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
