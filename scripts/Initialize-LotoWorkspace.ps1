[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Workspace,
    [ValidateSet('es', 'en')]
    [string]$Language,
    [ValidateSet('Lab', 'Production')]
    [string]$Profile = 'Production',
    [switch]$ChangeWorkspace
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$pathRoot = [IO.Path]::GetPathRoot($Workspace)
if (-not [IO.Path]::IsPathRooted($Workspace) -or [string]::IsNullOrWhiteSpace($pathRoot) -or
    (($pathRoot.Length -lt 3 -or $pathRoot[1] -ne ':' -or $pathRoot[2] -notin @('\','/')) -and -not $pathRoot.StartsWith('\\'))) {
    throw 'Indica una ruta absoluta de Windows para el espacio de trabajo.'
}
$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
Assert-SafePath -Path $root
$workspacePath = [IO.Path]::GetFullPath($Workspace)
if ($workspacePath -ne [IO.Path]::GetPathRoot($workspacePath)) { $workspacePath = $workspacePath.TrimEnd('\') }

$current = $workspacePath
while (-not [string]::IsNullOrWhiteSpace($current)) {
    if (Test-Path -LiteralPath $current) {
        $item = Get-Item -LiteralPath $current -Force
        Assert-SafeItem -Item $item
        if (-not $item.PSIsContainer) { throw "La ruta no es una carpeta: $current" }
    }
    $parent = [IO.Directory]::GetParent($current)
    if ($null -eq $parent) { break }
    $current = $parent.FullName
}

$localRoot = Join-Path $root '.loto-local'
$configPath = Join-Path $localRoot 'workspace.json'
$dfirReportsRoot = Join-Path $localRoot 'dfir-reports'
if ($workspacePath.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or
    ($workspacePath.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -and
     -not ($workspacePath.Equals($localRoot, [StringComparison]::OrdinalIgnoreCase) -or $workspacePath.StartsWith($localRoot + '\', [StringComparison]::OrdinalIgnoreCase)))) {
    throw 'Dentro del proyecto selecciona .loto-local o una carpeta dentro de ella; también puedes elegir una carpeta externa.'
}
foreach ($path in @($localRoot, $configPath)) {
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        Assert-SafeItem -Item $item
    }
}
$templates = @(
    @{ Source = (Join-Path $root 'governance\execution-authorization.template.json'); Name = 'execution-authorization.template.json' },
    @{ Source = (Join-Path $root 'governance\wsl-execution-request.template.json'); Name = 'wsl-execution-request.template.json' },
    @{ Source = (Join-Path $root 'governance\scan-request.template.yml'); Name = 'scan-request.template.yml' },
    @{ Source = (Join-Path $root 'governance\observability-authorization.template.json'); Name = 'observability-authorization.template.json' },
    @{ Source = (Join-Path $root '.github\skills\data-visualization\templates\mermaid-diagrams.md'); Name = 'mermaid-diagrams.md' }
)
$documentDir = Join-Path $root 'docs\word-templates'
foreach ($name in @(
    '01_Penetration_Test_Vulnerability_Authorization.es.docx',
    '02_Rules_of_Engagement_Scope_Matrix.es.docx',
    '03_Technical_Plan_Phases_Tools.es.docx',
    '04_Execution_Record_Action_Record.es.docx',
    '05_Evidence_Record_Chain_of_Custody.es.docx',
    '06_Findings_Remediation_Report.es.docx',
    '07_Closure_Reversal_Revocation.es.docx'
)) {
    $templates += @{ Source = (Join-Path $documentDir $name); Name = $name }
}
$examples = @(
    @{ Source = (Join-Path $documentDir 'Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx'); Name = 'Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx' }
)
foreach ($template in @($templates) + @($examples)) {
    if (-not (Test-Path -LiteralPath $template.Source -PathType Leaf)) { throw "Falta la plantilla: $($template.Source)" }
}
$switchWorkspace = $false
$hasConfiguration = Test-Path -LiteralPath $configPath
$configuredLanguage = 'es'
$configuredProfile = 'Production'
if ($hasConfiguration) {
    try { $config = [IO.File]::ReadAllText($configPath) | ConvertFrom-Json } catch { throw "Configuración de espacio de trabajo inválida: $configPath" }
    if ($null -eq $config -or $null -eq $config.PSObject.Properties['schema_version'] -or $null -eq $config.PSObject.Properties['workspace'] -or
        $config.schema_version -notin @('1.0', '1.1') -or [string]::IsNullOrWhiteSpace([string]$config.workspace) -or -not [IO.Path]::IsPathRooted([string]$config.workspace)) {
        throw "Configuración de espacio de trabajo inválida: $configPath"
    }
    if ($null -ne $config.PSObject.Properties['language']) {
        if ($config.language -cnotin @('es', 'en')) { throw "Idioma de espacio de trabajo inválido: $configPath" }
        $configuredLanguage = $config.language
    }
    if ($null -ne $config.PSObject.Properties['profile']) {
        if ($config.profile -cnotin @('Lab', 'Production')) { throw "Perfil de espacio de trabajo inválido: $configPath" }
        $configuredProfile = $config.profile
    }
    if (-not [string]::Equals([IO.Path]::GetFullPath([string]$config.workspace).TrimEnd('\'), $workspacePath.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
        if (-not $ChangeWorkspace) { throw "Ya hay un espacio de trabajo configurado en $configPath; no se cambiará automáticamente." }
        $switchWorkspace = $true
    }
}

if (-not $PSBoundParameters.ContainsKey('Language')) { $Language = $configuredLanguage }
if (-not $PSBoundParameters.ContainsKey('Profile')) {
    if (-not $hasConfiguration -and -not $WhatIfPreference) {
        Write-Host ''
        Write-Host 'Seleccione el perfil del espacio de trabajo:'
        Write-Host '  1. Lab - automatización amplia dentro de un laboratorio aislado, autorizado y reversible.'
        Write-Host '  2. Production - validaciones y autorizaciones requeridas antes de operar.'
        do { $selection = (Read-Host 'Perfil [1/2]').Trim().ToLowerInvariant() } while ($selection -notin @('1', '2', 'lab', 'production'))
        $Profile = if ($selection -in @('1', 'lab')) { 'Lab' } else { 'Production' }
        Write-Host "Perfil seleccionado: $Profile"
    } else {
        $Profile = $configuredProfile
    }
}
if ($hasConfiguration -and -not $switchWorkspace -and $Language -ne $configuredLanguage) {
    throw 'El espacio ya tiene otro idioma de carpetas; no se cambiará automáticamente.'
}
if ((Test-Path -LiteralPath $configPath) -and -not $switchWorkspace -and $Profile -ne $configuredProfile -and -not $PSBoundParameters.ContainsKey('Profile')) {
    throw 'El espacio ya tiene otro perfil configurado; selecciona explícitamente -Profile para cambiarlo.'
}
$folderNames = if ($Language -eq 'en') {
    @{ Templates = 'templates'; Authorizations = 'authorizations'; Results = 'results'; Inventory = 'inventory'; ChatHistory = 'chat-history' }
} else {
    @{ Templates = 'plantillas'; Authorizations = 'autorizaciones'; Results = 'resultados'; Inventory = 'inventario'; ChatHistory = 'historial-chats' }
}
$templateDir = Join-Path $workspacePath $folderNames.Templates
$authorizationDir = Join-Path $workspacePath $folderNames.Authorizations
$resultsDir = Join-Path $workspacePath $folderNames.Results
$inventoryDir = Join-Path $workspacePath $folderNames.Inventory
$chatHistoryDir = Join-Path $workspacePath $folderNames.ChatHistory
$dfirInventoryDir = Join-Path $inventoryDir 'dfir'
if ($dfirInventoryDir.Equals($dfirReportsRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $dfirInventoryDir.StartsWith($dfirReportsRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $dfirReportsRoot.StartsWith($dfirInventoryDir + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'La copia de informes DFIR y su destino no pueden solaparse.'
}
foreach ($path in @($localRoot, $dfirReportsRoot, $templateDir, $authorizationDir, $resultsDir, $inventoryDir, $chatHistoryDir, $dfirInventoryDir)) {
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        Assert-SafeItem -Item $item
        if (-not $item.PSIsContainer) { throw "Ruta de carpeta no válida: $path" }
    }
}
foreach ($group in @(@{ Items = $templates; Directory = $templateDir }, @{ Items = $examples; Directory = $authorizationDir })) {
    foreach ($template in $group.Items) {
        $target = Join-Path $group.Directory $template.Name
        if (Test-Path -LiteralPath $target) {
            $item = Get-Item -LiteralPath $target -Force
            Assert-SafeItem -Item $item
            if ($item.PSIsContainer) { throw "Ruta de plantilla o ejemplo no válida: $target" }
        }
    }
}

$ocrDependencies = $null
if (-not $WhatIfPreference) {
    $diagnostic = Join-Path $root '.github\skills\document-knowledge\scripts\Test-DocumentKnowledgeEnvironment.ps1'
    if (-not (Test-Path -LiteralPath $diagnostic -PathType Leaf)) { throw "Falta el diagnóstico OCR: $diagnostic" }
    $ocrDependencies = (& $diagnostic -DependenciesOnly | ConvertFrom-Json)
}

$created = New-Object Collections.Generic.List[string]
$existing = New-Object Collections.Generic.List[string]
$dfirRestored = New-Object Collections.Generic.List[string]
$dfirConflicts = New-Object Collections.Generic.List[string]
if ($PSCmdlet.ShouldProcess($workspacePath, 'Inicializar espacio de trabajo Loto')) {
    foreach ($dir in @($workspacePath, $templateDir, $authorizationDir, $resultsDir, $inventoryDir, $chatHistoryDir, $localRoot)) {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    }
    $inventoryMatches = @(Get-ChildItem -LiteralPath $workspacePath -Force | Where-Object {
        [string]::Equals($_.Name, $folderNames.Inventory, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($inventoryMatches.Count -ne 1 -or -not $inventoryMatches[0].PSIsContainer) {
        throw "No se puede identificar de forma inequívoca la carpeta de inventario: $workspacePath"
    }
    $inventoryItem = $inventoryMatches[0]
    Assert-SafeItem -Item $inventoryItem
    if ($inventoryItem.Name -cne $folderNames.Inventory) {
        $originalName = $inventoryItem.Name
        $temporaryName = '.loto-inventory-case-' + [Guid]::NewGuid().ToString('N')
        $temporaryPath = Join-Path $workspacePath $temporaryName
        Rename-Item -LiteralPath $inventoryItem.FullName -NewName $temporaryName -ErrorAction Stop
        try {
            Rename-Item -LiteralPath $temporaryPath -NewName $folderNames.Inventory -ErrorAction Stop
        } catch {
            $renameError = $_.Exception.Message
            try {
                Rename-Item -LiteralPath $temporaryPath -NewName $originalName -ErrorAction Stop
            } catch {
                throw "No se pudo normalizar el nombre del inventario ni restaurarlo. Se conserva en ${temporaryPath}: $renameError; $($_.Exception.Message)"
            }
            throw "No se pudo normalizar el nombre del inventario; se restauró el nombre anterior: $renameError"
        }
    }
    if (-not (Test-Path -LiteralPath $dfirInventoryDir)) { New-Item -ItemType Directory -Path $dfirInventoryDir | Out-Null }
    $dfirItem = Get-Item -LiteralPath $dfirInventoryDir -Force
    Assert-SafeItem -Item $dfirItem
    if (-not $dfirItem.PSIsContainer) { throw "Ruta de carpeta no válida: $dfirInventoryDir" }
    if (Test-Path -LiteralPath $dfirReportsRoot) {
        $queue = New-Object Collections.Queue
        $queue.Enqueue($dfirReportsRoot)
        while ($queue.Count -gt 0) {
            $sourceDir = [string]$queue.Dequeue()
            foreach ($item in @(Get-ChildItem -LiteralPath $sourceDir -Force -ErrorAction Stop)) {
                Assert-SafeItem -Item $item
                if ($item.PSIsContainer) { $queue.Enqueue($item.FullName); continue }
                if ($item.Extension -ine '.json') { continue }
                $relative = $item.FullName.Substring($dfirReportsRoot.Length).TrimStart('\')
                $target = Join-Path $dfirInventoryDir $relative
                $targetParent = Split-Path -Parent $target
                $current = $targetParent
                while ($current.Length -ge $dfirInventoryDir.Length) {
                    if (Test-Path -LiteralPath $current) {
                        $parentItem = Get-Item -LiteralPath $current -Force
                        Assert-SafeItem -Item $parentItem
                        if (-not $parentItem.PSIsContainer) { throw "Ruta de destino DFIR no válida: $current" }
                    }
                    if ($current.Equals($dfirInventoryDir, [StringComparison]::OrdinalIgnoreCase)) { break }
                    $current = Split-Path -Parent $current
                }
                if (-not (Test-Path -LiteralPath $targetParent)) { New-Item -ItemType Directory -Path $targetParent -Force | Out-Null }
                if (Test-Path -LiteralPath $target) {
                    $targetItem = Get-Item -LiteralPath $target -Force
                    Assert-SafeItem -Item $targetItem
                    if ($targetItem.PSIsContainer) { throw "Destino de informe DFIR no válido: $target" }
                    if ((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash) { $dfirConflicts.Add($target) }
                } else {
                    [IO.File]::Copy($item.FullName, $target, $false)
                    $dfirRestored.Add($target)
                }
            }
        }
    }
    foreach ($group in @(@{ Items = $templates; Directory = $templateDir }, @{ Items = $examples; Directory = $authorizationDir })) {
        foreach ($template in $group.Items) {
            $target = Join-Path $group.Directory $template.Name
            if (Test-Path -LiteralPath $target) { $existing.Add($target) }
            else { Copy-Item -LiteralPath $template.Source -Destination $target; $created.Add($target) }
        }
    }
    if ($switchWorkspace -or -not (Test-Path -LiteralPath $configPath)) {
        $content = [ordered]@{ schema_version = '1.1'; workspace = $workspacePath; language = $Language; profile = $Profile; audit_required = $true } | ConvertTo-Json
        [IO.File]::WriteAllText($configPath, $content + "`r`n", (New-Object Text.UTF8Encoding($false)))
    } elseif ($PSBoundParameters.ContainsKey('Profile') -and
        ($null -eq $config.PSObject.Properties['profile'] -or $configuredProfile -cne $Profile)) {
        if ($null -eq $config.PSObject.Properties['profile']) {
            $config | Add-Member -NotePropertyName 'profile' -NotePropertyValue $Profile
        } else {
            $config.profile = $Profile
        }
        $content = $config | ConvertTo-Json -Depth 100
        [IO.File]::WriteAllText($configPath, $content + "`r`n", (New-Object Text.UTF8Encoding($false)))
    }
}

[ordered]@{
    status = if ($WhatIfPreference) { 'planned' } elseif ($dfirConflicts.Count -gt 0) { 'initialized_with_conflicts' } else { 'initialized' }
    workspace = $workspacePath
    language = $Language
    profile = $Profile
    profile_label = if ($Profile -eq 'Lab') { 'Laboratorio: automatización amplia dentro de un laboratorio aislado, autorizado y reversible.' } else { 'Producción: validaciones y autorizaciones requeridas antes de operar.' }
    profile_policy = if ($Profile -eq 'Lab') {
        [ordered]@{ external_queries = 'allowed-within-authorized-lab'; active_scans = 'allowed-within-authorized-lab'; mutations = 'allowed-within-authorized-lab'; deletions = 'allowed-within-authorized-lab' }
    } else {
        [ordered]@{ external_queries = 'approval-required'; active_scans = 'approval-required'; mutations = 'approval-required'; deletions = 'approval-required' }
    }
    authorization_mode = if ($Profile -eq 'Lab') { 'lab_authorization_required' } else { 'production_authorization_required' }
    configuration = $configPath
    templates = $templateDir
    authorizations = $authorizationDir
    results = $resultsDir
    inventory = $inventoryDir
    chat_history = $chatHistoryDir
    dfir_inventory = $dfirInventoryDir
    dfir_reports_source = $dfirReportsRoot
    dfir_reports_restored = @($dfirRestored)
    dfir_reports_conflicts = @($dfirConflicts)
    ocr_dependencies = $ocrDependencies
    created = @($created)
    preserved = @($existing)
    note = 'Las plantillas no conceden autorización. Solo se restauran informes JSON guardados previamente en el proyecto; no hay sincronización automática ni se restauran ejecutables.'
} | ConvertTo-Json -Depth 6
