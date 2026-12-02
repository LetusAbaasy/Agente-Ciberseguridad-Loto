[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$rootPath = [IO.Path]::GetFullPath($Root)
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('loto-comparison-' + [Guid]::NewGuid().ToString('N'))
$generator = Join-Path $rootPath 'scripts\New-SecurityAssessment.ps1'
$comparer = Join-Path $rootPath 'scripts\Compare-SecurityAssessments.ps1'
$errors = New-Object Collections.Generic.List[string]
try {
    New-Item -ItemType Directory -Path $tempRoot | Out-Null
    $previousXml = '<NessusClientData_v2><Report name="test"><ReportHost name="example.test"><ReportItem pluginID="100" pluginName="Same" severity="2" port="443" protocol="tcp"/><ReportItem pluginID="200" pluginName="Absent" severity="2" port="80" protocol="tcp"/><ReportItem pluginID="300" pluginName="Duplicate 1" severity="1" port="22" protocol="tcp"/><ReportItem pluginID="300" pluginName="Duplicate 2" severity="1" port="22" protocol="tcp"/></ReportHost></Report></NessusClientData_v2>'
    $currentXml = '<NessusClientData_v2><Report name="test"><ReportHost name="example.test"><ReportItem pluginID="100" pluginName="Same" severity="3" port="443" protocol="tcp"/><ReportItem pluginID="300" pluginName="Duplicate 1" severity="1" port="22" protocol="tcp"/><ReportItem pluginID="400" pluginName="New" severity="2" port="8080" protocol="tcp"/></ReportHost><ReportHost name="new.example.test"><ReportItem pluginID="500" pluginName="New asset" severity="2" port="443" protocol="tcp"/></ReportHost></Report></NessusClientData_v2>'
    $oldInput = Join-Path $tempRoot 'previous.nessus'
    $newInput = Join-Path $tempRoot 'current.nessus'
    [IO.File]::WriteAllText($oldInput, $previousXml, (New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText($newInput, $currentXml, (New-Object Text.UTF8Encoding($false)))
    $old = & $generator -InputPath $oldInput -OutputDirectory (Join-Path $tempRoot 'previous') -InputFormat nessus -Environment lab | ConvertFrom-Json
    $new = & $generator -InputPath $newInput -OutputDirectory (Join-Path $tempRoot 'current') -InputFormat nessus -Environment lab | ConvertFrom-Json
    $oldHash = (Get-FileHash -LiteralPath $old.assessment -Algorithm SHA256).Hash
    $newHash = (Get-FileHash -LiteralPath $new.assessment -Algorithm SHA256).Hash
    $generated = & $comparer -PreviousPath $old.assessment -CurrentPath $new.assessment -OutputDirectory (Join-Path $tempRoot 'comparison') | ConvertFrom-Json
    $comparison = Get-Content -LiteralPath $generated.comparison -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($generated.status -ne 'generated' -or @($comparison.persistent_candidates).Count -ne 1 -or
        $comparison.persistent_candidates[0].previous_severity -ne 'medium' -or $comparison.persistent_candidates[0].current_severity -ne 'high' -or
        @($comparison.new_observations).Count -ne 2 -or @($comparison.not_observed).Count -ne 1 -or
        @($comparison.ambiguous).Count -ne 1 -or @($comparison.possible_new_assets).Count -ne 1 -or
        -not $comparison.scope_identifiers_changed -or -not $comparison.scope_identifiers_complete -or
        $comparison.detection_methods_changed) { throw 'comparison_results' }
    if ($comparison.previous.sha256 -ne $oldHash -or $comparison.current.sha256 -ne $newHash -or
        (Get-FileHash -LiteralPath $old.assessment -Algorithm SHA256).Hash -ne $oldHash -or
        (Get-FileHash -LiteralPath $new.assessment -Algorithm SHA256).Hash -ne $newHash) { throw 'input_integrity' }
    $manifest = & (Join-Path $rootPath 'scripts\Update-Manifest.ps1') -Mode Verify -Root (Join-Path $tempRoot 'comparison') | ConvertFrom-Json
    if ($manifest.status -ne 'verified') { throw 'comparison_manifest' }
    $variant = Get-Content -LiteralPath $new.assessment -Raw -Encoding UTF8 | ConvertFrom-Json
    [void]$variant.findings[2].PSObject.Properties.Remove('aliases')
    $variant.findings[0].reporting.governance.tracking_status = 'closed'
    $variant.scope.environment = 'production'
    $variant.classification = 'Pública'
    $variantFolder = Join-Path $tempRoot 'variant'
    New-Item -ItemType Directory -Path $variantFolder | Out-Null
    $variantPath = Join-Path $variantFolder 'assessment.json'
    [IO.File]::WriteAllText($variantPath, ($variant | ConvertTo-Json -Depth 50), (New-Object Text.UTF8Encoding($false)))
    $variantResult = & $comparer -PreviousPath $old.assessment -CurrentPath $variantPath -OutputDirectory (Join-Path $tempRoot 'variant-comparison') | ConvertFrom-Json
    $variantComparison = Get-Content -LiteralPath $variantResult.comparison -Raw -Encoding UTF8 | ConvertFrom-Json
    if (@($variantComparison.current_pending).Count -ne 1 -or $variantComparison.classification -ne 'Confidencial' -or -not $variantComparison.scope_environment_changed -or
        $variantComparison.persistent_candidates[0].current_tracking_status -ne 'closed' -or
        $variantComparison.PSObject.Properties.Name -contains 'closed') { throw 'pending_identity_or_closure_claim' }
    $rejected = $false
    try { $null = & $comparer -PreviousPath $new.assessment -CurrentPath $old.assessment -OutputDirectory (Join-Path $tempRoot 'reverse') }
    catch { if ($_.Exception.Message -match 'fecha posterior') { $rejected = $true } else { throw } }
    if (-not $rejected) { throw 'reverse_dates_not_rejected' }
    $rejected = $false
    try { $null = & $comparer -PreviousPath $old.assessment -CurrentPath $new.assessment -OutputDirectory (Join-Path $tempRoot 'previous\comparison') }
    catch { if ($_.Exception.Message -match 'paquete de entrada') { $rejected = $true } else { throw } }
    if (-not $rejected) { throw 'input_package_modified' }
    $rejected = $false
    try { $null = & $comparer -PreviousPath $old.assessment -CurrentPath $new.assessment -OutputDirectory (Join-Path $tempRoot 'comparison') }
    catch { if ($_.Exception.Message -match 'ya existe') { $rejected = $true } else { throw } }
    if (-not $rejected) { throw 'existing_output_not_rejected' }
} catch { $errors.Add("$($_.Exception.Message) $($_.ScriptStackTrace)") }
finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}
[ordered]@{ status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }; errors = @($errors) } | ConvertTo-Json -Depth 4
if ($errors.Count -gt 0) { exit 1 }
