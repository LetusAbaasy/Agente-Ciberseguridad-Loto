[CmdletBinding()]
param([string]$Root = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('loto-dfir-test-' + [Guid]::NewGuid().ToString('N'))
try {
    $source = Join-Path $temp 'source'
    $nested = Join-Path $source 'nested'
    New-Item -ItemType Directory -Path $nested -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $source 'tool.exe'), 'not executable')
    [IO.File]::WriteAllText((Join-Path $nested 'archive.zip'), 'test')
    [IO.File]::WriteAllText((Join-Path $nested 'ignore.txt'), 'test')
    $inventoryScript = Join-Path $Root 'scripts\New-DfirToolInventory.ps1'
    $inspectScript = Join-Path $Root 'scripts\Invoke-DfirFileInspection.ps1'
    $inventoryPath = Join-Path $temp 'inventory.json'
    & $inventoryScript -Paths @($source, $nested) -OutputPath $inventoryPath -ComputeHash | Out-Null
    $inventory = Get-Content -LiteralPath $inventoryPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($inventory.items.Count -ne 2 -or @($inventory.items | Where-Object { -not $_.sha256 }).Count -ne 0) { throw 'inventory_dedup_hash' }
    $limitedPath = Join-Path $temp 'limited.json'
    & $inventoryScript -Paths $source -OutputPath $limitedPath -MaxFiles 1 | Out-Null
    $limited = Get-Content -LiteralPath $limitedPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($limited.status -ne 'partial' -or -not $limited.truncated -or $limited.items.Count -ne 1) { throw 'inventory_truncation' }
    $depthPath = Join-Path $temp 'depth.json'
    & $inventoryScript -Paths $source -OutputPath $depthPath -MaxDepth 0 | Out-Null
    $depth = Get-Content -LiteralPath $depthPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($depth.status -ne 'partial' -or $depth.issues.Count -eq 0) { throw 'inventory_depth' }
    $planned = Join-Path $temp 'planned\inventory.json'
    & $inventoryScript -Paths $source -OutputPath $planned -WhatIf | Out-Null
    if (Test-Path -LiteralPath (Split-Path -Parent $planned)) { throw 'inventory_whatif' }
    $failed = $false
    try { & $inventoryScript -Paths $source -OutputPath $inventoryPath | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'inventory_overwrite' }
    $input = Join-Path $temp 'input.txt'
    [IO.File]::WriteAllText($input, 'forensic text', (New-Object Text.UTF8Encoding($false)))
    $resultPath = Join-Path $temp 'result.json'
    & $inspectScript -InputPath $input -OutputPath $resultPath -Format text | Out-Null
    $result = Get-Content -LiteralPath $resultPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($result.data.text -ne 'forensic text' -or $result.source_sha256 -ne (Get-FileHash -LiteralPath $input -Algorithm SHA256).Hash) { throw 'inspect_text_hash' }
    $eml = Join-Path $temp 'message.eml'
    [IO.File]::WriteAllText($eml, "Subject: sample`r`n`r`nprivate body")
    $emlPath = Join-Path $temp 'eml.json'
    & $inspectScript -InputPath $eml -OutputPath $emlPath -Format eml | Out-Null
    $mail = Get-Content -LiteralPath $emlPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($mail.data.headers_raw -ne 'Subject: sample' -or (Get-Content -LiteralPath $emlPath -Raw) -match 'private body') { throw 'inspect_eml_headers' }
    function Get-WinEvent {
        [CmdletBinding()]
        param([string]$Path, [int]$MaxEvents)
        foreach ($number in 1..3) {
            $event = [pscustomobject]@{ Number = $number }
            $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { "<Event>$($this.Number)</Event>" }
            $event
        }
    }
    $evtx = Join-Path $temp 'synthetic.evtx'
    [IO.File]::WriteAllText($evtx, 'synthetic data for mocked event reader')
    $evtxPath = Join-Path $temp 'evtx.json'
    & $inspectScript -InputPath $evtx -OutputPath $evtxPath -Format evtx -MaxEvents 2 | Out-Null
    $eventResult = Get-Content -LiteralPath $evtxPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $eventResult.data.truncated -or $eventResult.data.events_xml.Count -ne 2 -or $eventResult.data.events_xml[0] -ne '<Event>1</Event>') { throw 'inspect_evtx_limit' }
    $badInput = Join-Path $temp 'bad.txt'
    [IO.File]::WriteAllBytes($badInput, [byte[]]@(255,254,255))
    $badOutput = Join-Path $temp 'bad.json'
    $failed = $false
    try { & $inspectScript -InputPath $badInput -OutputPath $badOutput -Format text | Out-Null } catch { $failed = $true }
    if (-not $failed -or (Test-Path -LiteralPath $badOutput)) { throw 'inspect_invalid_encoding' }
    $failed = $false
    try { & $inspectScript -InputPath $input -OutputPath $resultPath -Format text | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'inspect_overwrite' }
    $planned = Join-Path $temp 'planned\result.json'
    & $inspectScript -InputPath $input -OutputPath $planned -Format text -WhatIf | Out-Null
    if (Test-Path -LiteralPath (Split-Path -Parent $planned)) { throw 'inspect_whatif' }
    [ordered]@{ status = 'validated'; checks = @('inventory_dedup_hash','inventory_limits','whatif','no_overwrite','text_hash','eml_headers','evtx_limit_mock','invalid_encoding'); errors = @() } | ConvertTo-Json
} catch {
    [ordered]@{ status = 'failed'; errors = @($_.Exception.Message) } | ConvertTo-Json
    exit 1
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
