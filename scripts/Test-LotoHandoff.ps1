[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Invoke-LotoHandoff.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('loto-handoff-test-' + [Guid]::NewGuid().ToString('N'))
$case = Join-Path $root 'resultados\case-1'
$input = Join-Path $root 'input.json'
try {
    [void][IO.Directory]::CreateDirectory($case)
    $payload = [ordered]@{
        classification = 'Confidencial'; objective = 'Triage sintético'; origin = 'Blue'; destination = 'DFIR'
        facts = @('Alerta sintética'); inferences = @('Pendiente'); evidence_refs = @('EVID-1')
        actions = @(); pending = @('Verificar'); decisions = @(); limits = @('Sin tráfico')
    }
    [IO.File]::WriteAllText($input, ($payload | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
    $first = & $script -Mode Write -Workspace $root -Language es -CaseId 'case-1' -InputPath $input | ConvertFrom-Json
    if ($first.status -ne 'written' -or $first.revision -ne 1 -or -not $first.path.EndsWith('handoff-case-1.json')) { throw 'handoff_first_write' }
    $read = & $script -Mode Read -Workspace $root -Language es -CaseId 'case-1' | ConvertFrom-Json
    if ($read.status -ne 'read' -or $read.revision -ne 2 -or $read.payload.evidence_refs[0] -ne 'EVID-1') { throw 'handoff_read' }
    $conflict = $false
    try { $null = & $script -Mode Write -Workspace $root -Language es -CaseId 'case-1' -InputPath $input -ExpectedRevision 1 } catch { $conflict = $true }
    if (-not $conflict) { throw 'handoff_revision_conflict' }
    $lockPath = Join-Path (Split-Path -Parent $first.path) 'handoff-case-1.lock'
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $blocked = $false
        try { $null = & $script -Mode Read -Workspace $root -Language es -CaseId 'case-1' } catch { $blocked = $true }
        if (-not $blocked) { throw 'handoff_lock_not_enforced' }
    } finally { $lock.Dispose() }
    $state = & $script -Mode Inspect -Workspace $root -Language es -CaseId 'case-1' | ConvertFrom-Json
    if ($state.status -ne 'vigente' -or $state.revision -ne 2) { throw 'handoff_state' }
    $validText = [IO.File]::ReadAllText($first.path)
    [IO.File]::WriteAllText($first.path, '{broken', (New-Object Text.UTF8Encoding($false)))
    $corrupt = $false
    try { $null = & $script -Mode Read -Workspace $root -Language es -CaseId 'case-1' } catch { $corrupt = $true }
    if (-not $corrupt -or [IO.File]::ReadAllText($first.path) -ne '{broken') { throw 'handoff_corrupt_input' }
    [IO.File]::WriteAllText($first.path, $validText, (New-Object Text.UTF8Encoding($false)))
    $rejected = $false
    try { $null = & $script -Mode Purge -Workspace $root -Language es -CaseId 'case-1' -ExpectedRevision 2 -ConfirmPurge } catch { $rejected = $true }
    if (-not $rejected -or -not (Test-Path -LiteralPath $first.path)) { throw 'handoff_live_purge' }
    $document = [IO.File]::ReadAllText($first.path) | ConvertFrom-Json
    $document.created_at = [DateTimeOffset]::UtcNow.AddDays(-32).ToString('o')
    $document.last_activity_at = [DateTimeOffset]::UtcNow.AddDays(-31).ToString('o')
    $document.expires_at = ([DateTimeOffset]::Parse($document.last_activity_at)).AddDays(30).ToString('o')
    [IO.File]::WriteAllText($first.path, ($document | ConvertTo-Json -Depth 20 -Compress), (New-Object Text.UTF8Encoding($false)))
    $expired = & $script -Mode Inspect -Workspace $root -Language es -CaseId 'case-1' | ConvertFrom-Json
    if ($expired.status -ne 'pendiente_de_purga') { throw 'handoff_expiry' }
    $rejected = $false
    try { $null = & $script -Mode Purge -Workspace $root -Language es -CaseId 'case-1' -ExpectedRevision 2 } catch { $rejected = $true }
    if (-not $rejected -or -not (Test-Path -LiteralPath $first.path)) { throw 'handoff_purge_confirmation' }
    $rejected = $false
    try { $null = & $script -Mode Purge -Workspace $root -Language es -CaseId 'case-1' -ExpectedRevision 1 -ConfirmPurge } catch { $rejected = $true }
    if (-not $rejected -or -not (Test-Path -LiteralPath $first.path)) { throw 'handoff_stale_purge' }
    $purged = & $script -Mode Purge -Workspace $root -Language es -CaseId 'case-1' -ExpectedRevision 2 -ConfirmPurge | ConvertFrom-Json
    if ($purged.status -ne 'purged' -or (Test-Path -LiteralPath $first.path)) { throw 'handoff_purge' }
    $payload.objective = 'x' * 8000
    [IO.File]::WriteAllText($input, ($payload | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
    $oversize = $false
    try { $null = & $script -Mode Write -Workspace $root -Language es -CaseId 'case-1' -InputPath $input } catch { $oversize = $true }
    if (-not $oversize) { throw 'handoff_size_limit' }
    $payload.objective = 'Triage sintético'
    $payload.classification = 'Restringida'
    [IO.File]::WriteAllText($input, ($payload | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
    $restricted = $false
    try { $null = & $script -Mode Write -Workspace $root -Language es -CaseId 'case-1' -InputPath $input } catch { $restricted = $true }
    if (-not $restricted) { throw 'handoff_restricted_classification' }
    $payload.classification = 'Pública'
    [IO.File]::WriteAllText($input, ($payload | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
    $public = & $script -Mode Write -Workspace $root -Language es -CaseId 'case-1' -InputPath $input | ConvertFrom-Json
    if ($public.payload.classification -ne 'Pública') { throw 'handoff_public_classification' }
    [pscustomobject]@{ status = 'validated'; cases = 13 } | ConvertTo-Json
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
