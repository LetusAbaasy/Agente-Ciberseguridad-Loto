[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$script = Join-Path $Root 'scripts\Protect-LotoEvidence.ps1'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('loto-evidence-test-' + [guid]::NewGuid().ToString('N'))
try {
    $source = Join-Path $temp 'source'
    $backups = Join-Path $temp 'backups'
    $restored = Join-Path $temp 'restored'
    New-Item -ItemType Directory -Path (Join-Path $source 'nested') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $source 'nested\evidence.txt'), 'synthetic evidence')
    $backup = (& $script -Mode Backup -Source $source -Destination $backups | ConvertFrom-Json)
    if ($backup.status -ne 'backed_up' -or $backup.file_count -ne 1 -or
        $backup.portable_recovery -ne $false -or
        (Get-FileHash -LiteralPath $backup.backup -Algorithm SHA256).Hash -ne $backup.sha256) { throw 'backup_failed' }
    $bytes = [IO.File]::ReadAllBytes($backup.backup)
    if ([Text.Encoding]::UTF8.GetString($bytes).Contains('synthetic evidence')) { throw 'backup_contains_plaintext' }
    $acl = Get-Acl -LiteralPath (Split-Path -Parent $backup.backup)
    if (-not $acl.AreAccessRulesProtected) { throw 'backup_acl_not_protected' }
    $restore = (& $script -Mode Restore -Source $backup.backup -Destination $restored | ConvertFrom-Json)
    if ($restore.status -ne 'restored' -or [IO.File]::ReadAllText((Join-Path $restored 'nested\evidence.txt')) -ne 'synthetic evidence') { throw 'restore_failed' }
    $rejected = $false
    try { $null = & $script -Mode Restore -Source $backup.backup -Destination $restored }
    catch { $rejected = $true }
    if (-not $rejected -or [IO.File]::ReadAllText((Join-Path $restored 'nested\evidence.txt')) -ne 'synthetic evidence') { throw 'existing_restore_not_preserved' }
    $bytes[[int]($bytes.Length / 2)] = $bytes[[int]($bytes.Length / 2)] -bxor 1
    $tampered = Join-Path $temp 'tampered.dpapi'
    [IO.File]::WriteAllBytes($tampered, $bytes)
    $rejected = $false
    try { $null = & $script -Mode Restore -Source $tampered -Destination (Join-Path $temp 'tampered-output') }
    catch { $rejected = $true }
    if (-not $rejected -or (Test-Path -LiteralPath (Join-Path $temp 'tampered-output'))) { throw 'tampered_backup_not_rejected' }
    [ordered]@{ status = 'validated'; checks = @('encrypted_backup', 'private_acl', 'restore', 'no_overwrite', 'tamper_rejected') } | ConvertTo-Json
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
