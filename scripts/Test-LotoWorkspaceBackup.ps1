[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Loto.SafePaths.ps1')
. (Join-Path $PSScriptRoot 'Loto.WorkspaceArchive.ps1')
$root = Join-Path ([IO.Path]::GetTempPath()) ('loto-workspace-backup-test-' + [Guid]::NewGuid().ToString('N'))
$oldPass = $env:AGE_PASSPHRASE
$oldFactor = $env:AGE_PASSPHRASE_WORK_FACTOR
try {
    $workspace = Join-Path $root 'workspace'
    $folder = Join-Path $workspace 'nested'
    $restore = Join-Path $root 'restore'
    [void][IO.Directory]::CreateDirectory((Join-Path $folder 'empty'))
    [IO.File]::WriteAllText((Join-Path $folder 'sample.txt'), 'Datos sintéticos', (New-Object Text.UTF8Encoding($false)))
    $memory = New-Object IO.MemoryStream
    try {
        $written = Write-LotoArchive -Root $workspace -ExcludedFile (Join-Path $workspace 'backup.age') -Output $memory
        $memory.Position = 0
        [void][IO.Directory]::CreateDirectory($restore)
        $read = Read-LotoArchive -InputStream $memory -RestoreRoot $restore
        if ($written.files -ne 1 -or $read.entries -ne $written.entries -or
            -not (Test-Path -LiteralPath (Join-Path $restore 'nested\empty') -PathType Container) -or
            (Get-FileHash -LiteralPath (Join-Path $restore 'nested\sample.txt')).Hash -ne (Get-FileHash -LiteralPath (Join-Path $folder 'sample.txt')).Hash) { throw 'archive_restore' }
    } finally { $memory.Dispose() }
    $rejected = $false
    try { $null = Get-LotoArchiveName '../escape.txt' } catch { $rejected = $true }
    if (-not $rejected) { throw 'archive_traversal' }
    $bad = New-Object IO.MemoryStream
    $writer = New-Object IO.BinaryWriter($bad, [Text.Encoding]::UTF8, $true)
    try {
        $writer.Write([Text.Encoding]::ASCII.GetBytes('LOTO-ARCHIVE-001'))
        $writer.Write([int]1)
        $writer.Write([byte]2)
        $path = [Text.Encoding]::UTF8.GetBytes('../escape.txt')
        $writer.Write([int]$path.Length)
        $writer.Write($path)
        $writer.Flush()
        $bad.Position = 0
        $rejected = $false
        try { $null = Read-LotoArchive -InputStream $bad -RestoreRoot $restore } catch { $rejected = $true }
        if (-not $rejected -or (Test-Path -LiteralPath (Join-Path $root 'escape.txt'))) { throw 'archive_traversal_restore' }
    } finally { $writer.Dispose(); $bad.Dispose() }
    $age = Get-Command age.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $plugin = Get-Command age-plugin-batchpass.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $ageState = 'not_available'
    if ($age -and $plugin) {
        $env:AGE_PASSPHRASE = [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')
        $env:AGE_PASSPHRASE_WORK_FACTOR = '10'
        $encrypted = Join-Path $workspace 'backup.age'
        $encryptedResult = Write-LotoAgeArchive -Age $age.Source -Root $workspace -OutputPath $encrypted -Arguments '-e -j batchpass'
        $ageRestore = Join-Path $root 'age-restore'
        [void][IO.Directory]::CreateDirectory($ageRestore)
        $decryptedResult = Read-LotoAgeArchive -Age $age.Source -Source $encrypted -Arguments '-d -j batchpass' -RestoreRoot $ageRestore
        if ($encryptedResult.files -ne 1 -or $decryptedResult.files -ne 1 -or
            (Get-FileHash -LiteralPath (Join-Path $ageRestore 'nested\sample.txt')).Hash -ne (Get-FileHash -LiteralPath (Join-Path $folder 'sample.txt')).Hash -or
            (Test-Path -LiteralPath (Join-Path $ageRestore 'backup.age'))) { throw 'age_restore' }
        $originalHash = (Get-FileHash -LiteralPath $encrypted -Algorithm SHA256).Hash
        $rejected = $false
        try { $null = Write-LotoAgeArchive -Age $age.Source -Root $workspace -OutputPath $encrypted -Arguments '-e -j batchpass' } catch { $rejected = $true }
        if (-not $rejected -or (Get-FileHash -LiteralPath $encrypted -Algorithm SHA256).Hash -ne $originalHash) { throw 'age_overwrite' }
        $rightPass = $env:AGE_PASSPHRASE
        $env:AGE_PASSPHRASE = [Guid]::NewGuid().ToString('N')
        $rejected = $false
        try { $null = Read-LotoAgeArchive -Age $age.Source -Source $encrypted -Arguments '-d -j batchpass' } catch { $rejected = $true }
        finally { $env:AGE_PASSPHRASE = $rightPass }
        if (-not $rejected) { throw 'age_wrong_passphrase' }
        $damaged = Join-Path $root 'damaged.age'
        $bytes = [IO.File]::ReadAllBytes($encrypted)
        $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
        [IO.File]::WriteAllBytes($damaged, $bytes)
        $rejected = $false
        try { $null = Read-LotoAgeArchive -Age $age.Source -Source $damaged -Arguments '-d -j batchpass' } catch { $rejected = $true }
        if (-not $rejected) { throw 'age_tamper' }
        $truncated = Join-Path $root 'truncated.age'
        [IO.File]::WriteAllBytes($truncated, $bytes[0..([int]($bytes.Length / 2))])
        $rejected = $false
        try { $null = Read-LotoAgeArchive -Age $age.Source -Source $truncated -Arguments '-d -j batchpass' } catch { $rejected = $true }
        if (-not $rejected) { throw 'age_truncated' }
        $ageState = 'validated_with_synthetic_batchpass'
    }
    $rejected = $false
    try { $null = & (Join-Path $PSScriptRoot 'Invoke-LotoWorkspaceBackup.ps1') -Mode Backup -Source $workspace -Destination (Join-Path $root 'missing.age') -AgePath (Join-Path $root 'missing-age.exe') } catch { $rejected = $true }
    if (-not $rejected -or (Test-Path -LiteralPath (Join-Path $root 'missing.age'))) { throw 'age_missing' }
    [ordered]@{ status = if ($ageState -eq 'not_available') { 'partially_validated' } else { 'validated' }; archive = 'validated'; age = $ageState; interactive_passphrase = 'not_tested' } | ConvertTo-Json
} finally {
    $env:AGE_PASSPHRASE = $oldPass
    $env:AGE_PASSPHRASE_WORK_FACTOR = $oldFactor
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
