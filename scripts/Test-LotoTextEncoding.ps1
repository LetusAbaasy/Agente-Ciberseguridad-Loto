[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,
    [string[]]$Extensions = @('.md', '.json', '.yml', '.yaml', '.txt', '.csv', '.ps1', '.py', '.js', '.ts', '.xml'),
    [switch]$Recurse
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$errors = @()
$utf8 = New-Object System.Text.UTF8Encoding($false, $true)
$files = @()

foreach ($inputPath in $Path) {
    $resolved = Resolve-Path -LiteralPath $inputPath -ErrorAction Stop
    foreach ($item in @($resolved)) {
        $target = Get-Item -LiteralPath $item.Path -Force
        if ($target -is [System.IO.FileInfo]) { $files += $target; continue }
        $options = @{ LiteralPath = $target.FullName; File = $true; Force = $true }
        if ($Recurse) { $options.Recurse = $true }
        foreach ($file in @(Get-ChildItem @options)) { $files += $file }
    }
}

$seen = @{}
foreach ($file in $files) {
    if ($seen.ContainsKey($file.FullName)) { continue }
    $seen[$file.FullName] = $true
    if ($Extensions -notcontains $file.Extension.ToLowerInvariant()) { continue }
    try {
        $bytes = [IO.File]::ReadAllBytes($file.FullName)
        $text = $utf8.GetString($bytes)
    } catch {
        $errors += [ordered]@{ path = $file.FullName; issue = 'invalid_utf8'; detail = $_.Exception.Message }
        continue
    }
    if ($text.Contains([char]0xfffd)) {
        $errors += [ordered]@{ path = $file.FullName; issue = 'replacement_character'; detail = 'Contiene U+FFFD.' }
    }
    $mojibakePattern = ('[' + [char]0x00C3 + '].|[' + [char]0x00C2 + '].|[' + [char]0x00E2 + '].|[' + [char]0x00F0 + '].')
    if ($text -match $mojibakePattern) {
    }
    if ($text -match '(?i)(validaci|afectaci|explotaci|correcci|revisi|versi|regi|p.blic|ejecuci|c.dig)[?]') {
        $errors += [ordered]@{ path = $file.FullName; issue = 'accent_substitution'; detail = 'Contiene sustitución sospechosa en vocabulario conocido.' }
    }
}

$result = [ordered]@{ status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }; files_checked = $seen.Count; errors = @($errors) }
$result | ConvertTo-Json -Depth 6
if ($errors.Count -gt 0) { exit 1 }

