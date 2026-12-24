[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,
    [string[]]$Extensions = @('.md', '.json', '.yml', '.yaml', '.txt', '.csv', '.ps1', '.py', '.js', '.ts', '.xml'),
    [switch]$Recurse,
    [switch]$Documentation
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$errors = @()
$utf8 = New-Object System.Text.UTF8Encoding($false, $true)
$files = @()

foreach ($inputPath in $Path) {
    foreach ($candidatePath in @($inputPath -split ',' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
        $resolved = Resolve-Path -LiteralPath $candidatePath.Trim() -ErrorAction Stop
        foreach ($item in @($resolved)) {
        $target = Get-Item -LiteralPath $item.Path -Force
        if ($target -is [System.IO.FileInfo]) { $files += $target; continue }
        $options = @{ LiteralPath = $target.FullName; File = $true; Force = $true }
        if ($Recurse) { $options.Recurse = $true }
        foreach ($file in @(Get-ChildItem @options)) { $files += $file }
        }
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
    $mojibakePattern = ('[' + [char]0x00C3 + [char]0x00C2 + [char]0x00E2 + [char]0x00F0 + '][^\r\n]{0,2}[' + [char]0x0080 + '-' + [char]0x00BF + ']')
    if ($text -match $mojibakePattern) {
        $errors += [ordered]@{ path = $file.FullName; issue = 'mojibake'; detail = 'Contiene una secuencia compatible con texto UTF-8 mal decodificado.' }
    }
    if ($text -match '(?i)(validaci|afectaci|explotaci|correcci|revisi|versi|regi|p.blic|ejecuci|c.dig)\?[a-záéíóúüñ]') {
        $errors += [ordered]@{ path = $file.FullName; issue = 'accent_substitution'; detail = 'Contiene sustitución de tilde dentro de una palabra.' }
    }
}

if ($Documentation) {
    $markdownFiles = @($files | Where-Object { $_.Extension -ieq '.md' })
    $spanishFiles = @($markdownFiles | Where-Object { $_.Name -match '\.es\.md$' })
    $spanishText = ($spanishFiles | ForEach-Object { [IO.File]::ReadAllText($_.FullName, [Text.Encoding]::UTF8) }) -join "`n"
    foreach ($codePoint in @(0x00E1, 0x00E9, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00BF)) {
        $character = [char]$codePoint
        if (-not $spanishText.Contains($character)) {
            $errors += [ordered]@{ path = 'documentation'; issue = 'missing_latin_character'; detail = ('No aparece U+{0:X4} en el conjunto de documentación española.' -f $codePoint) }
        }
    }
    foreach ($spanishFile in $spanishFiles) {
        $englishName = $spanishFile.Name -replace '\.es\.md$', '.md'
        $englishPath = Join-Path $spanishFile.DirectoryName $englishName
        if (-not (Test-Path -LiteralPath $englishPath -PathType Leaf)) {
            $errors += [ordered]@{ path = $spanishFile.FullName; issue = 'missing_language_pair'; detail = ('No existe la versión inglesa {0}.' -f $englishName) }
        }
    }
}

$result = [ordered]@{ status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }; files_checked = $seen.Count; errors = @($errors) }
$result | ConvertTo-Json -Depth 6
if ($errors.Count -gt 0) { exit 1 }

