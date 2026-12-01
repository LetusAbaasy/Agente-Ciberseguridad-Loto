[CmdletBinding()]
param([string]$Root = '')

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$validator = Join-Path $Root 'scripts\Test-ExecutionAuthorization.ps1'
$template = Join-Path $Root 'governance\execution-authorization.template.json'
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('loto-execution-test-' + [Guid]::NewGuid().ToString('N'))

function Test-Record([string]$Path, [string]$Channel, [bool]$Valid, [string]$ExpectedError) {
    $raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $validator -Path $Path -Channel $Channel
    $exitCode = $LASTEXITCODE
    $result = ($raw -join "`n") | ConvertFrom-Json
    if ($Valid -and ($exitCode -ne 0 -or $result.status -ne 'record_valid')) { throw "valid_record_rejected:$Channel" }
    if (-not $Valid -and ($exitCode -eq 0 -or $result.status -ne 'invalid' -or $result.errors -notcontains $ExpectedError)) {
        throw "invalid_record_accepted:$ExpectedError"
    }
}

try {
    New-Item -ItemType Directory -Path $tempRoot | Out-Null
    $path = Join-Path $tempRoot 'record.json'
    $record = [ordered]@{
        schema_version = '1.0'; enabled = $true; owner = 'synthetic'; approval_reference = 'synthetic'
        valid_from = '2020-01-01T00:00:00Z'; valid_until = '2099-01-01T00:00:00Z'; channels = @('wsl','hexstrike')
    }
    [IO.File]::WriteAllText($path, ($record | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Test-Record $path 'wsl' $true ''
    Test-Record $path 'hexstrike' $true ''
    $record.approval_reference = 'Confirmacion en chat por responsable ficticio, 2026-01-01T10:00:00-05:00'
    [IO.File]::WriteAllText($path, ($record | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Test-Record $path 'wsl' $true ''
    Test-Record $template 'wsl' $false 'authorization_disabled'
    $example = [IO.File]::ReadAllText($template) | ConvertFrom-Json
    $example.enabled = $true
    [IO.File]::WriteAllText($path, ($example | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Test-Record $path 'wsl' $false 'example_field:owner'
    Test-Record $path 'wsl' $false 'example_field:approval_reference'
    $record.valid_until = '2021-01-01T00:00:00Z'
    [IO.File]::WriteAllText($path, ($record | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Test-Record $path 'wsl' $false 'authorization_not_current'
    $record.valid_until = '2099-01-01T00:00:00Z'
    $record.channels = @('wsl')
    [IO.File]::WriteAllText($path, ($record | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Test-Record $path 'hexstrike' $false 'channel_not_authorized'
    [IO.File]::WriteAllText($path, 'null')
    Test-Record $path 'wsl' $false 'authorization_record_invalid_root'
    Test-Record (Join-Path $tempRoot 'missing.json') 'wsl' $false 'authorization_record_missing'
    [ordered]@{ status = 'validated'; checks = @('channels','chat_approval_reference','disabled_template','expired','missing','invalid_root'); errors = @() } | ConvertTo-Json
} catch {
    [ordered]@{ status = 'failed'; errors = @($_.Exception.Message) } | ConvertTo-Json
    exit 1
} finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}
