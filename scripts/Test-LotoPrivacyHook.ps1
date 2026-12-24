[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$hook = Join-Path (Split-Path -Parent $PSScriptRoot) '.github\hooks\Loto-PrivacyHook.ps1'
$publicHost = 'public' + '.loto.org'
$public = '{0}://{1}/notice' -f 'https', $publicHost
$private = '{0}://{1}/notice' -f 'https', '10.0.0.1'
function Invoke-TestHook([string]$Name, [string]$Url) {
    $payload = @{ toolName = $Name; toolArgs = @{ url = $Url } } | ConvertTo-Json -Compress
    $out = $payload | & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hook -Event preToolUse
    if ($LASTEXITCODE -ne 0) { throw 'El hook falló.' }
    return $out | ConvertFrom-Json
}
$blocked = Invoke-TestHook 'web_fetch' $private
if ($blocked.permissionDecision -ne 'deny') { throw 'private_url_not_blocked' }
$blocked = Invoke-TestHook 'web_fetch' ($public + '?token=private')
if ($blocked.permissionDecision -ne 'deny') { throw 'query_not_blocked' }
$allowed = Invoke-TestHook 'web_fetch' $public
if ($allowed.permissionDecision -ne 'ask') { throw 'public_url_not_approval_gated' }
if ($allowed.additionalContext -notmatch [regex]::Escape(('Indicador minimizado: ' + $public))) { throw 'indicator_not_shown' }
if ($allowed.additionalContext -notmatch [regex]::Escape(('Destino: ' + $publicHost))) { throw 'destination_not_shown' }
if ($allowed.additionalContext -notmatch 'Pública no verificada') { throw 'classification_not_shown' }
if ($allowed.additionalContext -notmatch 'procedencia pública') { throw 'provenance_warning_missing' }
$unknown = Invoke-TestHook 'other_tool' $private
if ($null -ne $unknown.PSObject.Properties['permissionDecision']) { throw 'unknown_tool_changed' }
$session = '{}' | & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hook -Event sessionStart | ConvertFrom-Json
if (-not $session.additionalContext -or $session.additionalContext -notmatch 'no intercepta') { throw 'session_warning_missing' }
[ordered]@{ status = 'validated'; checks = @('private_url', 'query', 'public_url', 'indicator', 'destination', 'classification', 'approval', 'provenance', 'other_tool', 'session_warning'); host_integration = 'not_tested' } | ConvertTo-Json
