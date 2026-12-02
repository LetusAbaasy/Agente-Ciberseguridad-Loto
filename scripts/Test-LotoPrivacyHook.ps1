[CmdletBinding()]
param()
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$hook = Join-Path (Split-Path -Parent $PSScriptRoot) '.github\hooks\Loto-PrivacyHook.ps1'
$public = '{0}://{1}/notice' -f 'https', 'public.example.com'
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
if ($null -ne $allowed.PSObject.Properties['permissionDecision']) { throw 'public_url_not_deferred' }
$unknown = Invoke-TestHook 'other_tool' $private
if ($null -ne $unknown.PSObject.Properties['permissionDecision']) { throw 'unknown_tool_changed' }
$session = '{}' | & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hook -Event sessionStart | ConvertFrom-Json
if (-not $session.additionalContext -or $session.additionalContext -notmatch 'no intercepta') { throw 'session_warning_missing' }
[ordered]@{ status = 'validated'; checks = @('private_url', 'query', 'public_url', 'other_tool', 'session_warning'); host_integration = 'not_tested' } | ConvertTo-Json
