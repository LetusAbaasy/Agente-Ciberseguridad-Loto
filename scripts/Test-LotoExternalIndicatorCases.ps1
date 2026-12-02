[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$validator = Join-Path $PSScriptRoot 'Test-LotoExternalIndicator.ps1'
$cases = @(
    @{ Type = 'ip'; Value = '10.1.2.3'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = '172.31.0.1'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = '192.168.1.1'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = '::ffff:10.1.2.3'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = 'fd00::1'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = '2001:db8::1'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = '2001:20::1'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = '2002:0a00:0001::1'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'ip'; Value = '3fff::1'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'domain'; Value = 'server.corp.example'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'domain'; Value = 'host.intranet.company.com'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'domain'; Value = 'server'; Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'url'; Value = ('http:' + [char]47 + [char]47 + '10.0.0.1/status'); Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'url'; Value = ('https:' + [char]47 + [char]47 + 'public.example.com/a?token=secret'); Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'domain'; Value = ('C:' + [char]92 + 'private' + [char]92 + 'report.txt'); Class = 'public_confirmed'; Expected = 'blocked' },
    @{ Type = 'hash'; Value = ('a' * 64); Class = 'unknown'; Expected = 'blocked' },
    @{ Type = 'hash'; Value = ('a' * 64); Class = 'internal'; Expected = 'blocked' },
    @{ Type = 'hash'; Value = ('a' * 64); Class = 'public_confirmed'; Expected = 'requires_approval' },
    @{ Type = 'cve'; Value = 'CVE-2026-1234'; Class = 'public_confirmed'; Expected = 'requires_approval' },
    @{ Type = 'ip'; Value = '8.8.8.8'; Class = 'public_confirmed'; Expected = 'requires_approval' }
)
foreach ($case in $cases) {
    $result = & $validator -Type $case.Type -Indicator $case.Value -Classification $case.Class -InternalDomains @('intranet.company.com') | ConvertFrom-Json
    if ($result.status -ne $case.Expected -or $result.external_queries_performed -ne $false) { throw "indicator_case_failed:$($case.Type):$($case.Expected):$($result.status)" }
    if ($result.status -eq 'blocked' -and $null -ne $result.indicator) { throw 'blocked_indicator_disclosed' }
}
[pscustomobject]@{ status = 'validated'; cases = $cases.Count; external_queries_performed = $false } | ConvertTo-Json
