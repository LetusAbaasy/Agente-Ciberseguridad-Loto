[CmdletBinding()]
param([string]$Root = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('loto-inventory-test-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $temp | Out-Null
    $virtualbox = Join-Path $temp 'virtualbox.cmd'
    $vagrant = Join-Path $temp 'vagrant.cmd'
    $commands = @(
        '@echo off',
        'if "%1 %2"=="list vms" goto registered',
        'if "%1 %2"=="list runningvms" goto running',
        'if "%1 %2"=="guestproperty enumerate" goto properties',
        'exit /b 2',
        ':registered',
        'echo "with-ip" {00000000-0000-0000-0000-000000000001}',
        'echo "no-ip" {00000000-0000-0000-0000-000000000002}',
        'echo "error" {00000000-0000-0000-0000-000000000003}',
        'echo "off" {00000000-0000-0000-0000-000000000004}',
        'exit /b 0',
        ':running',
        'echo "with-ip" {00000000-0000-0000-0000-000000000001}',
        'echo "no-ip" {00000000-0000-0000-0000-000000000002}',
        'echo "error" {00000000-0000-0000-0000-000000000003}',
        'exit /b 0',
        ':properties',
        'if "%3"=="00000000-0000-0000-0000-000000000001" goto withip',
        'if "%3"=="00000000-0000-0000-0000-000000000002" goto noip',
        'exit /b 9',
        ':withip',
        'echo Name: /VirtualBox/GuestInfo/Net/0/V4/IP, value: 10.0.2.15, timestamp: 0, flags:',
        'echo Name: /VirtualBox/GuestInfo/Net/1/V4/IP, value: 192.0.2.10, timestamp: 0, flags:',
        'exit /b 0',
        ':noip',
        'echo No properties found.',
        'exit /b 0'
    )
    [IO.File]::WriteAllText($virtualbox, (($commands -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($vagrant, "@echo off`r`necho example/box (virtualbox, 1.0)`r`nexit /b 0`r`n", [Text.Encoding]::ASCII)
    $inventory = & (Join-Path $Root 'scripts\Get-LotoLabInventory.ps1') -VBoxManagePath $virtualbox -VagrantPath $vagrant | ConvertFrom-Json
    $byName = @{}
    foreach ($machine in $inventory.virtualbox_machines) { $byName[$machine.name] = $machine }
    if ($byName['with-ip'].ipv4_status -ne 'reported' -or
        $byName['with-ip'].ipv4.Count -ne 2 -or
        $byName['with-ip'].ipv4 -notcontains '10.0.2.15' -or
        $byName['with-ip'].ipv4 -notcontains '192.0.2.10') { throw 'reported_ip_invalid' }
    if ($byName['no-ip'].ipv4_status -ne 'unavailable' -or $byName['no-ip'].ipv4.Count -ne 0) { throw 'missing_ip_invalid' }
    if ($byName['off'].ipv4_status -ne 'not_running' -or $byName['off'].ipv4.Count -ne 0) { throw 'stopped_vm_invalid' }
    if ($byName['error'].ipv4_status -ne 'query_failed' -or -not $byName['error'].ipv4_error) { throw 'error_not_reported' }
    [ordered]@{ status = 'validated'; checks = @('multiple_ipv4','unavailable','stopped','query_error'); errors = @() } | ConvertTo-Json
} catch {
    [ordered]@{ status = 'failed'; errors = @($_.Exception.Message) } | ConvertTo-Json
    exit 1
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
