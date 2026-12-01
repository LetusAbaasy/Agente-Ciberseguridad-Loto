[CmdletBinding()]
param([string]$Root = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('loto-guest-ip-test-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $temp | Out-Null
    [IO.File]::WriteAllText((Join-Path $temp 'Vagrantfile'), '# fixture')
    $activeId = '00000000-0000-0000-0000-000000000001'
    $offId = '00000000-0000-0000-0000-000000000002'
    foreach ($name in @('active','fail','empty','off')) {
        $idDir = Join-Path $temp ('.vagrant\machines\' + $name + '\virtualbox')
        New-Item -ItemType Directory -Path $idDir -Force | Out-Null
        $id = if ($name -eq 'off') { $offId } else { $activeId }
        [IO.File]::WriteAllText((Join-Path $idDir 'id'), $id)
    }
    $vbox = Join-Path $temp 'virtualbox.cmd'
    $vagrant = Join-Path $temp 'vagrant.cmd'
    [IO.File]::WriteAllText($vbox, "@echo off`r`necho `"active`" {$activeId}`r`nexit /b 0`r`n", [Text.Encoding]::ASCII)
    $commands = @(
        '@echo off',
        'if "%2"=="fail" exit /b 7',
        'if "%2"=="empty" exit /b 0',
        'echo 1: lo    inet 127.0.0.1/8 scope host lo',
        'echo 2: eth1    inet 192.0.2.10/24 scope global eth1',
        'exit /b 0'
    )
    [IO.File]::WriteAllText($vagrant, (($commands -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
    $script = Join-Path $Root 'scripts\Get-LotoVagrantGuestIPv4.ps1'
    $result = & $script -Directory $temp -Machine active -VBoxManagePath $vbox -VagrantPath $vagrant -Confirm:$false | ConvertFrom-Json
    if ($result.status -ne 'reported' -or $result.ipv4.Count -ne 2 -or
        $result.ipv4[1].address -ne '192.0.2.10' -or $result.ipv4[1].interface -ne 'eth1' -or $result.ipv4[1].prefix -ne 24) { throw 'guest_addresses_invalid' }
    foreach ($name in @('off','fail','empty')) {
        $thrown = $false
        try { & $script -Directory $temp -Machine $name -VBoxManagePath $vbox -VagrantPath $vagrant -Confirm:$false | Out-Null }
        catch { $thrown = $true }
        if (-not $thrown) { throw "failure_not_reported:$name" }
    }
    [ordered]@{ status = 'validated'; checks = @('interfaces_and_prefixes','stopped_vm','ssh_error','empty_output'); errors = @() } | ConvertTo-Json
} catch {
    [ordered]@{ status = 'failed'; errors = @($_.Exception.Message) } | ConvertTo-Json
    exit 1
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
