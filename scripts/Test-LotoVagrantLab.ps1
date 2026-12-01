[CmdletBinding()]
param([string]$Root = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('loto-lab-test-' + [Guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $temp | Out-Null
    $script = Join-Path $Root 'scripts\New-LotoVagrantLab.ps1'
    $specPath = Join-Path $temp 'spec.json'
    $lab = Join-Path $temp 'lab'
    $spec = @{ machines = @(
        @{ name = 'ubuntu-lab'; box = 'example/ubuntu'; box_version = '1.0'; os = 'ubuntu'; memory_mb = 2048; cpus = 2 },
        @{ name = 'windows-lab'; box = 'example/windows'; box_version = '1.0'; os = 'windows'; memory_mb = 4096; cpus = 2 }
    ) }
    [IO.File]::WriteAllText($specPath, ($spec | ConvertTo-Json -Depth 5))
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Directory $lab -SpecPath $specPath -WhatIf
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $lab)) { throw 'whatif_changed_lab' }
    $result = (& $script -Directory $lab -SpecPath $specPath | ConvertFrom-Json)
    if ($result.status -ne 'created' -or $result.machines -ne 2) { throw 'lab_not_created' }
    $file = Join-Path $lab 'Vagrantfile'
    $content = [IO.File]::ReadAllText($file)
    foreach ($part in @('ubuntu-lab','windows-lab','vm.vm.communicator = "winrm"','vm.vm.box_version = "1.0"','disabled: true')) {
        if (-not $content.Contains($part)) { throw "missing_configuration:$part" }
    }
    if ($content -match 'private_network|public_network|forwarded_port|provision') { throw 'unexpected_network_or_provision' }
    try { & $script -Directory $lab -SpecPath $specPath | Out-Null; throw 'overwrite_accepted' } catch {
        if ($_.Exception.Message -eq 'overwrite_accepted') { throw }
    }
    if ([IO.File]::ReadAllText($file) -ne $content) { throw 'existing_file_modified' }
    $spec.machines[0].box = 'example/ubuntu"; system("bad")'
    [IO.File]::WriteAllText($specPath, ($spec | ConvertTo-Json -Depth 5))
    try { & $script -Directory (Join-Path $temp 'invalid') -SpecPath $specPath | Out-Null; throw 'invalid_box_accepted' } catch {
        if ($_.Exception.Message -eq 'invalid_box_accepted') { throw }
    }
    if (Test-Path -LiteralPath (Join-Path $temp 'invalid')) { throw 'invalid_lab_created' }
    $vagrant = Get-Command vagrant.exe -ErrorAction SilentlyContinue
    if ($vagrant) {
        Push-Location -LiteralPath $lab
        try {
            $output = & $vagrant.Source validate 2>&1
            if ($LASTEXITCODE -ne 0) { throw "vagrant_validate_failed:$($output -join ' ')" }
        } finally { Pop-Location }
    }
    [ordered]@{ status = 'validated'; checks = @('whatif','two_systems','no_overwrite','invalid_box','vagrant_validate_when_available'); errors = @() } | ConvertTo-Json
} catch {
    [ordered]@{ status = 'failed'; errors = @($_.Exception.Message) } | ConvertTo-Json
    exit 1
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
