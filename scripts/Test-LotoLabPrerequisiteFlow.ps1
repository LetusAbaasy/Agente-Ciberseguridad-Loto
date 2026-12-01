[CmdletBinding()]
param([string]$Root = '')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('loto-prerequisite-test-' + [Guid]::NewGuid().ToString('N'))
$oldPath = $env:PATH
$oldProgramFiles = $env:ProgramFiles
$oldTestBin = $env:LOTO_TEST_BIN
$oldTestProgramFiles = $env:LOTO_TEST_PROGRAMFILES
$oldTestInstall = $env:LOTO_TEST_INSTALL
$oldTestPackage = $env:LOTO_TEST_PACKAGE
$oldFakeFailure = $env:LOTO_FAKE_WINGET_FAIL
$oldFakeInstallDir = $env:LOTO_FAKE_INSTALL_DIR
try {
    $bin = Join-Path $temp 'bin'
    $programFiles = Join-Path $temp 'program-files'
    New-Item -ItemType Directory -Path $bin, $programFiles -Force | Out-Null
    $env:PATH = $bin
    $env:ProgramFiles = $programFiles
    $check = Join-Path $Root 'scripts\Test-LotoLabPrerequisites.ps1'
    $install = Join-Path $Root 'scripts\Install-LotoLabPrerequisite.ps1'
    $powerShell = Join-Path $PSHOME 'powershell.exe'
    $fixture = @'
using System;
using System.IO;
using System.Reflection;
public class LotoFakeWinget {
    public static int Main(string[] args) {
        if (Environment.GetEnvironmentVariable("LOTO_FAKE_WINGET_FAIL") == "1") return 7;
        if (args.Length != 10 || args[0] != "install" || args[1] != "--id" ||
            args[2] != "Hashicorp.Vagrant" || args[6] != "--version" || args[7] != "1.0") return 9;
        string directory = Path.Combine(Environment.GetEnvironmentVariable("LOTO_FAKE_INSTALL_DIR"), "Vagrant", "bin");
        Directory.CreateDirectory(directory);
        File.Copy(Assembly.GetExecutingAssembly().Location, Path.Combine(directory, "vagrant.exe"));
        return 0;
    }
}
'@
    Add-Type -TypeDefinition $fixture -OutputAssembly (Join-Path $bin 'winget.exe') -OutputType ConsoleApplication
    $env:LOTO_TEST_BIN = $bin
    $env:LOTO_TEST_PROGRAMFILES = $programFiles
    $env:LOTO_TEST_INSTALL = $install
    $env:LOTO_FAKE_INSTALL_DIR = $programFiles
    $status = & $check | ConvertFrom-Json
    if ($status.vagrant.found -or $status.virtualbox.found -or -not $status.winget.found) { throw 'missing_detection_failed' }
    foreach ($package in @('Vagrant','VirtualBox')) {
        $env:LOTO_TEST_PACKAGE = $package
        $command = '$env:PATH=$env:LOTO_TEST_BIN; $env:ProgramFiles=$env:LOTO_TEST_PROGRAMFILES; & $env:LOTO_TEST_INSTALL -Package $env:LOTO_TEST_PACKAGE -Version 1.0 -WhatIf'
        $output = @(& $powerShell -NoProfile -ExecutionPolicy Bypass -Command $command)
        if ($LASTEXITCODE -ne 0) { throw "preview_failed:$package" }
        $json = @($output | Where-Object { $_ -notmatch '^What if:|^Whatif:' }) -join "`n"
        $preview = $json | ConvertFrom-Json
        $expected = if ($package -eq 'Vagrant') { 'Hashicorp.Vagrant' } else { 'Oracle.VirtualBox' }
        if ($preview.status -ne 'planned' -or $preview.package -ne $expected) { throw "preview_invalid:$package" }
    }
    $result = & $install -Package Vagrant -Version '1.0' -Confirm:$false | ConvertFrom-Json
    if ($result.status -ne 'installed' -or -not (Test-Path -LiteralPath $result.path -PathType Leaf)) { throw 'mock_install_failed' }
    $env:LOTO_FAKE_WINGET_FAIL = '1'
    $failed = $false
    try { & $install -Package VirtualBox -Version '1.0' -Confirm:$false | Out-Null }
    catch { $failed = $_.Exception.Message -match 'código 7' }
    $env:LOTO_FAKE_WINGET_FAIL = $null
    if (-not $failed) { throw 'mock_install_error_not_reported' }
    Remove-Item -LiteralPath (Join-Path $programFiles 'Vagrant\bin\vagrant.exe')
    $vagrant = Join-Path $bin 'vagrant.exe'
    $vbox = Join-Path $bin 'VBoxManage.exe'
    [IO.File]::WriteAllText($vagrant, 'not executable')
    [IO.File]::WriteAllText($vbox, 'not executable')
    $status = & $check -VagrantPath $bin -VBoxManagePath $vbox | ConvertFrom-Json
    if (-not $status.vagrant.found -or -not $status.virtualbox.found -or $status.vagrant.path -ne $vagrant -or $status.virtualbox.path -ne $vbox) { throw 'provided_paths_failed' }
    $failed = $false
    try { & $check -VagrantPath (Join-Path $temp 'missing') | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'missing_explicit_path_accepted' }
    $failed = $false
    try { & $check -VBoxManagePath 'relative.exe' | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'relative_explicit_path_accepted' }
    $result = & $install -Package Vagrant -Version '1.0' -Confirm:$false | ConvertFrom-Json
    if ($result.status -ne 'already_present') { throw 'installed_package_not_skipped' }
    [ordered]@{ status = 'validated'; checks = @('missing_detection','provided_file_and_directory','invalid_paths','winget_previews','mock_install','mock_install_error','existing_not_reinstalled'); errors = @() } | ConvertTo-Json
} catch {
    [ordered]@{ status = 'failed'; errors = @($_.Exception.ToString(), $_.ScriptStackTrace) } | ConvertTo-Json
    exit 1
} finally {
    $env:PATH = $oldPath
    $env:ProgramFiles = $oldProgramFiles
    $env:LOTO_TEST_BIN = $oldTestBin
    $env:LOTO_TEST_PROGRAMFILES = $oldTestProgramFiles
    $env:LOTO_TEST_INSTALL = $oldTestInstall
    $env:LOTO_TEST_PACKAGE = $oldTestPackage
    $env:LOTO_FAKE_WINGET_FAIL = $oldFakeFailure
    $env:LOTO_FAKE_INSTALL_DIR = $oldFakeInstallDir
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
