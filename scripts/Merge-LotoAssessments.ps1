[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InputPath,[Parameter(Mandatory=$true)][string]$OutputPath)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$srcPath=Join-Path $root 'src'
$env:PYTHONPATH=if($env:PYTHONPATH){"$srcPath;$env:PYTHONPATH"}else{$srcPath}
python -m loto correlate $InputPath --output $OutputPath
if($LASTEXITCODE -ne 0){throw 'No se pudo correlacionar el assessment.'}
Get-Item -LiteralPath $OutputPath | Select-Object FullName,Length
