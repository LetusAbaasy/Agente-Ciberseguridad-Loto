[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InputPath,[Parameter(Mandatory=$true)][string]$OutputPath)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
python (Join-Path $root 'scripts\loto_assessment_core.py') dashboard $InputPath --output $OutputPath
if($LASTEXITCODE -ne 0){throw 'No se pudo generar el dashboard.'}
Get-Item -LiteralPath $OutputPath | Select-Object FullName,Length
