[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InputPath,[Parameter(Mandatory=$true)][string]$OutputPath)
$ErrorActionPreference='Stop'
python (Join-Path $PSScriptRoot 'loto_assessment_core.py') correlate $InputPath --output $OutputPath
if($LASTEXITCODE -ne 0){throw 'No se pudo correlacionar el assessment.'}
Get-Item -LiteralPath $OutputPath | Select-Object FullName,Length
