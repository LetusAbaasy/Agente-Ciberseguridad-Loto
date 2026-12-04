[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InputPath,[Parameter(Mandatory=$true)][string]$OutputPath,[string[]]$Catalog=@())
$ErrorActionPreference='Stop'
$args=@((Join-Path $PSScriptRoot 'loto_assessment_core.py'),'validate-refs',$InputPath,'--output',$OutputPath)
foreach($c in $Catalog){$args += @('--catalog',$c)}
python @args
if($LASTEXITCODE -ne 0){throw 'Se encontraron referencias no válidas o ausentes.'}
Get-Content -LiteralPath $OutputPath -Raw -Encoding UTF8
