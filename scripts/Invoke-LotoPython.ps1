[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('validate', 'import', 'doctor', 'install', 'manifest-verify', 'manifest-create', 'package-check')]
    [string]$Action,
    [string]$Root = '',
    [string]$Path = '',
    [string]$Output = '',
    [string]$Format = 'auto',
    [string]$Workspace = '',
    [ValidateSet('Lab', 'Production')]
    [string]$Profile = 'Production',
    [ValidateSet('Pública', 'Interna', 'Confidencial', 'Restringida')]
    [string]$Classification = 'Pública',
    [switch]$SkipManifest
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $PSScriptRoot
}
$rootPath = [IO.Path]::GetFullPath($Root)
$python = Get-Command 'python' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $python) {
    $python = Get-Command 'python3' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
}
if (-not $python) {
    throw 'No se encontró Python 3.10+ en PATH para ejecutar el wrapper loto.'
}

$env:PYTHONPATH = Join-Path $rootPath 'src'

switch ($Action) {
    'doctor' {
        & $python.Source -m loto doctor --root $rootPath
    }
    'validate' {
        if ([string]::IsNullOrWhiteSpace($Path)) { throw 'Indica -Path para validate.' }
        & $python.Source -m loto validate $Path
    }
    'import' {
        if ([string]::IsNullOrWhiteSpace($Path) -or [string]::IsNullOrWhiteSpace($Output)) {
            throw 'Indica -Path y -Output para import.'
        }
        & $python.Source -m loto import $Path --format $Format --output $Output
    }
    'install' {
        if ([string]::IsNullOrWhiteSpace($Workspace)) { throw 'Indica -Workspace para install.' }
        & $python.Source -m loto install --source $rootPath --workspace $Workspace --profile $Profile
    }
    'manifest-verify' {
        & $python.Source -c "import json, pathlib, sys; import loto.manifest as m; p=pathlib.Path(sys.argv[1]); 
try:
 r=m.verify_manifest(p)
except Exception as e:
 r={'status':'failed','manifest':str(p/'MANIFEST.sha256.json'),'checked_files':0,'errors':[str(e)]}
print(json.dumps(r,ensure_ascii=False,indent=2))
sys.exit(0 if r['status']=='verified' else 1)" $rootPath
    }
    'manifest-create' {
        & $python.Source -c "import json, pathlib, sys; from loto.manifest import create_manifest; r = create_manifest(pathlib.Path(sys.argv[1]), classification=sys.argv[2]); print(json.dumps(r, ensure_ascii=False, indent=2))" $rootPath $Classification
    }
    'package-check' {
        $skip = if ($SkipManifest) { '1' } else { '0' }
        & $python.Source -c "import json, pathlib, sys; from loto.package_check import validate_package; r = validate_package(pathlib.Path(sys.argv[1]), skip_manifest=(sys.argv[2] == '1')); print(json.dumps(r, ensure_ascii=False, indent=2)); sys.exit(0 if r['status'] == 'validated' else 1)" $rootPath $skip
    }
}
exit $LASTEXITCODE
