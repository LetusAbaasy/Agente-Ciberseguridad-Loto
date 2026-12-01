[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [ValidateSet('wsl', 'hexstrike')]
    [string]$Channel
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$issues = New-Object Collections.Generic.List[string]
$record = $null

if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    $issues.Add('authorization_record_missing')
} else {
    try {
        $record = [IO.File]::ReadAllText([IO.Path]::GetFullPath($Path)) | ConvertFrom-Json
        if ($record -isnot [PSCustomObject]) {
            $issues.Add('authorization_record_invalid_root')
            $record = $null
        }
    } catch {
        $issues.Add('authorization_record_invalid_json')
    }
}

if ($null -ne $record) {
    foreach ($name in @('schema_version','enabled','owner','approval_reference','valid_from','valid_until','channels')) {
        if ($null -eq $record.PSObject.Properties[$name]) { $issues.Add("missing_field:$name") }
    }
    if ($issues.Count -eq 0) {
        if ($record.schema_version -cne '1.0') { $issues.Add('unsupported_schema') }
        if ($record.enabled -isnot [bool] -or $record.enabled -ne $true) { $issues.Add('authorization_disabled') }
        foreach ($name in @('owner','approval_reference')) {
            if ($record.$name -isnot [string] -or [string]::IsNullOrWhiteSpace($record.$name)) { $issues.Add("invalid_field:$name") }
        }
        if ($record.owner -ceq 'EJEMPLO - nombre del responsable') { $issues.Add('example_field:owner') }
        if ($record.approval_reference -ceq 'EJEMPLO - referencia de aprobacion') { $issues.Add('example_field:approval_reference') }
        $from = [DateTimeOffset]::MinValue
        $until = [DateTimeOffset]::MinValue
        $style = [Globalization.DateTimeStyles]::None
        $format = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$'
        if ($record.valid_from -isnot [string] -or $record.valid_from -cnotmatch $format -or
            -not [DateTimeOffset]::TryParse($record.valid_from, [Globalization.CultureInfo]::InvariantCulture, $style, [ref]$from)) {
            $issues.Add('invalid_valid_from')
        }
        if ($record.valid_until -isnot [string] -or $record.valid_until -cnotmatch $format -or
            -not [DateTimeOffset]::TryParse($record.valid_until, [Globalization.CultureInfo]::InvariantCulture, $style, [ref]$until)) {
            $issues.Add('invalid_valid_until')
        }
        if ($issues -notcontains 'invalid_valid_from' -and $issues -notcontains 'invalid_valid_until') {
            $now = [DateTimeOffset]::UtcNow
            if ($until -le $from -or $now -lt $from -or $now -ge $until) { $issues.Add('authorization_not_current') }
        }
        if ($record.channels -isnot [array] -or @($record.channels).Count -eq 0) {
            $issues.Add('invalid_channels')
        } else {
            foreach ($value in $record.channels) {
                if ($value -isnot [string] -or $value -cnotin @('wsl','hexstrike')) { $issues.Add('invalid_channel') }
            }
            if ($record.channels -cnotcontains $Channel) { $issues.Add('channel_not_authorized') }
        }
    }
}

[ordered]@{
    status = if ($issues.Count -eq 0) { 'record_valid' } else { 'invalid' }
    channel = $Channel
    errors = @($issues)
    limitation = 'Comprueba estructura y vigencia declarada; no autentica al aprobador ni demuestra autorización sobre un objetivo.'
} | ConvertTo-Json -Depth 4
if ($issues.Count -gt 0) { exit 1 }
