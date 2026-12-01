[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BundlePath,
    [Parameter(Mandatory = $true)]
    [string]$Query,
    [ValidateSet('all', 'group', 'technique', 'software')]
    [string]$ObjectType = 'all',
    [switch]$IncludeTechniques,
    [ValidateRange(1, 500)]
    [int]$Limit = 50
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$resolved = [IO.Path]::GetFullPath($BundlePath)
if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { throw "No existe el bundle STIX: $resolved" }
if ([IO.Path]::GetExtension($resolved) -ne '.json') { throw 'El bundle STIX debe ser JSON.' }

function Get-PropertyValue {
    param([object]$Object, [string]$Name, [object]$Default = $null)
    if ($null -ne $Object -and $Object.PSObject.Properties.Name -contains $Name) { return $Object.$Name }
    return $Default
}

function Get-ExternalId {
    param([object]$Object)
    foreach ($reference in @(Get-PropertyValue $Object 'external_references' @())) {
        $sourceName = [string](Get-PropertyValue $reference 'source_name' '')
        $externalId = [string](Get-PropertyValue $reference 'external_id' '')
        if ($externalId -match '^(G|T|S|M)\d{4}(\.\d{3})?$' -and $sourceName -match 'mitre') { return $externalId }
    }
    return $null
}

function Test-ActiveObject {
    param([object]$Object)
    return -not [bool](Get-PropertyValue $Object 'revoked' $false) -and -not [bool](Get-PropertyValue $Object 'x_mitre_deprecated' $false)
}

function Convert-AttackObject {
    param([object]$Object)
    $externalId = Get-ExternalId $Object
    $phases = @()
    foreach ($phase in @(Get-PropertyValue $Object 'kill_chain_phases' @())) {
        $phaseName = [string](Get-PropertyValue $phase 'phase_name' '')
        if ($phaseName) { $phases += $phaseName }
    }
    return [ordered]@{
        stix_id = [string](Get-PropertyValue $Object 'id' '')
        external_id = $externalId
        type = [string](Get-PropertyValue $Object 'type' '')
        name = [string](Get-PropertyValue $Object 'name' '')
        aliases = @((Get-PropertyValue $Object 'aliases' @()))
        tactics = @($phases | Sort-Object -Unique)
        created = Get-PropertyValue $Object 'created' $null
        modified = Get-PropertyValue $Object 'modified' $null
        revoked = [bool](Get-PropertyValue $Object 'revoked' $false)
        deprecated = [bool](Get-PropertyValue $Object 'x_mitre_deprecated' $false)
    }
}

$raw = [IO.File]::ReadAllText($resolved)
try { $bundle = $raw | ConvertFrom-Json } catch { throw "JSON STIX inválido: $($_.Exception.Message)" }
if ($bundle.PSObject.Properties.Name -notcontains 'objects') { throw 'El JSON no contiene la colección objects de un bundle STIX.' }
$objects = @($bundle.objects)
$byId = @{}
foreach ($object in $objects) {
    $id = [string](Get-PropertyValue $object 'id' '')
    if ($id) { $byId[$id] = $object }
}

$allowedTypes = switch ($ObjectType) {
    'group' { @('intrusion-set') }
    'technique' { @('attack-pattern') }
    'software' { @('malware', 'tool') }
    default { @('intrusion-set', 'attack-pattern', 'malware', 'tool') }
}
$queryLower = $Query.ToLowerInvariant()
$matches = @()
foreach ($object in $objects) {
    $type = [string](Get-PropertyValue $object 'type' '')
    if ($allowedTypes -notcontains $type) { continue }
    $externalId = [string](Get-ExternalId $object)
    $name = [string](Get-PropertyValue $object 'name' '')
    $aliases = @((Get-PropertyValue $object 'aliases' @()))
    $haystack = (($externalId, $name) + $aliases) -join "`n"
    if ($haystack.ToLowerInvariant().Contains($queryLower)) { $matches += $object }
}
$matches = @($matches | Sort-Object @{ Expression = { if ((Get-ExternalId $_) -eq $Query) { 0 } else { 1 } } }, @{ Expression = { [string](Get-PropertyValue $_ 'name' '') } } | Select-Object -First $Limit)

$results = @()
foreach ($match in $matches) {
    $entry = Convert-AttackObject $match
    if ($IncludeTechniques -and [string](Get-PropertyValue $match 'type' '') -eq 'intrusion-set') {
        $techniques = @()
        foreach ($relationship in $objects) {
            if ([string](Get-PropertyValue $relationship 'type' '') -ne 'relationship') { continue }
            if ([string](Get-PropertyValue $relationship 'relationship_type' '') -ne 'uses') { continue }
            if ([string](Get-PropertyValue $relationship 'source_ref' '') -ne [string]$match.id) { continue }
            $targetRef = [string](Get-PropertyValue $relationship 'target_ref' '')
            if (-not $byId.ContainsKey($targetRef)) { continue }
            $target = $byId[$targetRef]
            if ([string](Get-PropertyValue $target 'type' '') -ne 'attack-pattern') { continue }
            $technique = Convert-AttackObject $target
            $technique['relationship_id'] = [string](Get-PropertyValue $relationship 'id' '')
            $technique['relationship_modified'] = Get-PropertyValue $relationship 'modified' $null
            $technique['relationship_active'] = Test-ActiveObject $relationship
            $techniques += [pscustomobject]$technique
        }
        $entry['techniques'] = @($techniques | Sort-Object external_id -Unique)
    }
    $results += $entry
}

[ordered]@{
    status = 'completed'
    bundle_path = $resolved
    bundle_sha256 = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash.ToUpperInvariant()
    bundle_type = [string](Get-PropertyValue $bundle 'type' '')
    queried_at = [DateTimeOffset]::Now.ToString('o')
    query = $Query
    object_type = $ObjectType
    match_count = $results.Count
    results = $results
    limitations = @('El resultado representa únicamente el bundle local indicado.', 'Una relación ATT&CK no demuestra atribución en un incidente específico.')
} | ConvertTo-Json -Depth 12
