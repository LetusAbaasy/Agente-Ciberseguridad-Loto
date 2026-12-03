[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$BundlePath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$errors = New-Object Collections.Generic.List[string]
$warnings = New-Object Collections.Generic.List[string]
$validated = New-Object Collections.Generic.List[string]

function Add-ValidationError([string]$Message) { $errors.Add($Message) }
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
        if ($sourceName -match 'mitre' -and $externalId -match '^(G|T)\d{4}(\.\d{3})?$') { return $externalId }
    }
    return $null
}
function Test-ActiveObject {
    param([object]$Object)
    return -not [bool](Get-PropertyValue $Object 'revoked' $false) -and -not [bool](Get-PropertyValue $Object 'x_mitre_deprecated' $false)
}

$mappingPath = [IO.Path]::GetFullPath($Path)
$bundleResolved = [IO.Path]::GetFullPath($BundlePath)
if (-not (Test-Path -LiteralPath $mappingPath -PathType Leaf)) { throw "No existe el mapeo: $mappingPath" }
if (-not (Test-Path -LiteralPath $bundleResolved -PathType Leaf)) { throw "No existe el bundle STIX: $bundleResolved" }

try { $mapping = [IO.File]::ReadAllText($mappingPath) | ConvertFrom-Json } catch { throw "Mapeo JSON inválido: $($_.Exception.Message)" }
try { $bundle = [IO.File]::ReadAllText($bundleResolved) | ConvertFrom-Json } catch { throw "Bundle STIX inválido: $($_.Exception.Message)" }
if ($bundle.PSObject.Properties.Name -notcontains 'objects') { throw 'El bundle no contiene objects.' }

foreach ($property in @('schema_version', 'created_at', 'classification', 'domain', 'source', 'actor', 'ttps', 'limitations', 'human_review_required')) {
    if ($mapping.PSObject.Properties.Name -notcontains $property) { Add-ValidationError "missing:$property" }
}
if ($errors.Count -gt 0) {
    [ordered]@{ status = 'failed'; path = $mappingPath; errors = @($errors); warnings = @($warnings); validated = @($validated) } | ConvertTo-Json -Depth 6
    exit 1
}

foreach ($property in @('repository', 'bundle_path', 'bundle_sha256', 'consulted_at')) {
    if ($null -eq (Get-PropertyValue $mapping.source $property $null)) { Add-ValidationError "missing:source.$property" }
}
foreach ($property in @('group_id', 'name', 'aliases', 'confidence')) {
    if ($null -eq (Get-PropertyValue $mapping.actor $property $null)) { Add-ValidationError "missing:actor.$property" }
}
if ([string]$mapping.schema_version -ne '1.0') { Add-ValidationError 'schema_version' }
if ([string]$mapping.classification -notin @('Pública', 'Interna', 'Confidencial', 'Restringida')) { Add-ValidationError 'classification' }
if ([string]$mapping.domain -notin @('enterprise-attack', 'mobile-attack', 'ics-attack')) { Add-ValidationError 'domain' }
try { $null = [DateTimeOffset]::Parse([string]$mapping.created_at) } catch { Add-ValidationError 'created_at' }
try { $null = [DateTimeOffset]::Parse([string](Get-PropertyValue $mapping.source 'consulted_at' '')) } catch { Add-ValidationError 'source_consulted_at' }
if ([string](Get-PropertyValue $mapping.source 'repository' '') -ne 'mitre-attack/attack-stix-data') { Add-ValidationError 'source_repository' }
$actualHash = (Get-FileHash -LiteralPath $bundleResolved -Algorithm SHA256).Hash.ToUpperInvariant()
if ([string](Get-PropertyValue $mapping.source 'bundle_sha256' '') -ne $actualHash) { Add-ValidationError 'bundle_sha256' }
if ([string](Get-PropertyValue $mapping.actor 'group_id' '') -notmatch '^G\d{4}$') { Add-ValidationError 'actor_group_id' }
if ([string](Get-PropertyValue $mapping.actor 'confidence' '') -notin @('high', 'medium', 'low')) { Add-ValidationError 'actor_confidence' }
if (-not [bool]$mapping.human_review_required) { Add-ValidationError 'human_review_required' }

$byStixId = @{}
$byExternalId = @{}
foreach ($object in @($bundle.objects)) {
    $stixId = [string](Get-PropertyValue $object 'id' '')
    if ($stixId) { $byStixId[$stixId] = $object }
    $externalId = Get-ExternalId $object
    if ($externalId) { $byExternalId[$externalId] = $object }
}

$groupId = [string](Get-PropertyValue $mapping.actor 'group_id' '')
if (-not $byExternalId.ContainsKey($groupId)) { Add-ValidationError "unknown_group:$groupId"; $groupObject = $null }
else {
    $groupObject = $byExternalId[$groupId]
    if ([string](Get-PropertyValue $groupObject 'type' '') -ne 'intrusion-set') { Add-ValidationError "not_group:$groupId" }
    if (-not (Test-ActiveObject $groupObject)) { Add-ValidationError "inactive_group:$groupId" }
    if ([string](Get-PropertyValue $mapping.actor 'name' '') -ne [string](Get-PropertyValue $groupObject 'name' '')) { Add-ValidationError "group_name:$groupId" }
    else { $validated.Add("group:$groupId") }
}

$relationships = @($bundle.objects | Where-Object { [string](Get-PropertyValue $_ 'type' '') -eq 'relationship' -and [string](Get-PropertyValue $_ 'relationship_type' '') -eq 'uses' })
$expectedPhases = @('context', 'preconditions', 'procedure', 'evidence', 'telemetry', 'detection', 'mitigation', 'safe_validation', 'recovery', 'residual_risk')
$seenTechniques = @{}

foreach ($ttp in @($mapping.ttps)) {
    foreach ($property in @('technique_id', 'name', 'tactics', 'relationship_supported', 'validation_status', 'confidence', 'evidence', 'steps')) {
        if ($null -eq (Get-PropertyValue $ttp $property $null)) { Add-ValidationError "missing:ttp.$property" }
    }
    $techniqueId = [string](Get-PropertyValue $ttp 'technique_id' '')
    if ($techniqueId -notmatch '^T\d{4}(\.\d{3})?$') { Add-ValidationError "technique_id:$techniqueId"; continue }
    if ($seenTechniques.ContainsKey($techniqueId)) { Add-ValidationError "duplicate_technique:$techniqueId" } else { $seenTechniques[$techniqueId] = $true }
    if (-not $byExternalId.ContainsKey($techniqueId)) { Add-ValidationError "unknown_technique:$techniqueId"; continue }
    $techniqueObject = $byExternalId[$techniqueId]
    if ([string](Get-PropertyValue $techniqueObject 'type' '') -ne 'attack-pattern') { Add-ValidationError "not_technique:$techniqueId" }
    if (-not (Test-ActiveObject $techniqueObject)) { Add-ValidationError "inactive_technique:$techniqueId" }
    if ([string](Get-PropertyValue $ttp 'name' '') -ne [string](Get-PropertyValue $techniqueObject 'name' '')) { Add-ValidationError "technique_name:$techniqueId" }

    $canonicalTactics = @()
    foreach ($phase in @(Get-PropertyValue $techniqueObject 'kill_chain_phases' @())) {
        $phaseName = [string](Get-PropertyValue $phase 'phase_name' '')
        if ($phaseName) { $canonicalTactics += $phaseName }
    }
    $declaredTactics = @((Get-PropertyValue $ttp 'tactics' @()))
    if ($declaredTactics.Count -eq 0) { Add-ValidationError "tactics_empty:$techniqueId" }
    foreach ($tactic in $declaredTactics) {
        if ($canonicalTactics -notcontains [string]$tactic) { Add-ValidationError "tactic_mismatch:${techniqueId}:$tactic" }
    }

    $relationshipFound = $false
    if ($null -ne $groupObject) {
        foreach ($relationship in $relationships) {
            if (-not (Test-ActiveObject $relationship)) { continue }
            if ([string](Get-PropertyValue $relationship 'source_ref' '') -eq [string]$groupObject.id -and [string](Get-PropertyValue $relationship 'target_ref' '') -eq [string]$techniqueObject.id) {
                $relationshipFound = $true
                break
            }
        }
    }
    if (-not [bool](Get-PropertyValue $ttp 'relationship_supported' $false)) { Add-ValidationError "relationship_not_declared:$techniqueId" }
    if (-not $relationshipFound) { Add-ValidationError "relationship_missing:${groupId}:$techniqueId" }

    if ([string](Get-PropertyValue $ttp 'validation_status' '') -ne 'validated') { Add-ValidationError "validation_status:$techniqueId" }
    if ([string](Get-PropertyValue $ttp 'confidence' '') -notin @('high', 'medium', 'low')) { Add-ValidationError "confidence:$techniqueId" }
    if (@((Get-PropertyValue $ttp 'evidence' @())).Count -eq 0) { Add-ValidationError "evidence_empty:$techniqueId" }
    $steps = @((Get-PropertyValue $ttp 'steps' @()))
    if ($steps.Count -ne 10) { Add-ValidationError "step_count:$techniqueId" }
    for ($index = 0; $index -lt [Math]::Min($steps.Count, 10); $index++) {
        $expectedNumber = $index + 1
        if ([int](Get-PropertyValue $steps[$index] 'step' 0) -ne $expectedNumber) { Add-ValidationError "step_number:${techniqueId}:$expectedNumber" }
        if ([string](Get-PropertyValue $steps[$index] 'phase' '') -ne $expectedPhases[$index]) { Add-ValidationError "step_phase:${techniqueId}:$expectedNumber" }
        $stepContent = [string](Get-PropertyValue $steps[$index] 'content' '')
        if ($stepContent.Length -lt 3) { Add-ValidationError "step_content:${techniqueId}:$expectedNumber" }
    }
    if ($relationshipFound -and $errors.Count -eq 0) { $validated.Add("ttp:${groupId}:$techniqueId") }
}

if (@($mapping.ttps).Count -eq 0) { Add-ValidationError 'ttps_empty' }
$result = [ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    path = $mappingPath
    bundle_path = $bundleResolved
    bundle_sha256 = $actualHash
    actor = $groupId
    ttp_count = @($mapping.ttps).Count
    validated = @($validated)
    errors = @($errors)
    warnings = @($warnings)
    human_review_required = $true
}
$result | ConvertTo-Json -Depth 7
if ($errors.Count -gt 0) { exit 1 }
