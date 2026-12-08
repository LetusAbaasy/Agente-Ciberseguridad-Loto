[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,
    [string]$Root = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $Root = Split-Path -Parent $PSScriptRoot }
    elseif (Test-Path (Join-Path $PWD.Path '.github')) { $Root = $PWD.Path }
    elseif (Test-Path (Join-Path $PWD.Path '..\.github')) { $Root = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..')) }
    else { $Root = $PWD.Path }
}
$rootPath = [IO.Path]::GetFullPath($Root)
$candidate = [IO.Path]::GetFullPath($Path)
if (-not [IO.Path]::IsPathRooted($Path) -and -not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
    $fromPackage = [IO.Path]::GetFullPath((Join-Path $rootPath $Path))
    if (Test-Path -LiteralPath $fromPackage -PathType Leaf) { $candidate = $fromPackage }
}
$file = $candidate
if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "No existe el assessment: $file" }
$base = Split-Path -Parent $file
$document = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
$errors = New-Object Collections.Generic.List[string]
$warnings = New-Object Collections.Generic.List[string]
$encodingValidator = Join-Path $rootPath 'scripts\Test-LotoTextEncoding.ps1'
if (-not (Test-Path -LiteralPath $encodingValidator -PathType Leaf)) {
    $errors.Add('text_encoding_validator_missing')
} else {
    $encodingOutput = @(& $encodingValidator -Path $file 2>&1)
    try { $encodingResult = (($encodingOutput | ForEach-Object { [string]$_ }) -join "`n") | ConvertFrom-Json } catch { $encodingResult = $null }
    if ($null -eq $encodingResult -or $encodingResult.status -ne 'validated') {
        $errors.Add('text_encoding:' + (($encodingOutput -join ' ') -replace '\s+', ' ').Trim())
    }
}

function Test-JsonSchemaValue {
    param(
        [object]$Instance,
        [object]$SchemaRule,
        [string]$Path,
        [object]$SchemaRoot,
        [Collections.Generic.List[string]]$ValidationErrors
    )
    if ($SchemaRule.PSObject.Properties.Name -contains '$ref') {
        $reference = [string]$SchemaRule.'$ref'
        if ($reference -match '^#/\$defs/([A-Za-z0-9_-]+)$') {
            $definitionName = [string]$Matches[1]
            $definitionProperty = $SchemaRoot.'$defs'.PSObject.Properties[$definitionName]
            if ($null -ne $definitionProperty) {
                Test-JsonSchemaValue -Instance $Instance -SchemaRule $definitionProperty.Value -Path $Path -SchemaRoot $SchemaRoot -ValidationErrors $ValidationErrors
            } else {
                $ValidationErrors.Add("schema_ref:${Path}:$reference")
            }
        } else {
            $ValidationErrors.Add("schema_ref:${Path}:$reference")
        }
        return
    }

    if ($SchemaRule.PSObject.Properties.Name -contains 'anyOf') {
        $anyOfMatched = $false
        foreach ($alternative in @($SchemaRule.anyOf)) {
            $errorCount = $ValidationErrors.Count
            Test-JsonSchemaValue -Instance $Instance -SchemaRule $alternative -Path $Path -SchemaRoot $SchemaRoot -ValidationErrors $ValidationErrors
            if ($ValidationErrors.Count -eq $errorCount) { $anyOfMatched = $true; break }
            $ValidationErrors.RemoveRange($errorCount, $ValidationErrors.Count - $errorCount)
        }
        if (-not $anyOfMatched) { $ValidationErrors.Add("schema_anyOf:$Path") }
        return
    }

    $actualType = if ($null -eq $Instance) { 'null' }
        elseif ($Instance -is [string]) { 'string' }
        elseif ($Instance -is [bool]) { 'boolean' }
        elseif ($Instance -is [System.Array]) { 'array' }
        elseif ($Instance -is [System.Management.Automation.PSCustomObject]) { 'object' }
        elseif ($Instance.GetType().FullName -in @('System.Byte','System.Int16','System.Int32','System.Int64','System.UInt16','System.UInt32','System.UInt64')) { 'integer' }
        elseif ($Instance.GetType().FullName -in @('System.Single','System.Double','System.Decimal')) { 'number' }
        else { 'unknown' }
    if ($SchemaRule.PSObject.Properties.Name -contains 'type') {
        $allowedTypes = @($SchemaRule.type)
        $typeMatched = $allowedTypes -contains $actualType -or ($actualType -eq 'integer' -and $allowedTypes -contains 'number')
        if (-not $typeMatched) { $ValidationErrors.Add("schema_type:$Path`:$actualType"); return }
    }
    if ($SchemaRule.PSObject.Properties.Name -contains 'const' -and (ConvertTo-Json -InputObject $Instance -Compress -Depth 10) -cne (ConvertTo-Json -InputObject $SchemaRule.const -Compress -Depth 10)) { $ValidationErrors.Add("schema_const:$Path") }
    if ($SchemaRule.PSObject.Properties.Name -contains 'enum') {
        $instanceJson = ConvertTo-Json -InputObject $Instance -Compress -Depth 10
        $enumMatched = $false
        foreach ($allowedValue in @($SchemaRule.enum)) {
            if ($instanceJson -ceq (ConvertTo-Json -InputObject $allowedValue -Compress -Depth 10)) { $enumMatched = $true; break }
        }
        if (-not $enumMatched) { $ValidationErrors.Add("schema_enum:$Path") }
    }
    if ($SchemaRule.PSObject.Properties.Name -contains 'pattern' -and $actualType -eq 'string' -and -not [regex]::IsMatch([string]$Instance, [string]$SchemaRule.pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant)) { $ValidationErrors.Add("schema_pattern:$Path") }
    if ($SchemaRule.PSObject.Properties.Name -contains 'minLength' -and $actualType -eq 'string' -and $Instance.Length -lt [int]$SchemaRule.minLength) { $ValidationErrors.Add("schema_minLength:$Path") }
    if ($SchemaRule.PSObject.Properties.Name -contains 'minimum' -and $actualType -in @('number','integer') -and [double]$Instance -lt [double]$SchemaRule.minimum) { $ValidationErrors.Add("schema_minimum:$Path") }
    if ($SchemaRule.PSObject.Properties.Name -contains 'maximum' -and $actualType -in @('number','integer') -and [double]$Instance -gt [double]$SchemaRule.maximum) { $ValidationErrors.Add("schema_maximum:$Path") }
    if ($SchemaRule.PSObject.Properties.Name -contains 'format' -and $actualType -eq 'string') {
        $formatValid = $true
        if ($SchemaRule.format -eq 'date-time') { $parsed = [DateTimeOffset]::MinValue; $formatValid = [DateTimeOffset]::TryParse([string]$Instance, [ref]$parsed) }
        elseif ($SchemaRule.format -eq 'date') { $parsedDate = [DateTime]::MinValue; $formatValid = [DateTime]::TryParseExact([string]$Instance, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsedDate) }
        elseif ($SchemaRule.format -eq 'uri') { $parsedUri = $null; $formatValid = [Uri]::TryCreate([string]$Instance, [UriKind]::Absolute, [ref]$parsedUri) }
        if (-not $formatValid) { $ValidationErrors.Add("schema_format:$Path`:$($SchemaRule.format)") }
    }

    if ($actualType -eq 'object') {
        $propertyNames = @($Instance.PSObject.Properties.Name)
        foreach ($requiredName in @($SchemaRule.required)) {
            if ($propertyNames -notcontains [string]$requiredName) { $ValidationErrors.Add("schema_required:$Path`:$requiredName") }
        }
        if ($SchemaRule.PSObject.Properties.Name -contains 'additionalProperties' -and $SchemaRule.additionalProperties -eq $false) {
            foreach ($propertyName in $propertyNames) {
                if ($SchemaRule.properties.PSObject.Properties.Name -notcontains $propertyName) { $ValidationErrors.Add("schema_additionalProperty:$Path`:$propertyName") }
            }
        }
        foreach ($property in @($SchemaRule.properties.PSObject.Properties)) {
            if ($propertyNames -contains $property.Name) {
                Test-JsonSchemaValue -Instance $Instance.($property.Name) -SchemaRule $property.Value -Path "$Path.$($property.Name)" -SchemaRoot $SchemaRoot -ValidationErrors $ValidationErrors
            }
        }
    } elseif ($actualType -eq 'array') {
        if ($SchemaRule.PSObject.Properties.Name -contains 'minItems' -and $Instance.Count -lt [int]$SchemaRule.minItems) { $ValidationErrors.Add("schema_minItems:$Path") }
        if ($SchemaRule.PSObject.Properties.Name -contains 'uniqueItems' -and $SchemaRule.uniqueItems) {
            $serialized = @($Instance | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 10 })
            if (@($serialized | Select-Object -Unique).Count -ne $serialized.Count) { $ValidationErrors.Add("schema_uniqueItems:$Path") }
        }
        if ($SchemaRule.PSObject.Properties.Name -contains 'items') {
            for ($index = 0; $index -lt $Instance.Count; $index++) {
                Test-JsonSchemaValue -Instance $Instance[$index] -SchemaRule $SchemaRule.items -Path "$($Path)[$index]" -SchemaRoot $SchemaRoot -ValidationErrors $ValidationErrors
            }
        }
    }
}

function Get-VulnerabilityMetadataErrors {
    param([object]$Finding, [hashtable]$KnownSourceIds)
    $issues = New-Object Collections.Generic.List[string]
    if ($Finding.PSObject.Properties.Name -notcontains 'vulnerability_metadata') {
        $issues.Add('metadata_missing')
        return $issues.ToArray()
    }

    $metadata = $Finding.vulnerability_metadata
    foreach ($name in @('cve','cwe','owasp','capec','cvss','epss','kev')) {
        if ($metadata.PSObject.Properties.Name -notcontains $name) {
            $issues.Add("metric_missing:$name")
        }
    }
    foreach ($name in @('cve','cwe')) {
        if ($metadata.PSObject.Properties.Name -notcontains $name) { continue }
        $metric = $metadata.$name
        $statuses = @('identified','none_identified','not_determined','not_applicable')
        if ($metric.status -notin $statuses) { $issues.Add("$name`_status") }
        $ids = @($metric.ids)
        $pattern = if ($name -eq 'cve') { '^CVE-[0-9]{4}-[0-9]{4,}$' } else { '^CWE-[0-9]{1,6}$' }
        foreach ($identifier in $ids) {
            if ([string]$identifier -notmatch $pattern) { $issues.Add("$name`_id:$identifier") }
        }
        if ($metric.status -eq 'identified' -and $ids.Count -eq 0) { $issues.Add("$name`_identified_without_id") }
        if ($metric.status -ne 'identified' -and $ids.Count -gt 0) { $issues.Add("$name`_ids_without_identified_status") }
        if ([string]::IsNullOrWhiteSpace([string]$metric.rationale)) { $issues.Add("$name`_rationale_missing") }
        foreach ($sourceRef in @($metric.source_refs)) {
            if (-not $KnownSourceIds.ContainsKey([string]$sourceRef)) { $issues.Add("unknown_source:$name`:$sourceRef") }
        }
    }

    if ($metadata.PSObject.Properties.Name -contains 'owasp') {
        $owasp = $metadata.owasp
        if ($owasp.status -notin @('mapped','none_identified','not_determined','not_applicable')) { $issues.Add('owasp_status') }
        if ($owasp.status -eq 'mapped' -and @($owasp.mappings).Count -eq 0) { $issues.Add('owasp_mapped_without_categories') }
        if ($owasp.status -ne 'mapped' -and @($owasp.mappings).Count -gt 0) { $issues.Add('owasp_categories_without_mapped_status') }
        if ([string]::IsNullOrWhiteSpace([string]$owasp.rationale)) { $issues.Add('owasp_rationale_missing') }
        foreach ($mapping in @($owasp.mappings)) {
            if ($mapping.standard -notin @('web','api','mobile','llm') -or [string]::IsNullOrWhiteSpace([string]$mapping.version) -or [string]::IsNullOrWhiteSpace([string]$mapping.category_id) -or [string]::IsNullOrWhiteSpace([string]$mapping.title)) { $issues.Add('owasp_mapping_incomplete') }
            if (-not $KnownSourceIds.ContainsKey([string]$mapping.source_ref)) { $issues.Add("unknown_source:owasp:$($mapping.source_ref)") }
        }
    }
    if ($metadata.PSObject.Properties.Name -contains 'capec') {
        $capec = $metadata.capec
        if ($capec.status -notin @('identified','none_identified','not_determined','not_applicable')) { $issues.Add('capec_status') }
        $patterns = @($capec.patterns)
        if ($capec.status -eq 'identified' -and $patterns.Count -eq 0) { $issues.Add('capec_identified_without_pattern') }
        if ($capec.status -ne 'identified' -and $patterns.Count -gt 0) { $issues.Add('capec_patterns_without_identified_status') }
        if ([string]::IsNullOrWhiteSpace([string]$capec.rationale)) { $issues.Add('capec_rationale_missing') }
        foreach ($pattern in $patterns) {
            if ([string]$pattern.id -notmatch '^CAPEC-[0-9]{1,5}$' -or [string]::IsNullOrWhiteSpace([string]$pattern.name)) { $issues.Add("capec_pattern_invalid:$($pattern.id)") }
            if (-not $KnownSourceIds.ContainsKey([string]$pattern.source_ref)) { $issues.Add("unknown_source:capec:$($pattern.source_ref)") }
        }
        foreach ($sourceRef in @($capec.source_refs)) {
            if (-not $KnownSourceIds.ContainsKey([string]$sourceRef)) { $issues.Add("unknown_source:capec:$sourceRef") }
        }
    }

    if ($metadata.PSObject.Properties.Name -contains 'cvss') {
        $cvss = $metadata.cvss
        if ($cvss.status -notin @('scored','not_determined','not_applicable')) { $issues.Add('cvss_status') }
        if ([string]::IsNullOrWhiteSpace([string]$cvss.rationale)) { $issues.Add('cvss_rationale_missing') }
        if ($cvss.status -eq 'scored') {
            if ($cvss.version -notin @('3.1','4.0')) { $issues.Add('cvss_version') }
            $score = 0.0
            if ($null -eq $cvss.base_score -or -not [double]::TryParse([string]$cvss.base_score, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$score) -or $score -lt 0 -or $score -gt 10) { $issues.Add('cvss_base_score_range') }
            $vectorPattern = if ($cvss.version -eq '3.1') { '^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH](?:/[A-Z]{1,3}:[A-Za-z0-9.]+)*$' } else { '^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN](?:/[A-Z]{1,3}:[A-Za-z0-9.]+)*$' }
            if ([string]$cvss.vector -notmatch $vectorPattern) { $issues.Add('cvss_vector_incomplete_or_version_mismatch') }
            if ($cvss.severity -notin @('none','low','medium','high','critical')) { $issues.Add('cvss_severity') }
            $expectedSeverity = if ($score -eq 0) { 'none' } elseif ($score -lt 4) { 'low' } elseif ($score -lt 7) { 'medium' } elseif ($score -lt 9) { 'high' } else { 'critical' }
            if ($cvss.severity -ne $expectedSeverity) { $issues.Add('cvss_severity_score_mismatch') }
            if (-not $KnownSourceIds.ContainsKey([string]$cvss.source_ref)) { $issues.Add('cvss_source_ref') }
            if ($null -ne $cvss.assessed_at) {
                try { $null = [DateTimeOffset]::Parse([string]$cvss.assessed_at) } catch { $issues.Add('cvss_assessed_at') }
            }
        } elseif ($null -ne $cvss.base_score -or -not [string]::IsNullOrWhiteSpace([string]$cvss.vector)) {
            $issues.Add('cvss_values_without_scored_status')
        }
    }

    if ($metadata.PSObject.Properties.Name -contains 'epss') {
        $epss = $metadata.epss
        if ($epss.status -notin @('scored','not_determined','not_applicable')) { $issues.Add('epss_status') }
        if ([string]::IsNullOrWhiteSpace([string]$epss.rationale)) { $issues.Add('epss_rationale_missing') }
        if ($epss.status -eq 'scored') {
            foreach ($valueName in @('score','percentile')) {
                $value = 0.0
                if ($null -eq $epss.$valueName -or -not [double]::TryParse([string]$epss.$valueName, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$value) -or $value -lt 0 -or $value -gt 1) {
                    $issues.Add("epss_$valueName`_range")
                }
            }
            try { $null = [DateTime]::Parse([string]$epss.as_of) } catch { $issues.Add('epss_as_of') }
            if (-not $KnownSourceIds.ContainsKey([string]$epss.source_ref)) { $issues.Add('epss_source_ref') }
        } elseif ($null -ne $epss.score -or $null -ne $epss.percentile) {
            $issues.Add('epss_values_without_scored_status')
        }
    }

    if ($metadata.PSObject.Properties.Name -contains 'kev') {
        $kev = $metadata.kev
        if ($kev.status -notin @('listed','not_listed','not_checked','not_applicable')) { $issues.Add('kev_status') }
        if ([string]::IsNullOrWhiteSpace([string]$kev.rationale) -or [string]::IsNullOrWhiteSpace([string]$kev.due_date_rationale)) { $issues.Add('kev_rationale_missing') }
        if ($kev.status -in @('listed','not_listed')) {
            try { $null = [DateTime]::Parse([string]$kev.checked_at) } catch { $issues.Add('kev_checked_at') }
            if (-not $KnownSourceIds.ContainsKey([string]$kev.source_ref)) { $issues.Add('kev_source_ref') }
        }
        if ($kev.status -eq 'listed') {
            try { $null = [DateTime]::Parse([string]$kev.date_added) } catch { $issues.Add('kev_date_added') }
            if ($null -ne $kev.due_date) {
                try { $null = [DateTime]::Parse([string]$kev.due_date) } catch { $issues.Add('kev_due_date') }
            }
        }
        if ($kev.status -ne 'listed' -and ($null -ne $kev.date_added -or $null -ne $kev.due_date)) { $issues.Add('kev_dates_without_listed_status') }
        if ($kev.due_date_status -notin @('available','not_provided','not_determined','not_applicable')) { $issues.Add('kev_due_date_status') }
        if ($kev.due_date_status -eq 'available' -and $null -eq $kev.due_date) { $issues.Add('kev_due_date_missing') }
        if ($kev.due_date_status -ne 'available' -and $null -ne $kev.due_date) { $issues.Add('kev_due_date_status_mismatch') }
    }
    return $issues.ToArray()
}

function Get-ReportingErrors {
    param([object]$Finding, [hashtable]$KnownSourceIds, [hashtable]$KnownAssetIds, [hashtable]$KnownControlIds, [string]$PackageRoot)
    $issues = New-Object Collections.Generic.List[string]
    if ($Finding.PSObject.Properties.Name -notcontains 'reporting' -or $null -eq $Finding.reporting) {
        $issues.Add('reporting_missing')
        return $issues.ToArray()
    }
    $report = $Finding.reporting
    foreach ($name in @('ssvc','attack_mapping','technical_analysis','evidence','exploit_intelligence','likelihood_scope','risk_adjustment','remediation','governance','traceability')) {
        if ($report.PSObject.Properties.Name -notcontains $name) { $issues.Add("reporting_section_missing:$name") }
    }
    foreach ($assetRef in @($Finding.asset_refs) + @($report.likelihood_scope.affected_asset_refs)) {
        if (-not $KnownAssetIds.ContainsKey([string]$assetRef)) { $issues.Add("unknown_asset:$assetRef") }
    }
    foreach ($sourceRef in @($report.ssvc.source_refs)) {
        if (-not $KnownSourceIds.ContainsKey([string]$sourceRef)) { $issues.Add("unknown_source:ssvc:$sourceRef") }
    }
    foreach ($point in @($report.ssvc.decision_points)) {
        foreach ($sourceRef in @($point.source_refs)) { if (-not $KnownSourceIds.ContainsKey([string]$sourceRef)) { $issues.Add("unknown_source:ssvc_decision_point:$sourceRef") } }
    }
    if ($report.ssvc.status -eq 'decided') {
        if ($report.ssvc.decision -notin @('Act','Attend','Track*','Track') -or -not $report.ssvc.version -or -not $report.ssvc.stakeholder -or -not $report.ssvc.assessed_at) { $issues.Add('ssvc_decision_incomplete') }
        if (@($report.ssvc.decision_points).Count -eq 0) { $issues.Add('ssvc_decision_points_missing') }
    } elseif ($null -ne $report.ssvc.decision) { $issues.Add('ssvc_decision_without_decided_status') }

    $attackMappings = @($report.attack_mapping.mappings)
    if ($report.attack_mapping.status -eq 'mapped' -and $attackMappings.Count -eq 0) { $issues.Add('attack_mapping_empty') }
    if ($report.attack_mapping.status -ne 'mapped' -and $attackMappings.Count -gt 0) { $issues.Add('attack_mappings_without_status') }
    foreach ($mapping in $attackMappings) {
        if ([string]$mapping.technique_id -notmatch '^T[0-9]{4}$' -or -not $mapping.technique -or $mapping.confidence -notin @('high','medium','low')) { $issues.Add('attack_mapping_invalid') }
        if ($mapping.tactic_id -and [string]$mapping.tactic_id -notmatch '^TA[0-9]{4}$') { $issues.Add("attack_tactic_id:$($mapping.tactic_id)") }
        if ($mapping.subtechnique_id -and [string]$mapping.subtechnique_id -notmatch '^T[0-9]{4}\.[0-9]{3}$') { $issues.Add("attack_subtechnique_id:$($mapping.subtechnique_id)") }
        if (-not $KnownSourceIds.ContainsKey([string]$mapping.source_ref)) { $issues.Add("unknown_source:attack:$($mapping.source_ref)") }
    }

    foreach ($fieldName in @('technical_impact','business_impact')) {
        $field = $report.technical_analysis.$fieldName
        if ($field.status -notin @('documented','not_determined','not_applicable')) { $issues.Add("$fieldName`_status") }
        if ($field.status -eq 'documented' -and [string]::IsNullOrWhiteSpace([string]$field.value)) { $issues.Add("$fieldName`_value_missing") }
        if ($field.status -ne 'documented' -and $null -ne $field.value) { $issues.Add("$fieldName`_value_without_status") }
        foreach ($sourceRef in @($field.source_refs)) { if (-not $KnownSourceIds.ContainsKey([string]$sourceRef)) { $issues.Add("unknown_source:$fieldName`:$sourceRef") } }
    }
    $stepNumbers = @($report.technical_analysis.reproduction.steps | ForEach-Object { [int]$_.step })
    if ($report.technical_analysis.reproduction.status -eq 'reproducible' -and $stepNumbers.Count -eq 0) { $issues.Add('reproduction_steps_missing') }
    if ($stepNumbers.Count -gt 0 -and ($stepNumbers -join ',') -ne ((1..$stepNumbers.Count) -join ',')) { $issues.Add('reproduction_steps_not_sequential') }

    foreach ($item in @($report.evidence.items)) {
        if ($item.source_ref -and -not $KnownSourceIds.ContainsKey([string]$item.source_ref)) { $issues.Add("unknown_source:evidence:$($item.source_ref)") }
        if (-not $item.sanitized) { $issues.Add("evidence_not_sanitized:$($item.evidence_id)") }
        if (-not $item.source_ref -and -not $item.artifact_path) { $issues.Add("evidence_unreferenced:$($item.evidence_id)") }
        if ($item.artifact_path) {
            $artifactPath = if ([IO.Path]::IsPathRooted([string]$item.artifact_path)) { [IO.Path]::GetFullPath([string]$item.artifact_path) } else { [IO.Path]::GetFullPath((Join-Path $PackageRoot ([string]$item.artifact_path))) }
            if (-not $artifactPath.StartsWith($PackageRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $issues.Add("evidence_path_outside_package:$($item.evidence_id)") }
            elseif (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) { $issues.Add("evidence_file_missing:$($item.evidence_id)") }
            elseif (-not $item.sha256) { $issues.Add("evidence_hash_missing:$($item.evidence_id)") }
            elseif ((Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash -ne ([string]$item.sha256).ToUpperInvariant()) { $issues.Add("evidence_hash_mismatch:$($item.evidence_id)") }
        } elseif ($item.sha256) { $issues.Add("evidence_hash_without_artifact:$($item.evidence_id)") }
    }
    if ($report.evidence.status -eq 'available' -and @($report.evidence.items).Count -eq 0) { $issues.Add('evidence_available_without_items') }
    if ($report.evidence.status -in @('not_available','not_applicable') -and @($report.evidence.items).Count -gt 0) { $issues.Add('evidence_status_mismatch') }
    if ($report.evidence.status -in @('not_available','not_determined','not_applicable') -and @($report.evidence.limitations).Count -eq 0) { $issues.Add('evidence_limitations_missing') }
    foreach ($sourceRef in @($report.exploit_intelligence.source_refs) + @($report.risk_adjustment.source_refs) + @($report.traceability.methodology_refs)) {
        if (-not $KnownSourceIds.ContainsKey([string]$sourceRef)) { $issues.Add("unknown_source:reporting:$sourceRef") }
    }
    foreach ($controlRef in @($report.risk_adjustment.control_refs)) {
        if (-not $KnownControlIds.ContainsKey([string]$controlRef)) { $issues.Add("unknown_control:$controlRef") }
    }
    if ($report.risk_adjustment.status -eq 'assessed') {
        if ($report.risk_adjustment.adjusted_severity -in @('not_determined','not_applicable') -or $report.risk_adjustment.residual_risk -in @('not_determined','not_applicable')) { $issues.Add('risk_adjustment_incomplete') }
        if (-not $report.risk_adjustment.methodology -or -not $report.risk_adjustment.rationale) { $issues.Add('risk_adjustment_method_missing') }
    }
    if ($report.remediation.status -eq 'documented' -and [string]::IsNullOrWhiteSpace([string]$report.remediation.definitive_recommendation)) { $issues.Add('remediation_missing_recommendation') }
    if ($report.remediation.workaround_status -eq 'available' -and [string]::IsNullOrWhiteSpace([string]$report.remediation.workaround)) { $issues.Add('workaround_missing') }
    if ($report.remediation.workaround_status -ne 'available' -and $null -ne $report.remediation.workaround) { $issues.Add('workaround_status_mismatch') }
    if ($report.remediation.retest_status -eq 'defined' -and ([string]::IsNullOrWhiteSpace([string]$report.remediation.retest_criteria) -or [string]::IsNullOrWhiteSpace([string]$report.remediation.expected_result))) { $issues.Add('retest_incomplete') }

    if ($report.governance.owner.status -eq 'assigned' -and -not ($report.governance.owner.person -or $report.governance.owner.team)) { $issues.Add('owner_assignment_missing') }
    if ($report.governance.owner.status -eq 'unassigned' -and ($report.governance.owner.person -or $report.governance.owner.team)) { $issues.Add('owner_status_mismatch') }
    if ($report.governance.sla.status -eq 'defined' -and (-not $report.governance.sla.policy_ref -or -not $report.governance.sla.target_date)) { $issues.Add('sla_definition_incomplete') }
    if ($report.governance.ticket_status -eq 'linked' -and @($report.governance.ticket_refs).Count -eq 0) { $issues.Add('ticket_reference_missing') }
    if ($report.governance.ticket_status -ne 'linked' -and @($report.governance.ticket_refs).Count -gt 0) { $issues.Add('ticket_status_mismatch') }
    if ($report.governance.compliance_mapping_status -eq 'mapped' -and @($report.governance.compliance_mappings).Count -eq 0) { $issues.Add('compliance_mapping_empty') }
    if ($report.governance.compliance_mapping_status -ne 'mapped' -and @($report.governance.compliance_mappings).Count -gt 0) { $issues.Add('compliance_mappings_without_status') }
    foreach ($mapping in @($report.governance.compliance_mappings)) {
        foreach ($sourceRef in @($mapping.source_refs)) { if (-not $KnownSourceIds.ContainsKey([string]$sourceRef)) { $issues.Add("unknown_source:compliance:$sourceRef") } }
        if ($mapping.mapping_type -eq 'formally_assessed' -and $mapping.status -eq 'mapped' -and @($mapping.source_refs).Count -eq 0) { $issues.Add('formal_compliance_mapping_without_evidence') }
    }
    if ($report.traceability.tools_status -eq 'documented' -and @($report.traceability.tools).Count -eq 0) { $issues.Add('tools_documented_without_tools') }
    if ($report.traceability.tools_status -eq 'none_used' -and @($report.traceability.tools).Count -gt 0) { $issues.Add('tools_status_mismatch') }
    return $issues.ToArray()
}

$schemaPath = Join-Path $rootPath '.github\skills\defensive-validation\schemas\assessment.schema.json'
if (-not (Test-Path -LiteralPath $schemaPath -PathType Leaf)) {
    $errors.Add("schema_missing:$schemaPath")
} else {
    try {
        $schemaDocument = Get-Content -LiteralPath $schemaPath -Raw -Encoding UTF8 | ConvertFrom-Json
        Test-JsonSchemaValue -Instance $document -SchemaRule $schemaDocument -Path '$' -SchemaRoot $schemaDocument -ValidationErrors $errors
    } catch {
        $errors.Add("schema_validation_error:$($_.Exception.Message)")
    }
}

if ($errors.Count -eq 0) {
    if ($document.schema_version -ne '1.1') { $errors.Add('schema_version') }
    if ($document.classification -notin @('Pública','Interna','Confidencial','Restringida')) { $errors.Add('classification') }
    try { $null = [DateTimeOffset]::Parse([string]$document.created_at) } catch { $errors.Add('created_at') }
    $sourceIds = @{}
    foreach ($source in @($document.sources)) {
        if (-not $source.source_id -or $sourceIds.ContainsKey([string]$source.source_id)) { $errors.Add("source_id:$($source.source_id)") } else { $sourceIds[[string]$source.source_id] = $true }
        $sourceUrl = [string]$source.url
        $isLocal = $sourceUrl -match '^local:[A-Za-z0-9._/-]+$' -and $sourceUrl -notmatch '\.\.'
        $isHttps = $false
        if (-not $isLocal) {
            try {
                $sourceUri = New-Object Uri($sourceUrl, [UriKind]::Absolute)
                $isHttps = $sourceUri.Scheme -eq 'https' -and -not [string]::IsNullOrWhiteSpace($sourceUri.Host) -and [string]::IsNullOrWhiteSpace($sourceUri.UserInfo)
            } catch { $isHttps = $false }
        }
        if (-not $isLocal -and -not $isHttps) { $errors.Add("source_url:$($source.source_id)") }
        $sourceType = if ($source.PSObject.Properties.Name -contains 'source_type') { [string]$source.source_type } else { '' }
        if (-not $sourceType) { $warnings.Add("source_type_missing:$($source.source_id)") }
        elseif ($sourceType -notin @('local','packaged','external')) { $errors.Add("source_type:$($source.source_id)") }
        elseif ($isHttps -and $sourceType -ne 'external') { $errors.Add("source_type_external:$($source.source_id)") }
        elseif ($isLocal -and $sourceType -eq 'external') { $errors.Add("source_type_local:$($source.source_id)") }
        try { $null = [DateTimeOffset]::Parse([string]$source.consulted_at) } catch { $errors.Add("source_date:$($source.source_id)") }
        if ($source.confidence -notin @('high','medium','low')) { $errors.Add("source_confidence:$($source.source_id)") }
    }
    $assetIds = @{}
    $controlIds = @{}
    foreach ($asset in @($document.asset_context)) {
        if ([string]::IsNullOrWhiteSpace([string]$asset.asset_id) -or $assetIds.ContainsKey([string]$asset.asset_id)) { $errors.Add("asset_id:$($asset.asset_id)") }
        else { $assetIds[[string]$asset.asset_id] = $true }
        if ($asset.asset_type -notin @('host','ip','url','endpoint','repository','container','component','service','other')) { $errors.Add("asset_type:$($asset.asset_id)") }
        if ($asset.environment -notin @('production','staging','development','test','lab','forensic','unknown')) { $errors.Add("asset_environment:$($asset.asset_id)") }
        if ($asset.exposure -notin @('external','internet','partner','internal','vpn','isolated','unknown')) { $errors.Add("asset_exposure:$($asset.asset_id)") }
        if ($asset.criticality -notin @('critical','high','medium','low','unknown')) { $errors.Add("asset_criticality:$($asset.asset_id)") }
        if ($asset.compensating_controls_status -eq 'documented' -and @($asset.compensating_controls).Count -eq 0) { $errors.Add("asset_controls_empty:$($asset.asset_id)") }
        if ($asset.compensating_controls_status -eq 'none_identified' -and @($asset.compensating_controls).Count -gt 0) { $errors.Add("asset_controls_status:$($asset.asset_id)") }
        if ([string]::IsNullOrWhiteSpace([string]$asset.compensating_controls_rationale) -or [string]::IsNullOrWhiteSpace([string]$asset.data_categories_rationale)) { $errors.Add("asset_context_rationale:$($asset.asset_id)") }
        if ($asset.ip) {
            $parsedIp = $null
            if (-not [Net.IPAddress]::TryParse([string]$asset.ip, [ref]$parsedIp)) { $errors.Add("asset_ip:$($asset.asset_id)") }
        }
        if ($asset.url) {
            $parsedUrl = $null
            if (-not [Uri]::TryCreate([string]$asset.url, [UriKind]::Absolute, [ref]$parsedUrl) -or $parsedUrl.Scheme -notin @('http','https')) { $errors.Add("asset_url:$($asset.asset_id)") }
        }
        foreach ($control in @($asset.compensating_controls)) {
            if ([string]::IsNullOrWhiteSpace([string]$control.control_id) -or $controlIds.ContainsKey([string]$control.control_id)) { $errors.Add("control_id:$($control.control_id)") }
            else { $controlIds[[string]$control.control_id] = $true }
            foreach ($sourceRef in @($control.evidence_refs)) { if (-not $sourceIds.ContainsKey([string]$sourceRef)) { $errors.Add("unknown_source:asset_control:$sourceRef") } }
        }
    }
    $findingIds = @{}
    foreach ($finding in @($document.findings)) {
        if ([string]::IsNullOrWhiteSpace([string]$finding.finding_id) -or $findingIds.ContainsKey([string]$finding.finding_id)) { $errors.Add("finding_id:$($finding.finding_id)") }
        else { $findingIds[[string]$finding.finding_id] = $true }
        if ($finding.severity -notin @('critical','high','medium','low','informational','not_determined')) { $errors.Add("finding_severity:$($finding.finding_id)") }
        if ($finding.confidence -notin @('high','medium','low')) { $errors.Add("finding_confidence:$($finding.finding_id)") }
        foreach ($sourceRef in @($finding.source_refs)) { if (-not $sourceIds.ContainsKey([string]$sourceRef)) { $errors.Add("unknown_source:$($finding.finding_id):$sourceRef") } }
        foreach ($assetRef in @($finding.asset_refs)) { if (-not $assetIds.ContainsKey([string]$assetRef)) { $errors.Add("unknown_asset:$($finding.finding_id):$assetRef") } }
        foreach ($metadataIssue in @(Get-VulnerabilityMetadataErrors -Finding $finding -KnownSourceIds $sourceIds)) { $errors.Add("finding_vulnerability_metadata:$($finding.finding_id):$metadataIssue") }
        foreach ($reportingIssue in @(Get-ReportingErrors -Finding $finding -KnownSourceIds $sourceIds -KnownAssetIds $assetIds -KnownControlIds $controlIds -PackageRoot $base)) { $errors.Add("finding_reporting:$($finding.finding_id):$reportingIssue") }
    }
    $invalidCveFixture = (($document.findings[0] | ConvertTo-Json -Depth 20) | ConvertFrom-Json)
    $invalidCveFixture.vulnerability_metadata.cve.status = 'identified'
    $invalidCveFixture.vulnerability_metadata.cve.ids = @('CVE-26-123')
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidCveFixture -KnownSourceIds $sourceIds) -notcontains 'cve_id:CVE-26-123') { $errors.Add('cve_identifier_negative_test') }
    $invalidEpssFixture = (($document.findings[0] | ConvertTo-Json -Depth 20) | ConvertFrom-Json)
    $invalidEpssFixture.vulnerability_metadata.epss.status = 'scored'
    $invalidEpssFixture.vulnerability_metadata.epss.score = 1.1
    $invalidEpssFixture.vulnerability_metadata.epss.percentile = 0.9
    $invalidEpssFixture.vulnerability_metadata.epss.as_of = '2026-11-30'
    $invalidEpssFixture.vulnerability_metadata.epss.source_ref = 'SRC-AUDIT'
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidEpssFixture -KnownSourceIds $sourceIds) -notcontains 'epss_score_range') { $errors.Add('epss_range_negative_test') }
    $invalidCvssFixture = (($document.findings[0] | ConvertTo-Json -Depth 20) | ConvertFrom-Json)
    $invalidCvssFixture.vulnerability_metadata.cvss.status = 'scored'
    $invalidCvssFixture.vulnerability_metadata.cvss.version = '3.0'
    $invalidCvssFixture.vulnerability_metadata.cvss.base_score = 10.1
    $invalidCvssFixture.vulnerability_metadata.cvss.vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    $invalidCvssFixture.vulnerability_metadata.cvss.severity = 'critical'
    $invalidCvssFixture.vulnerability_metadata.cvss.source_ref = 'SRC-AUDIT'
    $invalidCvssFixture.vulnerability_metadata.cvss.assessed_at = '2026-11-30T12:00:00Z'
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidCvssFixture -KnownSourceIds $sourceIds) -notcontains 'cvss_base_score_range') { $errors.Add('cvss_range_negative_test') }
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidCvssFixture -KnownSourceIds $sourceIds) -notcontains 'cvss_version') { $errors.Add('cvss_version_negative_test') }
    $invalidKevFixture = (($document.findings[0] | ConvertTo-Json -Depth 20) | ConvertFrom-Json)
    $invalidKevFixture.vulnerability_metadata.kev.status = 'listed'
    $invalidKevFixture.vulnerability_metadata.kev.date_added = $null
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidKevFixture -KnownSourceIds $sourceIds) -notcontains 'kev_date_added') { $errors.Add('kev_metadata_negative_test') }
    $invalidVectorFixture = (($document.findings[0] | ConvertTo-Json -Depth 30) | ConvertFrom-Json)
    $invalidVectorFixture.vulnerability_metadata.cvss.status = 'scored'
    $invalidVectorFixture.vulnerability_metadata.cvss.version = '3.1'
    $invalidVectorFixture.vulnerability_metadata.cvss.base_score = 7.5
    $invalidVectorFixture.vulnerability_metadata.cvss.vector = 'CVSS:3.1/AV:N'
    $invalidVectorFixture.vulnerability_metadata.cvss.severity = 'high'
    $invalidVectorFixture.vulnerability_metadata.cvss.source_ref = 'SRC-AUDIT'
    $invalidVectorFixture.vulnerability_metadata.cvss.assessed_at = '2026-11-30T12:00:00Z'
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidVectorFixture -KnownSourceIds $sourceIds) -notcontains 'cvss_vector_incomplete_or_version_mismatch') { $errors.Add('cvss_vector_negative_test') }
    $invalidSeverityFixture = (($document.findings[0] | ConvertTo-Json -Depth 30) | ConvertFrom-Json)
    $invalidSeverityFixture.vulnerability_metadata.cvss.status = 'scored'
    $invalidSeverityFixture.vulnerability_metadata.cvss.version = '3.1'
    $invalidSeverityFixture.vulnerability_metadata.cvss.base_score = 4.0
    $invalidSeverityFixture.vulnerability_metadata.cvss.vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    $invalidSeverityFixture.vulnerability_metadata.cvss.severity = 'low'
    $invalidSeverityFixture.vulnerability_metadata.cvss.source_ref = 'SRC-AUDIT'
    $invalidSeverityFixture.vulnerability_metadata.cvss.assessed_at = '2026-11-30T12:00:00Z'
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidSeverityFixture -KnownSourceIds $sourceIds) -notcontains 'cvss_severity_score_mismatch') { $errors.Add('cvss_severity_negative_test') }
    $invalidCapecFixture = (($document.findings[0] | ConvertTo-Json -Depth 30) | ConvertFrom-Json)
    $invalidCapecFixture.vulnerability_metadata.capec.status = 'identified'
    $invalidCapecFixture.vulnerability_metadata.capec.patterns = @(@{ id = 'CAPEC-X'; name = 'Invalid'; source_ref = 'SRC-AUDIT' })
    if (@(Get-VulnerabilityMetadataErrors -Finding $invalidCapecFixture -KnownSourceIds $sourceIds) -notcontains 'capec_pattern_invalid:CAPEC-X') { $errors.Add('capec_identifier_negative_test') }
    $invalidAssetFixture = (($document.findings[0] | ConvertTo-Json -Depth 30) | ConvertFrom-Json)
    $invalidAssetFixture.asset_refs = @('ASSET-UNKNOWN')
    if (@(Get-ReportingErrors -Finding $invalidAssetFixture -KnownSourceIds $sourceIds -KnownAssetIds $assetIds -KnownControlIds $controlIds -PackageRoot $base) -notcontains 'unknown_asset:ASSET-UNKNOWN') { $errors.Add('asset_reference_negative_test') }
    $invalidOwnerFixture = (($document.findings[0] | ConvertTo-Json -Depth 30) | ConvertFrom-Json)
    $invalidOwnerFixture.reporting.governance.owner.status = 'assigned'
    if (@(Get-ReportingErrors -Finding $invalidOwnerFixture -KnownSourceIds $sourceIds -KnownAssetIds $assetIds -KnownControlIds $controlIds -PackageRoot $base) -notcontains 'owner_assignment_missing') { $errors.Add('owner_assignment_negative_test') }
    $invalidSsvcFixture = (($document.findings[0] | ConvertTo-Json -Depth 30) | ConvertFrom-Json)
    $invalidSsvcFixture.reporting.ssvc.status = 'decided'
    $invalidSsvcFixture.reporting.ssvc.decision = 'Ignore'
    if (@(Get-ReportingErrors -Finding $invalidSsvcFixture -KnownSourceIds $sourceIds -KnownAssetIds $assetIds -KnownControlIds $controlIds -PackageRoot $base) -notcontains 'ssvc_decision_incomplete') { $errors.Add('ssvc_decision_negative_test') }
    $missingSlaFixture = (($document | ConvertTo-Json -Depth 40) | ConvertFrom-Json)
    [void]$missingSlaFixture.findings[0].reporting.governance.sla.PSObject.Properties.Remove('target_date')
    $schemaFixtureErrors = New-Object Collections.Generic.List[string]
    Test-JsonSchemaValue -Instance $missingSlaFixture -SchemaRule $schemaDocument -Path '$' -SchemaRoot $schemaDocument -ValidationErrors $schemaFixtureErrors
    if ($schemaFixtureErrors -notcontains 'schema_required:$.findings[0].reporting.governance.sla:target_date') { $errors.Add('schema_required_field_negative_test') }
    foreach ($detection in @($document.detections)) {
        if ([string]$detection.sha256 -notmatch '^[A-Fa-f0-9]{64}$') { $errors.Add("detection_hash:$($detection.detection_id)"); continue }
        $artifact = [string]$detection.artifact_path
        $artifactPath = if ([IO.Path]::IsPathRooted($artifact)) { [IO.Path]::GetFullPath($artifact) } else { [IO.Path]::GetFullPath((Join-Path $base $artifact)) }
        if (-not $artifactPath.StartsWith($base.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $errors.Add("detection_external:$($detection.detection_id)") }
        elseif (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) { $errors.Add("detection_missing:$($detection.detection_id)") }
        elseif ((Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash -ne ([string]$detection.sha256).ToUpperInvariant()) { $errors.Add("detection_mismatch:$($detection.detection_id)") }
    }
    if ($document.classification -in @('Confidencial','Restringida') -and -not [bool]$document.human_review.required) { $warnings.Add('human_review_required') }
}
$result = [ordered]@{ status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }; path = $file; errors = @($errors); warnings = @($warnings); human_review_required = $true }
$result | ConvertTo-Json -Depth 5
if ($errors.Count -gt 0) { exit 1 }
