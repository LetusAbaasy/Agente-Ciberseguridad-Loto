[CmdletBinding()]
param(
    [string]$Root = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$rootPath = [IO.Path]::GetFullPath($Root)
$generator = Join-Path $rootPath 'scripts\New-SecurityAssessment.ps1'
$errors = New-Object Collections.Generic.List[string]
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('loto-assessment-' + [Guid]::NewGuid().ToString('N'))
$localWorkRoot = Join-Path $rootPath '.loto-local'
$localWorkExisted = Test-Path -LiteralPath $localWorkRoot
$localTestOutput = Join-Path $localWorkRoot ('assessment-test-' + [Guid]::NewGuid().ToString('N'))

function Write-Fixture {
    param([string]$Path, [string]$Content)
    [IO.File]::WriteAllText($Path, $Content, (New-Object Text.UTF8Encoding($false)))
}

function Invoke-Case {
    param([string]$Name, [string]$Format, [string]$Content, [string]$Extension, [string]$Environment = 'advisory')
    $caseRoot = Join-Path $tempRoot $Name
    New-Item -ItemType Directory -Path $caseRoot -Force | Out-Null
    $input = Join-Path $caseRoot ('input.' + $Extension)
    $output = Join-Path $caseRoot 'output'
    Write-Fixture -Path $input -Content $Content
    $resultOutput = & $generator -InputPath $input -OutputDirectory $output -InputFormat $Format -Classification Confidencial -Environment $Environment 2>&1
    try { $result = ($resultOutput -join "`n") | ConvertFrom-Json } catch { throw "$Name invalid_output: $($resultOutput -join ' ')" }
    if ([string]$result.status -ne 'generated') { throw "$Name generation_status:$($result.status)" }
    if (-not (Test-Path -LiteralPath $result.assessment -PathType Leaf)) { throw "$Name missing_assessment" }
    if (-not (Test-Path -LiteralPath $result.markdown -PathType Leaf)) { throw "$Name missing_markdown" }
    if (-not (Test-Path -LiteralPath $result.pdf -PathType Leaf)) { throw "$Name missing_pdf" }
    if (-not (Test-Path -LiteralPath $result.manifest -PathType Leaf)) { throw "$Name missing_manifest" }
    $document = Get-Content -LiteralPath $result.assessment -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([string]$document.schema_version -ne '1.1') { throw "$Name schema_version" }
    return [pscustomobject]@{ result = $result; assessment = $document }
}

try {
    if (-not (Test-Path -LiteralPath $generator -PathType Leaf)) { throw 'generator_missing' }
    New-Item -ItemType Directory -Path $tempRoot | Out-Null

    $guardInput = Join-Path $tempRoot 'path-guard.txt'
    $guardOutput = Join-Path $rootPath ('scripts\..\assessment-test-output-' + [Guid]::NewGuid().ToString('N'))
    Write-Fixture -Path $guardInput -Content '192.0.2.10'
    $guardRejected = $false
    try {
        $null = & $generator -InputPath $guardInput -OutputDirectory $guardOutput -InputFormat ioc 2>&1
    } catch {
        if ($_.Exception.Message -match 'fuera del paquete público') { $guardRejected = $true }
        else { throw }
    }
    if (-not $guardRejected) { throw 'output_inside_package_not_rejected' }
    if (Test-Path -LiteralPath $guardOutput) { throw 'rejected_output_directory_was_created' }

    $backupCase = & $generator -InputPath $guardInput -OutputDirectory (Join-Path $tempRoot 'protected-report') `
        -InputFormat ioc -BackupEvidence -BackupDirectory (Join-Path $tempRoot 'protected-backups') | ConvertFrom-Json
    if ($backupCase.encrypted_backup.status -ne 'backed_up' -or
        -not (Test-Path -LiteralPath $backupCase.encrypted_backup.backup -PathType Leaf)) { throw 'assessment_backup_missing' }
    $restoredCase = & (Join-Path $rootPath 'scripts\Protect-LotoEvidence.ps1') -Mode Restore `
        -Source $backupCase.encrypted_backup.backup -Destination (Join-Path $tempRoot 'restored-report') | ConvertFrom-Json
    $restoredManifest = & (Join-Path $rootPath 'scripts\Update-Manifest.ps1') -Mode Verify -Root $restoredCase.destination | ConvertFrom-Json
    if ($restoredCase.status -ne 'restored' -or $restoredManifest.status -ne 'verified') { throw 'assessment_backup_restore' }

    $localResultText = & $generator -InputPath $guardInput -OutputDirectory $localTestOutput -InputFormat ioc -Classification Confidencial 2>&1
    $localResult = ($localResultText -join "`n") | ConvertFrom-Json
    if ($localResult.status -ne 'generated' -or -not (Test-Path -LiteralPath $localResult.manifest -PathType Leaf)) { throw 'local_work_output_not_generated' }
    $rootManifestCheck = & (Join-Path $rootPath 'scripts\Update-Manifest.ps1') -Mode Verify -Root $rootPath 2>&1
    if ($LASTEXITCODE -ne 0) { throw "local_work_invalidated_package_manifest:$($rootManifestCheck -join ' ')" }

    $csv = @'
title,asset,severity,description,recommendation,cve_id,cwe_id,cvss_score,cvss_vector,epss_score,epss_percentile,epss_date,kev_status,kev_checked_at
Exposición de servicio,example.test,high,Hallazgo sintético de prueba,Aplicar parche,CVE-2026-1234,79,9.8,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,0.4,0.98,2026-11-30,not_listed,2026-11-30T12:00:00Z
'@
    $csvResult = Invoke-Case -Name 'csv' -Format 'csv' -Content $csv -Extension 'csv'
    $csvFinding = $csvResult.assessment.findings[0]
    if ($csvFinding.vulnerability_metadata.cvss.status -ne 'scored' -or [double]$csvFinding.vulnerability_metadata.cvss.base_score -ne 9.8) { throw 'csv_cvss_v31_score' }
    if ($csvFinding.vulnerability_metadata.cvss.severity -ne 'critical' -or $csvFinding.vulnerability_metadata.cvss.rationale -notmatch 'calculado localmente') { throw 'csv_cvss_v31_calculation' }
    if ($csvFinding.vulnerability_metadata.epss.status -ne 'scored' -or $csvFinding.vulnerability_metadata.kev.status -ne 'not_listed') { throw 'csv_epss_kev_import' }
    if ($csvFinding.vulnerability_metadata.cwe.ids[0] -ne 'CWE-79') { throw 'csv_cwe_normalization' }
    $csvReport = [IO.File]::ReadAllText($csvResult.result.markdown, [Text.Encoding]::UTF8)
    foreach ($requiredText in @('## Resumen ejecutivo', '#### Hechos y observaciones', 'Hallazgo sintético de prueba', 'Aplicar parche', '## Limitaciones y riesgo residual', '## Fuentes', 'CVE-2026-1234', '9.8')) {
        if (-not $csvReport.Contains($requiredText)) { throw "readable_report_missing:$requiredText" }
    }
    if ($csvReport.Contains('```json') -or $csvReport -match '"finding_id"\s*:') { throw 'readable_report_contains_json_dump' }

    $cvss4 = 'title,asset,severity,description,cvss_score,cvss_vector' + "`n" + 'Resultado,example.test,high,Valor importado,8.5,CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
    $cvss4Result = Invoke-Case -Name 'cvss4' -Format 'csv' -Content $cvss4 -Extension 'csv'
    if ($cvss4Result.assessment.findings[0].vulnerability_metadata.cvss.status -ne 'scored' -or
        $null -ne $cvss4Result.assessment.findings[0].vulnerability_metadata.cvss.assessed_at) { throw 'imported_cvss_date_invented' }

    $nmap = '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="lab.example"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="TestServer" version="1.0"/></port></ports></host></nmaprun>'
    $nmapResult = Invoke-Case -Name 'nmap' -Format 'nmap' -Content $nmap -Extension 'xml' -Environment 'lab'
    if ($nmapResult.assessment.findings[0].severity -ne 'informational' -or $nmapResult.assessment.findings[0].vulnerability_metadata.cvss.status -ne 'not_determined') { throw 'nmap_not_misclassified_as_vulnerability' }
    if ($nmapResult.assessment.asset_context[0].environment -ne 'lab') { throw 'nmap_environment_not_preserved' }
    $nmapAutoResult = Invoke-Case -Name 'nmap-auto-dtd' -Format 'auto' -Content $nmap -Extension 'xml'
    if (@($nmapAutoResult.assessment.findings).Count -ne 1) { throw 'nmap_auto_dtd_import' }
    $nmapMinimal = '<nmaprun><host><address addr="192.0.2.20" addrtype="ipv4"/><ports>' +
        '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table"/></port>' +
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Example"/></port>' +
        '<port protocol="tcp" portid="443"><state state="open"/></port>' +
        '<port protocol="tcp" portid="25"><state state="closed"/></port></ports></host>' +
        '<host><address addr="192.0.2.21" addrtype="ipv4"/><hostnames/></host></nmaprun>'
    $nmapMinimalResult = Invoke-Case -Name 'nmap-optional-fields' -Format 'nmap' -Content $nmapMinimal -Extension 'xml'
    $minimalFindings = @($nmapMinimalResult.assessment.findings)
    if ($minimalFindings.Count -ne 3 -or $nmapMinimalResult.assessment.asset_context[0].ip -ne '192.0.2.20') { throw 'nmap_optional_fields_or_address_fallback' }
    $minimalFacts = @($minimalFindings | ForEach-Object { $_.facts -join ' ' })
    if ($minimalFacts[0] -notmatch 'servicio estimado por tabla de puertos: ssh' -or
        $minimalFacts[0] -notmatch 'producto: no determinado; versión: no determinada' -or
        $minimalFacts[1] -notmatch 'producto: Example; versión: no determinada' -or
        $minimalFacts[2] -notmatch 'servicio reportado: no determinado') { throw 'nmap_optional_service_fields_misrepresented' }
    $nmapInvalidInput = Join-Path $tempRoot 'nmap-no-target.xml'
    Write-Fixture -Path $nmapInvalidInput -Content '<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>'
    $nmapInvalidRejected = $false
    try { $null = & $generator -InputPath $nmapInvalidInput -OutputDirectory (Join-Path $tempRoot 'nmap-no-target-output') -InputFormat nmap 2>&1 }
    catch { if ($_.Exception.Message -match 'sin dirección IP ni hostname') { $nmapInvalidRejected = $true } else { throw } }
    if (-not $nmapInvalidRejected) { throw 'nmap_missing_target_not_rejected' }
    $nmapEntityInput = Join-Path $tempRoot 'nmap-entity.xml'
    Write-Fixture -Path $nmapEntityInput -Content '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///nonexistent">]><nmaprun><host><address addr="&xxe;" addrtype="ipv4"/></host></nmaprun>'
    $nmapEntityRejected = $false
    try { $null = & $generator -InputPath $nmapEntityInput -OutputDirectory (Join-Path $tempRoot 'nmap-entity-output') -InputFormat nmap 2>&1 }
    catch { $nmapEntityRejected = $true }
    if (-not $nmapEntityRejected) { throw 'nmap_entity_not_rejected' }
    $nmapReport = [IO.File]::ReadAllText($nmapResult.result.markdown, [Text.Encoding]::UTF8)
    if (-not $nmapReport.Contains('not_determined') -or -not $nmapReport.Contains('Sin elementos registrados.') -or -not $nmapReport.Contains('No proporcionado')) { throw 'readable_report_missing_unavailable_values' }
    $nmapFinding = $nmapResult.assessment.findings[0]
    if ($null -ne $nmapFinding.reporting.evidence.items[0].collected_at -or
        $nmapFinding.reporting.traceability.tools[0].name -ne 'New-SecurityAssessment.ps1' -or
        $nmapFinding.confidence -ne 'low' -or -not $nmapFinding.confidence_rationale -or
        $nmapFinding.inferences[0] -match 'herramienta informó' -or
        -not $nmapReport.Contains('#### Trazabilidad y pendientes') -or
        -not $nmapReport.Contains('EVID-0001') -or
        -not $nmapReport.Contains('Fecha de recolección de evidencia:** No proporcionado') -or
        -not $nmapReport.Contains('Fecha de observación:** consultar hechos y fuentes')) { throw 'imported_provenance_misrepresented' }

    $unrated = '{"findings":[{"title":"Resultado previo","asset":"192.0.2.10","description":"Se realizó una consulta externa autorizada y una prueba previa."}]}'
    $unratedResult = Invoke-Case -Name 'unrated' -Format 'json' -Content $unrated -Extension 'json'
    if ($unratedResult.assessment.findings[0].severity -ne 'not_determined' -or $unratedResult.assessment.findings[0].reporting.risk_adjustment.inherent_severity -ne 'not_determined') { throw 'missing_severity_misclassified' }
    if ($unratedResult.assessment.asset_context[0].environment -ne 'unknown') { throw 'advisory_asset_environment_not_unknown' }
    $unratedReport = [IO.File]::ReadAllText($unratedResult.result.markdown, [Text.Encoding]::UTF8)
    if (-not $unratedReport.Contains('Se realizó una consulta externa autorizada y una prueba previa.') -or
        $unratedReport.Contains('no se envió ningún dato a Internet') -or
        $unratedReport.Contains('no se ejecutaron escaneos, peticiones a targets ni pruebas activas')) { throw 'importer_scope_confused_with_case_history' }
    if (-not $unratedReport.Contains('El importador no consultó fuentes externas') -or $unratedResult.result.external_queries_performed -ne $false) { throw 'importer_external_query_scope' }

    $zeroSeverity = '{"findings":[{"title":"Sin impacto","asset":"192.0.2.10","severity":"0.0","description":"Resultado sintético"}]}'
    $zeroSeverityResult = Invoke-Case -Name 'zero-severity' -Format 'json' -Content $zeroSeverity -Extension 'json'
    if ($zeroSeverityResult.assessment.findings[0].severity -ne 'informational') { throw 'explicit_zero_severity_not_preserved' }

    $httpsPrefix = 'https:' + [string][char]47 + [string][char]47
    $zap = '{"site":[{"name":"' + $httpsPrefix + 'app.example","alerts":[{"alertRef":"10001","alert":"Test alert","riskcode":"3","riskdesc":"High (Certain)","desc":"Synthetic test description","solution":"Apply a fix","cweid":"79","instances":[{"uri":"' + $httpsPrefix + 'app.example/path","evidence":"synthetic"}]}]}]}'
    $zapResult = Invoke-Case -Name 'zap' -Format 'zap' -Content $zap -Extension 'json'
    if ($zapResult.assessment.findings[0].severity -ne 'high' -or $zapResult.assessment.findings[0].vulnerability_metadata.cwe.ids[0] -ne 'CWE-79') { throw 'zap_risk_or_cwe_import' }

    $sarif = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"SyntheticSAST","rules":[{"id":"RULE-1","name":"Unsafe sample","properties":{"security-severity":"8.5"}}]}},"results":[{"ruleId":"RULE-1","level":"warning","message":{"text":"Synthetic result"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/sample.cs"}}}]}]}]}'
    $sarifResult = Invoke-Case -Name 'sarif' -Format 'sarif' -Content $sarif -Extension 'json'
    if ($sarifResult.assessment.findings[0].severity -ne 'high' -or $sarifResult.assessment.findings[0].vulnerability_metadata.cvss.status -ne 'not_determined') { throw 'sarif_severity_not_cvss' }

    $nuclei = '{"template-id":"synthetic-cve","info":{"name":"Synthetic vulnerability","severity":"high","description":"Example finding","remediation":"Apply patch","classification":{"cve-id":["CVE-2026-1234"],"cwe-id":["CWE-79"]}},"matched-at":"' + $httpsPrefix + 'test.example/path?token=secret"}' + "`n" + '{"template-id":"synthetic-unknown","info":{"name":"Unknown severity"},"host":"test.example"}'
    $nucleiResult = Invoke-Case -Name 'nuclei' -Format 'auto' -Content $nuclei -Extension 'jsonl'
    if (@($nucleiResult.assessment.findings).Count -ne 2 -or $nucleiResult.assessment.findings[0].severity -ne 'high' -or
        $nucleiResult.assessment.findings[0].vulnerability_metadata.cve.ids[0] -ne 'CVE-2026-1234' -or
        $nucleiResult.assessment.findings[0].vulnerability_metadata.cwe.ids[0] -ne 'CWE-79' -or
        $nucleiResult.assessment.findings[1].severity -ne 'not_determined' -or
        ($nucleiResult.assessment | ConvertTo-Json -Depth 20 -Compress).Contains('token=secret')) { throw 'nuclei_jsonl_import' }
    $wazuh = '{"timestamp":"2026-12-01T10:00:00Z","rule":{"id":"80705","level":3,"description":"Synthetic configuration change"},"agent":{"id":"001","name":"host.example"},"full_log":"SYNTHETIC_RAW_SECRET"}' +
        "`n" + '{"timestamp":"2026-12-01T10:01:00Z","rule":{"id":"80706","level":12,"description":"Synthetic alert"},"agent":{"id":"001","name":"host.example"}}'
    $wazuhResult = Invoke-Case -Name 'wazuh' -Format 'auto' -Content $wazuh -Extension 'json'
    $wazuhFinding = $wazuhResult.assessment.findings[0]
    if (@($wazuhResult.assessment.findings).Count -ne 2 -or $wazuhFinding.severity -ne 'not_determined' -or
        $wazuhFinding.status -ne 'unverified' -or $wazuhFinding.vulnerability_metadata.cvss.status -ne 'not_determined' -or
        $wazuhFinding.facts[0] -notmatch '2026-12-01T10:00:00Z' -or
        ($wazuhResult.assessment | ConvertTo-Json -Depth 30 -Compress).Contains('SYNTHETIC_RAW_SECRET')) { throw 'wazuh_alert_import' }
    $wazuhJsonl = Invoke-Case -Name 'wazuh-jsonl' -Format 'auto' -Content $wazuh -Extension 'jsonl'
    if (@($wazuhJsonl.assessment.findings).Count -ne 2) { throw 'wazuh_jsonl_autodetection' }
    $wazuhInvalidPath = Join-Path $tempRoot 'invalid-wazuh.json'
    Write-Fixture -Path $wazuhInvalidPath -Content ($wazuh + "`n" + '{"timestamp":"synthetic","rule":{"id":"1","level":99,"description":"Bad"},"agent":{"id":"1"}}')
    $wazuhRejected = $false
    try { $null = & $generator -InputPath $wazuhInvalidPath -OutputDirectory (Join-Path $tempRoot 'invalid-wazuh-output') -InputFormat wazuh 2>&1 }
    catch { if ($_.Exception.Message -match 'Alerta Wazuh inválida') { $wazuhRejected = $true } else { throw } }
    if (-not $wazuhRejected) { throw 'wazuh_invalid_level_not_rejected' }
    $bloodhound = '{"meta":{"type":"groups","version":6,"count":1},"data":[{"ObjectIdentifier":"S-1-5-21-1-512","Properties":{"name":"SYNTHETIC_GROUP","description":"SYNTHETIC_SECRET"},"Members":[{"ObjectIdentifier":"S-1-5-21-1-1001","ObjectType":"User"}],"Aces":[{"PrincipalSID":"S-1-5-21-1-1002","PrincipalType":"User","RightName":"GenericAll","IsInherited":false}]}]}'
    $bloodhoundResult = Invoke-Case -Name 'bloodhound' -Format 'auto' -Content $bloodhound -Extension 'json'
    if (@($bloodhoundResult.assessment.findings).Count -ne 3 -or
        @($bloodhoundResult.assessment.findings | Where-Object { $_.status -ne 'unverified' -or $_.severity -ne 'informational' }).Count -ne 0 -or
        ($bloodhoundResult.assessment | ConvertTo-Json -Depth 30 -Compress).Contains('SYNTHETIC_SECRET') -or
        ($bloodhoundResult.assessment.limitations -join ' ') -notmatch 'cobertura del grafo es parcial') { throw 'bloodhound_observations' }
    $bloodhoundV5 = Invoke-Case -Name 'bloodhound-v5' -Format 'bloodhound' -Content $bloodhound.Replace('"version":6', '"version":5') -Extension 'json'
    if (@($bloodhoundV5.assessment.findings).Count -ne 3) { throw 'bloodhound_v5_observations' }
    $bloodhoundInvalidPath = Join-Path $tempRoot 'invalid-bloodhound.json'
    Write-Fixture -Path $bloodhoundInvalidPath -Content '{"meta":{"type":"groups","version":7},"data":[{"ObjectIdentifier":"S-1-5-21-1-512"}]}'
    $bloodhoundRejected = $false
    try { $null = & $generator -InputPath $bloodhoundInvalidPath -OutputDirectory (Join-Path $tempRoot 'invalid-bloodhound-output') -InputFormat auto 2>&1 }
    catch { if ($_.Exception.Message -match 'tipo o versión no soportados') { $bloodhoundRejected = $true } else { throw } }
    if (-not $bloodhoundRejected) { throw 'bloodhound_unknown_version_not_rejected' }
    $legion = '{"hosts":[{"ip":"192.0.2.10","ports":[{"portId":"443","protocol":"tcp","state":"open","service":{"name":"https","product":"Example","version":"1"},"scripts":[{"output":"SYNTHETIC_SCRIPT_SECRET"}]},{"portId":"22","protocol":"tcp","state":"closed"}],"cves":[{"name":"CVE-2026-1234","severity":"9.8","exploit":"SYNTHETIC_EXPLOIT"}],"note":"SYNTHETIC_NOTE"}],"screenshots":{"image.png":"SYNTHETIC_IMAGE"}}'
    $legionResult = Invoke-Case -Name 'legion' -Format 'legion' -Content $legion -Extension 'json'
    $legionJson = $legionResult.assessment | ConvertTo-Json -Depth 30 -Compress
    if (@($legionResult.assessment.findings).Count -ne 3 -or
        $legionResult.assessment.findings[2].status -ne 'unverified' -or
        $legionResult.assessment.findings[2].severity -ne 'not_determined' -or
        $legionResult.assessment.findings[2].vulnerability_metadata.cve.ids[0] -ne 'CVE-2026-1234' -or
        $legionJson.Contains('SYNTHETIC_SCRIPT_SECRET') -or $legionJson.Contains('SYNTHETIC_EXPLOIT') -or
        $legionJson.Contains('SYNTHETIC_NOTE') -or $legionJson.Contains('SYNTHETIC_IMAGE')) { throw 'legion_import' }
    $legionInvalidPath = Join-Path $tempRoot 'invalid-legion.json'
    Write-Fixture -Path $legionInvalidPath -Content '{"hosts":[{"ip":"192.0.2.10","ports":[{"portId":"70000","protocol":"tcp","state":"open"}],"cves":[]}],"screenshots":{}}'
    $legionRejected = $false
    try { $null = & $generator -InputPath $legionInvalidPath -OutputDirectory (Join-Path $tempRoot 'invalid-legion-output') -InputFormat legion 2>&1 }
    catch { if ($_.Exception.Message -match 'puerto abierto o protocolo inválido') { $legionRejected = $true } else { throw } }
    if (-not $legionRejected) { throw 'legion_invalid_port_not_rejected' }
    $recordLimitInput = Join-Path $tempRoot 'limit-wazuh.json'
    Write-Fixture -Path $recordLimitInput -Content $wazuh
    $recordLimitRejected = $false
    try { $null = & $generator -InputPath $recordLimitInput -OutputDirectory (Join-Path $tempRoot 'limit-records') -InputFormat wazuh -MaxRecords 1 2>&1 }
    catch { if ($_.Exception.Message -match 'límite de 1 registros') { $recordLimitRejected = $true } else { throw } }
    if (-not $recordLimitRejected) { throw 'record_limit_not_enforced' }
    $largeInput = Join-Path $tempRoot 'large.txt'
    $largeStream = [IO.File]::Open($largeInput, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $largeStream.SetLength(64MB + 1) } finally { $largeStream.Dispose() }
    $largeRejected = $false
    try { $null = & $generator -InputPath $largeInput -OutputDirectory (Join-Path $tempRoot 'limit-bytes') -InputFormat ioc 2>&1 }
    catch { if ($_.Exception.Message -match '64 MiB') { $largeRejected = $true } else { throw } }
    if (-not $largeRejected) { throw 'input_size_limit_not_enforced' }
    $nestedHost = '<host><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="lab.example"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="TestServer" version="1.0"/></port></ports></host>'
    $depthAllowed = '<nmaprun>' + ('<extra>' * 128) + ('</extra>' * 128) + $nestedHost + '</nmaprun>'
    $null = Invoke-Case -Name 'xml-depth-allowed' -Format 'nmap' -Content $depthAllowed -Extension 'xml'
    $depthInput = Join-Path $tempRoot 'deep.xml'
    Write-Fixture -Path $depthInput -Content ('<nmaprun>' + ('<extra>' * 129) + ('</extra>' * 129) + $nestedHost + '</nmaprun>')
    $depthRejected = $false
    try { $null = & $generator -InputPath $depthInput -OutputDirectory (Join-Path $tempRoot 'limit-depth') -InputFormat nmap 2>&1 }
    catch { if ($_.Exception.Message -match 'profundidad máxima de 128') { $depthRejected = $true } else { throw } }
    if (-not $depthRejected) { throw 'xml_depth_limit_not_enforced' }
    $nucleiInvalid = Join-Path $tempRoot 'invalid.jsonl'
    Write-Fixture -Path $nucleiInvalid -Content ($nuclei + "`n" + '{"not":"nuclei"}')
    $nucleiRejected = $false
    try { $null = & $generator -InputPath $nucleiInvalid -OutputDirectory (Join-Path $tempRoot 'invalid-output') -InputFormat nuclei 2>&1 }
    catch { if ($_.Exception.Message -match 'Nuclei JSONL') { $nucleiRejected = $true } else { throw } }
    if (-not $nucleiRejected) { throw 'nuclei_invalid_record_not_rejected' }

    $trivy = '{"SchemaVersion":2,"ArtifactName":"synthetic-image","ArtifactType":"container_image","Results":[{"Target":"synthetic-image","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","PkgName":"synthetic-lib","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","CweIDs":["CWE-79"],"Title":"Synthetic Trivy finding"},{"VulnerabilityID":"GHSA-1234-5678-90ab","PkgName":"other-lib"}],"Misconfigurations":[{"ID":"DS002","Title":"Root user configured","Message":"Specify non-root USER","Description":"Container runs as root","Resolution":"Add USER directive","Severity":"MEDIUM"}],"Secrets":[{"RuleID":"aws-access-key-id","Category":"AWS","Title":"AWS Access Key ID","Severity":"CRITICAL","Match":"SYNTHETIC_SECRET_VALUE_MUST_BE_REDACTED"}],"Licenses":[{"Name":"GPL-3.0","PkgName":"copyleft-lib","Category":"restricted","Severity":"LOW"}]}]}'
    $trivyResult = Invoke-Case -Name 'trivy' -Format 'auto' -Content $trivy -Extension 'json'
    $trivyJson = $trivyResult.assessment | ConvertTo-Json -Depth 30 -Compress
    $trivyReport = [IO.File]::ReadAllText($trivyResult.result.markdown, [Text.Encoding]::UTF8)
    if (@($trivyResult.assessment.findings).Count -ne 5 -or
        $trivyResult.assessment.findings[0].severity -ne 'high' -or
        $trivyResult.assessment.findings[0].vulnerability_metadata.cve.ids[0] -ne 'CVE-2026-1234' -or
        $trivyResult.assessment.findings[0].vulnerability_metadata.cwe.ids[0] -ne 'CWE-79' -or
        $trivyResult.assessment.findings[1].severity -ne 'not_determined') { throw 'trivy_vulnerabilities_import' }
    if ($trivyResult.assessment.findings[2].title -notmatch 'Trivy Misconfig \(DS002\)' -or
        $trivyResult.assessment.findings[2].severity -ne 'medium' -or
        ($trivyResult.assessment.findings[2].facts -join ' ') -notmatch 'Specify non-root USER') { throw 'trivy_misconfigurations_import' }
    if ($trivyResult.assessment.findings[3].title -notmatch 'Trivy Secret \(aws-access-key-id\)' -or
        $trivyResult.assessment.findings[3].severity -ne 'critical' -or
        ($trivyResult.assessment.findings[3].facts -join ' ') -notmatch '\[REDACTED\]' -or
        $trivyJson.Contains('SYNTHETIC_SECRET_VALUE_MUST_BE_REDACTED') -or
        $trivyReport.Contains('SYNTHETIC_SECRET_VALUE_MUST_BE_REDACTED')) { throw 'trivy_secrets_redaction_failed' }
    if ($trivyResult.assessment.findings[4].title -notmatch 'Trivy License \(GPL-3\.0\)' -or
        $trivyResult.assessment.findings[4].severity -ne 'low' -or
        ($trivyResult.assessment.findings[4].facts -join ' ') -notmatch 'copyleft-lib') { throw 'trivy_licenses_import' }
    $trivyInvalid = Join-Path $tempRoot 'invalid-trivy.json'
    Write-Fixture -Path $trivyInvalid -Content '{"ArtifactName":"synthetic","Results":[{"Target":"fixture","Secrets":"not-an-array"}]}'
    $trivyRejected = $false
    try { $null = & $generator -InputPath $trivyInvalid -OutputDirectory (Join-Path $tempRoot 'invalid-trivy-output') -InputFormat trivy 2>&1 }
    catch { if ($_.Exception.Message -match 'Secrets de Trivy debe ser un arreglo') { $trivyRejected = $true } else { throw } }
    if (-not $trivyRejected) { throw 'trivy_invalid_secrets_not_rejected' }

    $openvas = '<get_reports_response><report><results><result><name>Synthetic OpenVAS finding</name><host>192.0.2.20</host><port>443/tcp</port><severity>9.8</severity><description>Test description</description><nvt><name>Synthetic OpenVAS finding</name><cve>CVE-2026-1234</cve><cwe>79</cwe><cvss_base>9.8</cvss_base><cvss_base_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss_base_vector><solution>Patch</solution></nvt></result></results></report></get_reports_response>'
    $openvasResult = Invoke-Case -Name 'openvas' -Format 'openvas' -Content $openvas -Extension 'xml'
    if ($openvasResult.assessment.findings[0].vulnerability_metadata.cvss.status -ne 'scored' -or $openvasResult.assessment.findings[0].vulnerability_metadata.cve.ids[0] -ne 'CVE-2026-1234') { throw 'openvas_import' }

    $nessus = '<NessusClientData_v2><Report name="synthetic"><ReportHost name="192.0.2.30"><ReportItem pluginID="12345" pluginName="Synthetic issue" severity="4" port="443" protocol="tcp"><cve>CVE-2026-1234</cve><description>Synthetic finding</description><solution>Apply a fix</solution><plugin_output>private-output-example</plugin_output></ReportItem><ReportItem pluginID="12346" pluginName="Synthetic observation" severity="0" port="0" protocol="tcp"/></ReportHost></Report></NessusClientData_v2>'
    $nessusResult = Invoke-Case -Name 'nessus' -Format 'auto' -Content $nessus -Extension 'nessus'
    if (@($nessusResult.assessment.findings).Count -ne 2 -or
        $nessusResult.assessment.findings[0].severity -ne 'critical' -or
        $nessusResult.assessment.findings[1].severity -ne 'informational' -or
        $nessusResult.assessment.findings[0].vulnerability_metadata.cve.ids[0] -ne 'CVE-2026-1234' -or
        $nessusResult.assessment.findings[0].aliases[0] -ne 'nessus:12345:443/tcp' -or
        ($nessusResult.assessment | ConvertTo-Json -Depth 30 -Compress).Contains('private-output-example')) { throw 'nessus_import' }
    foreach ($case in @(
        @{ name = 'nessus-invalid-root'; content = '<other><Report/></other>' },
        @{ name = 'nessus-invalid-item'; content = '<NessusClientData_v2><Report><ReportHost name="host"><ReportItem pluginID="123" pluginName="test" severity="7"/></ReportHost></Report></NessusClientData_v2>' },
        @{ name = 'nessus-unsafe-dtd'; content = '<!DOCTYPE NessusClientData_v2 [<!ENTITY xxe SYSTEM "file:///nonexistent">]><NessusClientData_v2><Report>&xxe;</Report></NessusClientData_v2>' }
    )) {
        $invalidInput = Join-Path $tempRoot ($case.name + '.nessus')
        Write-Fixture -Path $invalidInput -Content $case.content
        $rejected = $false
        try { $null = & $generator -InputPath $invalidInput -OutputDirectory (Join-Path $tempRoot ($case.name + '-output')) -InputFormat nessus 2>&1 }
        catch { $rejected = $true }
        if (-not $rejected) { throw "$($case.name)-not-rejected" }
    }

    $burp = '<!DOCTYPE issues [<!ELEMENT issues (issue*)><!ELEMENT issue ANY>]><issues burpVersion="synthetic"><issue><type>12345</type><name>Synthetic web issue</name><host>' + $httpsPrefix + 'app.example</host><path>/sample?token=secret</path><severity>High</severity><confidence>Firm</confidence><issueDetail>Observed test result</issueDetail><remediationDetail>Review fix</remediationDetail><request>private-request-example</request></issue></issues>'
    $burpResult = Invoke-Case -Name 'burp' -Format 'auto' -Content $burp -Extension 'xml'
    $burpJson = $burpResult.assessment | ConvertTo-Json -Depth 30 -Compress
    if ($burpResult.assessment.findings[0].severity -ne 'high' -or
        $burpResult.assessment.findings[0].confidence -ne 'low' -or
        $burpResult.assessment.findings[0].aliases[0] -ne 'burp-type:12345' -or
        $burpJson.Contains('private-request-example') -or $burpJson.Contains('token=secret')) { throw 'burp_import' }
    $burpCollision = '<issues><issue><type>1</type><name>Test one</name><host>' + $httpsPrefix + 'app.example</host><path>/sample-a</path></issue><issue><type>1</type><name>Test two</name><host>' + $httpsPrefix + 'app.example</host><path>/sample_a</path></issue></issues>'
    $collisionResult = Invoke-Case -Name 'burp-collision' -Format 'burp' -Content $burpCollision -Extension 'xml'
    if (@($collisionResult.assessment.asset_context).Count -ne 2 -or
        $collisionResult.assessment.findings[0].asset_refs[0] -eq $collisionResult.assessment.findings[1].asset_refs[0]) { throw 'burp_asset_id_collision' }
    $burpInvalid = Join-Path $tempRoot 'burp-entity.xml'
    Write-Fixture -Path $burpInvalid -Content '<!DOCTYPE issues [<!ENTITY xxe SYSTEM "file:///nonexistent">]><issues><issue><type>1</type><name>&xxe;</name><host>example.test</host></issue></issues>'
    $burpRejected = $false
    try { $null = & $generator -InputPath $burpInvalid -OutputDirectory (Join-Path $tempRoot 'burp-entity-output') -InputFormat burp 2>&1 }
    catch { $burpRejected = $true }
    if (-not $burpRejected) { throw 'burp_entity_not_rejected' }

    $iocResult = Invoke-Case -Name 'ioc' -Format 'ioc' -Content ($httpsPrefix + 'ioc.example/path?id=1') -Extension 'txt'
    if ($iocResult.assessment.findings[0].reporting.evidence.status -ne 'available' -or $iocResult.result.human_review_required -ne $true) { throw 'ioc_local_only_result' }
    if (($iocResult.assessment | ConvertTo-Json -Depth 20 -Compress).Contains('?id=1')) { throw 'ioc_query_parameter_not_redacted' }

    $email = "From: analyst@sender.example`r`nAuthentication-Results: mx.example; spf=fail; dkim=none; dmarc=fail`r`nSubject: Synthetic test`r`n`r`nVisit " + $httpsPrefix + 'ioc.example/path'
    $emailResult = Invoke-Case -Name 'email' -Format 'email' -Content $email -Extension 'eml'
    if (@($emailResult.assessment.findings).Count -lt 2) { throw 'email_header_and_ioc_results' }

    $existingAssessment = [IO.File]::ReadAllText((Join-Path $rootPath 'assessment.json'), [Text.Encoding]::UTF8)
    $assessmentResult = Invoke-Case -Name 'assessment' -Format 'assessment' -Content $existingAssessment -Extension 'json'
    if (@($assessmentResult.assessment.findings).Count -ne 6 -or -not (Select-String -LiteralPath $assessmentResult.result.markdown -Pattern 'SSVC|CVSS|ATT&CK|SLA' -Quiet)) { throw 'full_assessment_report' }

    [ordered]@{
        status = 'validated'
        formats = @('Assessment 1.1 JSON', 'CSV', 'Nmap XML', 'Nessus XML', 'Burp XML', 'Wazuh alert JSON/JSONL', 'BloodHound JSON v5/v6', 'Legion headless JSON', 'OWASP ZAP JSON', 'SARIF', 'OpenVAS/GVM XML', 'Nuclei JSONL', 'Trivy JSON (Vulnerabilities, Misconfigurations, Secrets redactado, Licenses)', 'IoC text', 'EML')
        checks = @('Assessment schema validation', 'Markdown/PDF generation', 'SHA-256 manifest create and verify', 'output path rejected inside package', 'CVSS v3.1 calculation from vector', 'EPSS/KEV field import', 'unconfirmed results are not promoted to confirmed vulnerabilities')
        errors = @()
    } | ConvertTo-Json -Depth 4
} catch {
    $errors.Add($_.Exception.Message)
    [ordered]@{ status = 'failed'; errors = @($errors) } | ConvertTo-Json -Depth 4
    exit 1
} finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
    if (Test-Path -LiteralPath $localTestOutput) { Remove-Item -LiteralPath $localTestOutput -Recurse -Force }
    if (-not $localWorkExisted -and (Test-Path -LiteralPath $localWorkRoot) -and @(Get-ChildItem -LiteralPath $localWorkRoot -Force).Count -eq 0) {
        Remove-Item -LiteralPath $localWorkRoot
    }
}
