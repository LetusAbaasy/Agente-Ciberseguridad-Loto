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

    $nmap = '<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="lab.example"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="TestServer" version="1.0"/></port></ports></host></nmaprun>'
    $nmapResult = Invoke-Case -Name 'nmap' -Format 'nmap' -Content $nmap -Extension 'xml' -Environment 'lab'
    if ($nmapResult.assessment.findings[0].severity -ne 'informational' -or $nmapResult.assessment.findings[0].vulnerability_metadata.cvss.status -ne 'not_determined') { throw 'nmap_not_misclassified_as_vulnerability' }
    if ($nmapResult.assessment.asset_context[0].environment -ne 'lab') { throw 'nmap_environment_not_preserved' }
    $nmapReport = [IO.File]::ReadAllText($nmapResult.result.markdown, [Text.Encoding]::UTF8)
    if (-not $nmapReport.Contains('not_determined') -or -not $nmapReport.Contains('Sin elementos registrados.') -or -not $nmapReport.Contains('No proporcionado')) { throw 'readable_report_missing_unavailable_values' }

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
    $nucleiInvalid = Join-Path $tempRoot 'invalid.jsonl'
    Write-Fixture -Path $nucleiInvalid -Content ($nuclei + "`n" + '{"not":"nuclei"}')
    $nucleiRejected = $false
    try { $null = & $generator -InputPath $nucleiInvalid -OutputDirectory (Join-Path $tempRoot 'invalid-output') -InputFormat nuclei 2>&1 }
    catch { if ($_.Exception.Message -match 'Nuclei JSONL') { $nucleiRejected = $true } else { throw } }
    if (-not $nucleiRejected) { throw 'nuclei_invalid_record_not_rejected' }

    $trivy = '{"SchemaVersion":2,"ArtifactName":"synthetic-image","ArtifactType":"container_image","Results":[{"Target":"synthetic-image","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","PkgName":"synthetic-lib","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","CweIDs":["CWE-79"],"Title":"Synthetic Trivy finding"},{"VulnerabilityID":"GHSA-1234-5678-90ab","PkgName":"other-lib"}]}]}'
    $trivyResult = Invoke-Case -Name 'trivy' -Format 'auto' -Content $trivy -Extension 'json'
    if (@($trivyResult.assessment.findings).Count -ne 2 -or
        $trivyResult.assessment.findings[0].severity -ne 'high' -or
        $trivyResult.assessment.findings[0].vulnerability_metadata.cve.ids[0] -ne 'CVE-2026-1234' -or
        $trivyResult.assessment.findings[0].vulnerability_metadata.cwe.ids[0] -ne 'CWE-79' -or
        $trivyResult.assessment.findings[1].severity -ne 'not_determined') { throw 'trivy_vulnerabilities_import' }
    $trivyInvalid = Join-Path $tempRoot 'unsupported-trivy.json'
    Write-Fixture -Path $trivyInvalid -Content '{"ArtifactName":"synthetic","Results":[{"Target":"fixture","Secrets":[{"Match":"SYNTHETIC"}]}]}'
    $trivyRejected = $false
    try { $null = & $generator -InputPath $trivyInvalid -OutputDirectory (Join-Path $tempRoot 'unsupported-trivy-output') -InputFormat trivy 2>&1 }
    catch { if ($_.Exception.Message -match 'Secrets') { $trivyRejected = $true } else { throw } }
    if (-not $trivyRejected) { throw 'trivy_unsupported_section_not_rejected' }

    $openvas = '<get_reports_response><report><results><result><name>Synthetic OpenVAS finding</name><host>192.0.2.20</host><port>443/tcp</port><severity>9.8</severity><description>Test description</description><nvt><name>Synthetic OpenVAS finding</name><cve>CVE-2026-1234</cve><cwe>79</cwe><cvss_base>9.8</cvss_base><cvss_base_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss_base_vector><solution>Patch</solution></nvt></result></results></report></get_reports_response>'
    $openvasResult = Invoke-Case -Name 'openvas' -Format 'openvas' -Content $openvas -Extension 'xml'
    if ($openvasResult.assessment.findings[0].vulnerability_metadata.cvss.status -ne 'scored' -or $openvasResult.assessment.findings[0].vulnerability_metadata.cve.ids[0] -ne 'CVE-2026-1234') { throw 'openvas_import' }

    $iocResult = Invoke-Case -Name 'ioc' -Format 'ioc' -Content ($httpsPrefix + 'ioc.example/path?id=1') -Extension 'txt'
    if ($iocResult.assessment.findings[0].reporting.evidence.status -ne 'available' -or $iocResult.result.human_review_required -ne $true) { throw 'ioc_local_only_result' }
    if (($iocResult.assessment | ConvertTo-Json -Depth 20 -Compress).Contains('?id=1')) { throw 'ioc_query_parameter_not_redacted' }

    $email = "From: analyst@sender.example`r`nAuthentication-Results: mx.example; spf=fail; dkim=none; dmarc=fail`r`nSubject: Synthetic test`r`n`r`nVisit " + $httpsPrefix + 'ioc.example/path'
    $emailResult = Invoke-Case -Name 'email' -Format 'email' -Content $email -Extension 'eml'
    if (@($emailResult.assessment.findings).Count -lt 2) { throw 'email_header_and_ioc_results' }

    $existingAssessment = [IO.File]::ReadAllText((Join-Path $rootPath 'assessment.json'), [Text.Encoding]::UTF8)
    $assessmentResult = Invoke-Case -Name 'assessment' -Format 'assessment' -Content $existingAssessment -Extension 'json'
    if (@($assessmentResult.assessment.findings).Count -ne 7 -or -not (Select-String -LiteralPath $assessmentResult.result.markdown -Pattern 'SSVC|CVSS|ATT&CK|SLA' -Quiet)) { throw 'full_assessment_report' }

    [ordered]@{
        status = 'validated'
        formats = @('Assessment 1.1 JSON', 'CSV', 'Nmap XML', 'OWASP ZAP JSON', 'SARIF', 'OpenVAS/GVM XML', 'Nuclei JSONL', 'Trivy JSON', 'IoC text', 'EML')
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
