[CmdletBinding()]
param(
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
$governance = Join-Path $rootPath 'governance'
$yamlPath = Join-Path $governance 'scan-request.template.yml'
$errors = New-Object Collections.Generic.List[string]
$allowedActions = @('nmap-tcp-connect-version','httpx-probe','ping-observability','traceroute-observability','ssh-auth-observability','wget-download-observability','telnet-connect-observability','dig-dns-observability','nslookup-dns-observability','curl-http-observability','nc-connect-observability','ss-local-observability','openssl-tls-observability')
$requiredFiles = @('GOVERNANCE.md','ACTIVE-SCAN-CONTROLS.md','SCAN-REQUEST-PROCEDURE.md','scan-request.template.yml','observability-authorization.template.json','execution-authorization.template.json')
foreach ($name in $requiredFiles) { if (-not (Test-Path -LiteralPath (Join-Path $governance $name) -PathType Leaf)) { $errors.Add("missing:$name") } }

$observabilityTemplate = Join-Path $governance 'observability-authorization.template.json'
if (Test-Path -LiteralPath $observabilityTemplate -PathType Leaf) {
    try {
        $profile = [IO.File]::ReadAllText($observabilityTemplate) | ConvertFrom-Json
        if ($profile.schema_version -ne '1.0' -or $profile.enabled -ne $false -or @($profile.authorizations).Count -ne 0) { $errors.Add('observability_template_must_be_disabled_and_empty') }
    } catch {
        $errors.Add("observability_template_invalid:$($_.Exception.Message)")
    }
}

function Get-TemplateTextErrors([string]$Text) {
    $issues = New-Object Collections.Generic.List[string]
    $topLevelKeys = @{}
    $previousIndent = 0
    $hasContent = $false
    foreach ($line in ($Text -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($line) -or $line -match '^\s*#') { continue }
        if ($line.Contains("`t")) { $issues.Add('tab_indentation') }
        $indent = $line.Length - $line.TrimStart(' ').Length
        if (($indent % 2) -ne 0) { $issues.Add('odd_indentation') }
        if ($hasContent -and $indent -gt ($previousIndent + 2)) { $issues.Add('indentation_jump') }
        $previousIndent = $indent
        $hasContent = $true
        if ($indent -eq 0) {
            if ($line -notmatch '^([A-Za-z][A-Za-z0-9_-]*):(?:\s.*)?$') { $issues.Add('invalid_top_level_mapping'); continue }
            $key = $Matches[1]
            if ($topLevelKeys.ContainsKey($key)) { $issues.Add("duplicate_top_level:$key") }
            $topLevelKeys[$key] = $true
        } elseif ($line -notmatch '^\s*(?:[A-Za-z][A-Za-z0-9_-]*:\s*.*|-\s+.+)$') {
            $issues.Add('unsupported_yaml_line')
        }
    }
    return @($issues | Sort-Object -Unique)
}

if (Test-Path -LiteralPath $yamlPath -PathType Leaf) {
    $text = [IO.File]::ReadAllText($yamlPath)
    foreach ($issue in (Get-TemplateTextErrors $text)) { $errors.Add($issue) }
    foreach ($key in @('schema_version','request_id','authorization_id','classification','status','action','execution_mode','owner','requester','approver','asset','organization','emergency_contact','authorized_scope','test_credentials','requirements','intrusive_action_confirmation','report','objective','operational_context','scope','window','tools','limits','data','telemetry','safe_stop','rollback','evidence','action_record','revocation','human_review','acknowledgement')) {
        if ($text -notmatch ('(?m)^' + [regex]::Escape($key) + ':')) { $errors.Add("missing_top_level_key:$key") }
    }
    $requiredKeys = @('schema_version:','request_id:','classification:','status:','owner:','requester:','approver:','asset:','organization:','name:','emergency_contact:','authorized_scope:','permitted_targets:','excluded_targets:','maximum_intensity:','test_credentials:','approved_roles:','requirements:','intrusive_action_confirmation:','required:','report:','language:','objective:','scope:','source_addresses:','targets:','third_parties:','exclusions:','window:','starts_at_with_timezone:','ends_at_with_timezone:','tools:','version:','limits:','requests_per_second:','concurrency:','request_budget:','duration_minutes:','data:','telemetry:','safe_stop:','rollback:','evidence:','local_record_path:','sha256_manifest_path:','human_review:','signatures_complete:')
    foreach ($key in $requiredKeys) { if ($text -notmatch ('(?m)^\s*' + [regex]::Escape($key))) { $errors.Add("missing_key:$key") } }
    if ($text -notmatch '(?m)^classification:\s*"Confidencial"\s*$') { $errors.Add('classification') }
    if ($text -notmatch '(?m)^status:\s*"draft"\s*$') { $errors.Add('template_must_start_draft') }
    if ($text -notmatch '(?m)^action:\s*""\s*$') { $errors.Add('template_action_must_be_empty') }
    if ($text -notmatch '(?m)^execution_mode:\s*"manual-only"\s*$') { $errors.Add('template_must_be_manual_only') }
    if ($text -notmatch '(?m)^\s*decision:\s*"pending"\s*$') { $errors.Add('approval_must_be_pending') }
    if ($text -notmatch '(?m)^\s*required:\s*true\s*$') { $errors.Add('human_review_required') }
    if ($text -notmatch '(?m)^\s*signatures_complete:\s*false\s*$') { $errors.Add('template_must_be_unsigned') }
    foreach ($action in $allowedActions) {
        if ($text -notmatch ('(?m)^#.*\b' + [regex]::Escape($action) + '\b')) { $errors.Add("allowlist_template_missing:$action") }
    }
    if ($text -match '(?im)^\s*action:\s*"(?:nuclei|hexstrike|masscan|hydra|metasploit)') { $errors.Add('unsafe_default_action') }

    $duplicateTest = Get-TemplateTextErrors ($text + "`nstatus: `"draft`"`n")
    if ($duplicateTest -notcontains 'duplicate_top_level:status') { $errors.Add('duplicate_key_negative_test') }
    $tabTest = Get-TemplateTextErrors ($text.Replace('status: "draft"', "`tstatus: `"draft`""))
    if ($tabTest -notcontains 'tab_indentation') { $errors.Add('tab_indentation_negative_test') }
}
$procedurePath = Join-Path $governance 'SCAN-REQUEST-PROCEDURE.md'
$procedureEsPath = Join-Path $governance 'SCAN-REQUEST-PROCEDURE.es.md'
$agentPath = Join-Path $rootPath '.github\agents\agente-ciberseguridad-loto.agent.md'
if ((Test-Path -LiteralPath $procedurePath -PathType Leaf) -and (Test-Path -LiteralPath $procedureEsPath -PathType Leaf) -and (Test-Path -LiteralPath $agentPath -PathType Leaf)) {
    $procedureText = [IO.File]::ReadAllText($procedureEsPath)
    $procedureEnglishText = [IO.File]::ReadAllText($procedurePath)
    $agentText = [IO.File]::ReadAllText($agentPath)
    foreach ($requirement in @('usuario elige WSL o HexStrike','no autentica al aprobador','no modificar el firewall','no concede derechos sobre sistemas de terceros')) {
        if ($procedureText.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { $errors.Add("execution_procedure:$requirement") }
    }
    foreach ($requirement in @('user chooses WSL or HexStrike','authenticate approval','Do not modify firewalls','does not grant rights over third-party systems')) {
        if ($procedureEnglishText.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { $errors.Add("execution_procedure_en:$requirement") }
    }
    foreach ($requirement in @('execution-coordination','usuario elige WSL o HexStrike','no exige ejecución manual')) {
        if ($agentText.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { $errors.Add("execution_agent:$requirement") }
    }
} else {
    $errors.Add('missing_execution_procedure_language_variant')
}
$result = [ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    classification = 'Confidencial'
    yaml = $yamlPath
    errors = @($errors)
    validation_scope = 'Valida un subconjunto YAML sin dependencias, claves unicas y valores de seguridad por defecto; no interpreta YAML completo ni concede autorización.'
    human_review_required = $true
}
$result | ConvertTo-Json -Depth 5
if ($errors.Count -gt 0) { exit 1 }
