[CmdletBinding()]
param(
    [string]$Root = '',
    [switch]$SkipManifest
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $Root = Split-Path -Parent $PSScriptRoot
    } elseif (Test-Path (Join-Path $PWD.Path '.github')) {
        $Root = $PWD.Path
    } elseif (Test-Path (Join-Path $PWD.Path '..\.github')) {
        $Root = [IO.Path]::GetFullPath((Join-Path $PWD.Path '..'))
    } else {
        $Root = $PWD.Path
    }
}
$rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
. (Join-Path $rootPath 'scripts\Loto.SafePaths.ps1')
Assert-SafePath -Path $rootPath
$errors = New-Object Collections.Generic.List[string]
$warnings = New-Object Collections.Generic.List[string]
$observations = New-Object Collections.Generic.List[string]

$requiredAgents = @('agente-ciberseguridad-loto.agent.md','appsec.agent.md','blue-team.agent.md','dfir.agent.md','network-security.agent.md','purple-team.agent.md','red-team.agent.md','grc-auditoria.agent.md','cti.agent.md','cloudsec-devsecops.agent.md','ai-security.agent.md','detection-engineering.agent.md','malware-analysis.agent.md','adversary-emulation-lab.agent.md')
$requiredSkills = @('agent-orchestration','data-visualization','defensive-validation','dfir-evidence','threat-actor-intelligence','vulnerability-intelligence','document-knowledge','hexstrike-operations')
$requiredFiles = @('README.md','assessment.json','docs/INSTALL.md','docs/VALIDATION.md','docs/LIMITATIONS.md','docs/AUDIT-REPORT.md','docs/ATTACK-INTELLIGENCE.md','docs/PLANTILLAS.md','governance/GOVERNANCE.md','governance/ACTIVE-SCAN-CONTROLS.md','governance/SCAN-REQUEST-PROCEDURE.md','governance/scan-request.template.yml','scripts/Install-AgenteCiberseguridadLoto.ps1','scripts/New-ControlTemplates.ps1','scripts/New-SecurityAssessment.ps1','scripts/Test-SecurityAssessment.ps1','scripts/Test-PdfExport.ps1','scripts/Test-Visualization.ps1','scripts/Test-Package.ps1','scripts/Test-Assessment.ps1','scripts/Test-Rule.ps1','scripts/Test-Docx.ps1','scripts/Test-Governance.ps1','scripts/Update-Manifest.ps1','.github/skills/vulnerability-intelligence/scripts/Export-VulnerabilityReportPdf.ps1','.github/skills/vulnerability-intelligence/scripts/New-StyledPdfReport.ps1','.github/skills/data-visualization/SKILL.md','.github/skills/data-visualization/schemas/visualization.schema.json','.github/skills/data-visualization/templates/mermaid-diagrams.md','.github/skills/data-visualization/scripts/New-DataVisualization.ps1','.github/skills/document-knowledge/scripts/Search-Catalog.ps1','.github/skills/document-knowledge/scripts/Update-DocumentInventory.ps1','.github/skills/document-knowledge/knowledge/operational-controls.json','.github/skills/document-knowledge/knowledge/inventory.json','.github/skills/threat-actor-intelligence/SKILL.md','.github/skills/threat-actor-intelligence/schemas/attack-mapping.schema.json','.github/skills/threat-actor-intelligence/scripts/Search-AttackStix.ps1','.github/skills/threat-actor-intelligence/scripts/Test-AttackMapping.ps1')
$requiredFiles = @($requiredFiles | Where-Object { $_ -ne '.github/skills/document-knowledge/knowledge/inventory.json' })
$requiredFiles += 'README.es.md'
$requiredFiles += 'CONTRIBUTING.es.md'
$requiredFiles += 'governance/OPERATIONAL-CONTEXT.md'
$requiredFiles += @('docs/ATTACK-INTELLIGENCE.es.md','docs/AUDIT-REPORT.es.md','docs/COLLABORATION.es.md','docs/INSTALL.es.md','docs/LIMITATIONS.es.md','docs/PLANTILLAS.es.md','docs/PUBLICATION.es.md','docs/SECURITY-AUDIT-INTEGRATION.es.md','docs/THIRD-PARTY-NOTICES.es.md','docs/VAGRANT-LABS.es.md','docs/VALIDATION.es.md','governance/ACTIVE-SCAN-CONTROLS.es.md','governance/GOVERNANCE.es.md','governance/OPERATIONAL-CONTEXT.es.md','governance/SCAN-REQUEST-PROCEDURE.es.md')
$requiredFiles += @('.github/skills/document-knowledge/scripts/Build-DocumentIndex.ps1','.github/skills/document-knowledge/scripts/Search-DocumentIndex.ps1','.github/skills/document-knowledge/scripts/Update-DocumentIndex.ps1','.github/skills/document-knowledge/scripts/Test-DocumentKnowledgeEnvironment.ps1')
$requiredFiles += @('LICENSE','NOTICE','CITATION.cff','CONTRIBUTING.md','docs/THIRD-PARTY-NOTICES.md','docs/PUBLICATION.md','docs/SECURITY-AUDIT-INTEGRATION.md','scripts/Test-DocumentKnowledge.ps1','scripts/Test-RepositoryConsistency.ps1','.github/workflows/validate.yml')
$requiredFiles += @('docs/COLLABORATION.md','docs/visualizations/README.md','docs/visualizations/README.es.md','docs/visualizations/loto-agent-operation.es.mmd','docs/visualizations/loto-agent-operation-detailed.es.gif','docs/visualizations/loto-agent-operation-detailed.es.gif.sha256','docs/laboratory-validation/case-status.html','docs/laboratory-validation/case-status.es.html','docs/laboratory-validation/case-status.svg','docs/laboratory-validation/case-status.es.svg','docs/laboratory-validation/case-status-spec.json','docs/laboratory-validation/case-status-spec.es.json','docs/laboratory-validation/TEST-STATUS-REPORT.md','docs/laboratory-validation/TEST-STATUS-REPORT.es.md')
$requiredFiles += 'scripts/Export-WslToolReferences.ps1'
$requiredFiles += 'docs/word-templates/01_Penetration_Test_Vulnerability_Authorization.es.docx'
$requiredFiles += 'docs/word-templates/Example_Complete_OWASP_ZAP_Security_Test_Authorization.es.docx'
$requiredSkills += @('soc-incident-triage','safe-threat-deobfuscation','soc-specialist-committee')
$requiredSkills += 'wsl-operations'
$requiredSkills += 'execution-coordination'
$requiredSkills += 'vagrant-lab'
$requiredSkills += @('cloud-security','active-directory-analysis','compliance-assessment')
$requiredSkills += 'codebase-memory-operations'
$requiredSkills += @('offensive-reconnaissance','api-security-assessment','adversary-emulation-lab','malware-analysis','ai-agent-security','detection-engineering')
$requiredFiles += '.github/skills/codebase-memory-operations/SKILL.md'
$requiredFiles += @('.github/skills/cloud-security/SKILL.md','.github/skills/active-directory-analysis/SKILL.md','.github/skills/compliance-assessment/SKILL.md')
$requiredFiles += @('scripts/Get-LotoLabInventory.ps1','scripts/Test-LotoLabInventory.ps1','scripts/Get-LotoVagrantGuestIPv4.ps1','scripts/Test-LotoVagrantGuestIPv4.ps1','scripts/New-LotoVagrantLab.ps1','scripts/Test-LotoVagrantLab.ps1','scripts/Test-LotoLabPrerequisites.ps1','scripts/Install-LotoLabPrerequisite.ps1','scripts/Test-LotoLabPrerequisiteFlow.ps1','docs/VAGRANT-LABS.md')
$requiredFiles += @('scripts/Test-ExecutionAuthorization.ps1','scripts/Test-ExecutionCoordination.ps1','scripts/Initialize-LotoWorkspace.ps1','scripts/Test-LotoWorkspace.ps1','governance/execution-authorization.template.json','.github/skills/execution-coordination/SKILL.md')
$requiredFiles += @('scripts/New-DfirToolInventory.ps1','scripts/Invoke-DfirFileInspection.ps1','scripts/Test-DfirTools.ps1')
$requiredFiles += @('scripts/Loto.SafePaths.ps1','scripts/Protect-LotoEvidence.ps1','scripts/Test-EvidenceBackup.ps1')
$requiredFiles += @('scripts/Invoke-LotoHandoff.ps1','scripts/Test-LotoHandoff.ps1','scripts/Test-LotoExternalIndicator.ps1','scripts/Test-LotoExternalIndicatorCases.ps1')
$requiredFiles += @('scripts/Get-LotoDiagnostics.ps1','scripts/Test-LotoDiagnostics.ps1','scripts/Invoke-LotoInventoryIndex.ps1','scripts/Test-LotoInventoryIndex.ps1','scripts/Invoke-LotoPublicQuery.ps1','scripts/Loto.PublicQueryTransport.ps1','scripts/Test-LotoPublicQuery.ps1')
$requiredFiles += @('scripts/Set-LotoDfirPaths.ps1','scripts/Loto.WorkspaceArchive.ps1','scripts/Invoke-LotoWorkspaceBackup.ps1','scripts/Test-LotoWorkspaceBackup.ps1','.github/hooks/loto-privacy.json','.github/hooks/Loto-PrivacyHook.ps1','.github/hooks/TaskResume.ps1','scripts/Test-LotoPrivacyHook.ps1')
$requiredFiles += @('scripts/Sync-LotoClineRules.ps1','scripts/Test-LotoClineSync.ps1')
$requiredFiles += @('scripts/Compare-SecurityAssessments.ps1','scripts/Test-SecurityAssessmentComparison.ps1')
$requiredFiles += @('scripts/loto_offline_intelligence.py','scripts/loto_feed_update.py','scripts/loto-feed-sources.json','scripts/test_loto_offline_intelligence.py')
$requiredFiles += @('scripts/loto_wsl_bridge.py','scripts/loto_nmap_adapter.py','scripts/test_loto_wsl_bridge.py')
$requiredFiles += @('governance/wsl-execution-request.template.json')
$requiredFiles += @('.github/skills/wsl-operations/SKILL.md','.github/skills/document-knowledge/scripts/Update-ToolReferenceIndexes.ps1','.github/skills/document-knowledge/knowledge/tool-references/guides-index.json','.github/skills/document-knowledge/knowledge/tool-references/wsl-v1-index.json','.github/skills/document-knowledge/knowledge/tool-references/wsl-v2-index.json')
$requiredFiles += @('scripts/Test-SocTriage.ps1','.github/skills/soc-incident-triage/SKILL.md','.github/skills/soc-incident-triage/scripts/Measure-SocSeverity.ps1','.github/skills/safe-threat-deobfuscation/SKILL.md','.github/skills/safe-threat-deobfuscation/scripts/Extract-StaticIndicators.ps1','.github/skills/soc-specialist-committee/SKILL.md')
$requiredFiles += '.github/skills/hexstrike-operations/SKILL.md'
$standardModules = @('abc','argparse','ast','base64','binascii','calendar','collections','concurrent','contextlib','copy','csv','dataclasses','datetime','decimal','difflib','enum','fnmatch','functools','getpass','glob','gzip','hashlib','heapq','hmac','html','http','importlib','inspect','io','ipaddress','itertools','json','logging','lzma','math','mimetypes','multiprocessing','operator','os','pathlib','pickle','platform','plistlib','pprint','queue','random','re','secrets','shlex','shutil','signal','socket','sqlite3','ssl','statistics','string','struct','subprocess','sys','tarfile','tempfile','textwrap','threading','time','traceback','types','typing','unicodedata','unittest','urllib','uuid','venv','warnings','wave','weakref','xml','zipfile','zoneinfo','__future__')
$standardModules += @('ctypes','email','errno','stat','zlib')
$optionalPythonModules = @('yaml','pytest','hypothesis','cryptography','textual','weasyprint','defusedxml')
$localPythonModules = @(Get-ChildItem -LiteralPath (Join-Path $rootPath 'scripts') -Filter '*.py' -File | ForEach-Object BaseName)
$srcPackageRoot = Join-Path $rootPath 'src'
if (Test-Path -LiteralPath $srcPackageRoot -PathType Container) {
    $localPythonModules += @(Get-ChildItem -LiteralPath $srcPackageRoot -Directory -Force | ForEach-Object Name)
}

function Add-Error([string]$Message) { $errors.Add($Message) }
function Add-Warning([string]$Message) { $warnings.Add($Message) }
function Rel([string]$Path) { return $Path.Substring($rootPath.Length).TrimStart('\').Replace('\','/') }

if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) { throw "Raíz inválida: $rootPath" }
foreach ($required in $requiredFiles) { if (-not (Test-Path -LiteralPath (Join-Path $rootPath $required) -PathType Leaf)) { Add-Error "missing:$required" } }

$agentsPath = Join-Path $rootPath '.github\agents'
$skillsPath = Join-Path $rootPath '.github\skills'
$agents = if (Test-Path $agentsPath) { @(Get-ChildItem -LiteralPath $agentsPath -Filter '*.agent.md' -File | ForEach-Object Name) } else { @() }
$skills = if (Test-Path $skillsPath) { @(Get-ChildItem -LiteralPath $skillsPath -Directory | ForEach-Object Name) } else { @() }
foreach ($name in $requiredAgents) { if ($agents -notcontains $name) { Add-Error "missing_agent:$name" } }
foreach ($name in $agents) { if ($requiredAgents -notcontains $name) { Add-Error "unexpected_agent:$name" } }
foreach ($name in $requiredSkills) { if ($skills -notcontains $name) { Add-Error "missing_skill:$name" } }
foreach ($name in $skills) {
    if (-not (Test-Path -LiteralPath (Join-Path $skillsPath "$name\SKILL.md") -PathType Leaf)) { Add-Error "missing_skill_document:$name" }
}
foreach ($skillName in @('cloud-security','active-directory-analysis','compliance-assessment')) {
    $skillPath = Join-Path $skillsPath "$skillName\SKILL.md"
    if (Test-Path -LiteralPath $skillPath -PathType Leaf) {
        $skillText = [IO.File]::ReadAllText($skillPath)
        if ($skillText -notmatch "(?s)^---\s*\r?\nname:\s*$skillName\r?\ndescription:\s*.+?\r?\n---") { Add-Error "new_skill_frontmatter:$skillName" }
    }
}
foreach ($mapping in @(
    @('grc-auditoria.agent.md', 'compliance-assessment'),
    @('cti.agent.md', 'threat-actor-intelligence'),
    @('cloudsec-devsecops.agent.md', 'cloud-security'),
    @('agente-ciberseguridad-loto.agent.md', 'active-directory-analysis')
)) {
    $agentPath = Join-Path $agentsPath $mapping[0]
    if (Test-Path -LiteralPath $agentPath -PathType Leaf) {
        $agentText = [IO.File]::ReadAllText($agentPath)
        if ($agentText.IndexOf($mapping[1], [StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "specialist_skill_reference:$($mapping[0]):$($mapping[1])" }
    }
}
foreach ($agentName in $requiredAgents) {
    $agentPath = Join-Path $agentsPath $agentName
    if (Test-Path -LiteralPath $agentPath -PathType Leaf) {
        $agentText = [IO.File]::ReadAllText($agentPath)
        if ($agentText.IndexOf('document-knowledge',[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "document-catalog_agent_reference:$agentName" }
        if ($agentText.IndexOf('guía proactiva de [`execution-coordination`]',[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "proactive_guidance_reference:$agentName" }
    }
}

$mainAgentPath = Join-Path $agentsPath 'agente-ciberseguridad-loto.agent.md'
$vulnerabilitySkillPath = Join-Path $skillsPath 'vulnerability-intelligence\SKILL.md'
if ((Test-Path -LiteralPath $mainAgentPath -PathType Leaf) -and (Test-Path -LiteralPath $vulnerabilitySkillPath -PathType Leaf)) {
    $sourcePolicy = [IO.File]::ReadAllText($mainAgentPath) + "`n" + [IO.File]::ReadAllText($vulnerabilitySkillPath)
    foreach ($requirement in @('archivos locales','habilidades','documentaci','Internet','HTTPS','no determinado')) {
        if ($sourcePolicy.IndexOf($requirement, [StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "vulnerability_source_policy:$requirement" }
    }
    $observations.Add('vulnerability_source_fallback:local-packaged-external')
}

$assessmentOutputSkillPath = Join-Path $skillsPath 'defensive-validation\SKILL.md'
if (Test-Path -LiteralPath $assessmentOutputSkillPath -PathType Leaf) {
    $assessmentOutputPolicy = [IO.File]::ReadAllText($assessmentOutputSkillPath)
    foreach ($requirement in @('scripts\New-SecurityAssessment.ps1','espacio configurado','nunca simules un resultado de exportación exitoso')) {
        if ($assessmentOutputPolicy.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "assessment_output_policy:$requirement" }
    }
    foreach ($agentName in $requiredAgents) {
        $agentText = [IO.File]::ReadAllText((Join-Path $agentsPath $agentName))
        if ($agentText.IndexOf('defensive-validation',[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "assessment_validation_agent_reference:$agentName" }
    }
    $observations.Add('assessment_output:all-agent-profiles')
}

$visualizationSkillPath = Join-Path $skillsPath 'data-visualization\SKILL.md'
if (Test-Path -LiteralPath $visualizationSkillPath -PathType Leaf) {
    $visualizationPolicy = [IO.File]::ReadAllText($visualizationSkillPath)
    foreach ($requirement in @('Mermaid','heatmap','funnel','Class','State Machine','Sequence','source_note','SHA-256','recursos externos')) {
        if ($visualizationPolicy.IndexOf($requirement, [StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "visualization_policy:$requirement" }
    }
    foreach ($agentName in $requiredAgents) {
        $agentText = [IO.File]::ReadAllText((Join-Path $agentsPath $agentName))
        if ($agentText.IndexOf('data-visualization', [StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "visualization_agent_reference:$agentName" }
    }
    $observations.Add('visualization:mermaid-svg-heatmap-funnel')
}

$threatSkillPath = Join-Path $skillsPath 'threat-actor-intelligence\SKILL.md'
$attackSchemaPath = Join-Path $skillsPath 'threat-actor-intelligence\schemas\attack-mapping.schema.json'
if (Test-Path -LiteralPath $threatSkillPath -PathType Leaf) {
    $threatPolicy = [IO.File]::ReadAllText($threatSkillPath)
    foreach ($requirement in @('mitre-attack/attack-stix-data','intrusion-set','relationship_type: uses','Paso 1','Paso 10','no determinado','actor observado')) {
        if ($threatPolicy.IndexOf($requirement, [StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "threat_intelligence_policy:$requirement" }
    }
    $observations.Add('threat_intelligence:group-ttp-ten-step')
}
if (Test-Path -LiteralPath $attackSchemaPath -PathType Leaf) {
    try {
        $attackSchema = Get-Content -LiteralPath $attackSchemaPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]$attackSchema.title -ne 'MITRE ATT&CK Mapping') { Add-Error 'attack_schema_title' }
        if ($null -eq $attackSchema.properties.ttps) { Add-Error 'attack_schema_ttps' }
        if ([int]$attackSchema.properties.ttps.items.properties.steps.minItems -ne 10 -or [int]$attackSchema.properties.ttps.items.properties.steps.maxItems -ne 10) { Add-Error 'attack_schema_steps' }
    } catch { Add-Error "attack_schema_invalid:$($_.Exception.Message)" }
}

$hexstrikeSkillPath = Join-Path $skillsPath 'hexstrike-operations\SKILL.md'
if (Test-Path -LiteralPath $hexstrikeSkillPath -PathType Leaf) {
    $hexstrikePolicy = [IO.File]::ReadAllText($hexstrikeSkillPath)
    if ($hexstrikePolicy -notmatch '(?s)^---\s*\r?\nname:\s*hexstrike-operations\r?\ndescription:\s*.+?\r?\n---') { Add-Error 'hexstrike_skill_frontmatter' }
    foreach ($requirement in @('0x4m4/hexstrike-ai','FastMCP','Flask','/health','/api/command','shell=True','0.0.0.0','scan-request.template.yml','no autoriza')) {
        if ($hexstrikePolicy.IndexOf($requirement, [StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "hexstrike_policy:$requirement" }
    }
    foreach ($agentName in @('agente-ciberseguridad-loto.agent.md','red-team.agent.md','appsec.agent.md')) {
        $agentText = [IO.File]::ReadAllText((Join-Path $agentsPath $agentName))
        if ($agentText.IndexOf('hexstrike-operations', [StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "hexstrike_agent_reference:$agentName" }
    }
    $observations.Add('hexstrike:upstream-architecture-api-safety-gate')
}

$wslSkillPath = Join-Path $skillsPath 'wsl-operations\SKILL.md'
if (Test-Path -LiteralPath $wslSkillPath -PathType Leaf) {
    $wslPolicy = [IO.File]::ReadAllText($wslSkillPath)
    if ($wslPolicy -notmatch '(?s)^---\s*\r?\nname:\s*wsl-operations\r?\ndescription:\s*.+?\r?\n---') { Add-Error 'wsl_skill_frontmatter' }
    foreach ($requirement in @('wsl.exe','denegación','hexstrike-operations','document-knowledge','ACTIVE-SCAN-CONTROLS.md','execution-coordination')) {
        if ($wslPolicy.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "wsl_policy:$requirement" }
    }
    foreach ($agentName in $requiredAgents) {
        $agentText = [IO.File]::ReadAllText((Join-Path $agentsPath $agentName))
        if ($agentText.IndexOf('wsl-operations',[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "wsl_agent_reference:$agentName" }
        foreach ($requirement in @('execution-coordination','WSL o HexStrike')) {
            if ($agentText.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "wsl_agent_policy:${agentName}:$requirement" }
        }
    }
    $observations.Add('execution:user-selected-channel-no-authorization-bypass')
}

$coordinationPath = Join-Path $skillsPath 'execution-coordination\SKILL.md'
if (Test-Path -LiteralPath $mainAgentPath -PathType Leaf) {
    $welcomeText = [IO.File]::ReadAllText($mainAgentPath)
    foreach ($requirement in @('## Bienvenida y primer uso','primer mensaje es solo un saludo','si falta, pregunta dónde desea crearlo','reutilízalo sin solicitar de nuevo la ruta','primer mensaje ya contiene una tarea','pide solo las decisiones necesarias')) {
        if ($welcomeText.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "welcome_wizard:$requirement" }
    }
}
if (Test-Path -LiteralPath $coordinationPath -PathType Leaf) {
    $coordinationText = [IO.File]::ReadAllText($coordinationPath)
    foreach ($requirement in @('Initialize-LotoWorkspace.ps1','¿Qué deseas hacer?','Mostrar y usar plantillas','consultas educativas','nunca sobrescribas originales','Una ruta absoluta fuera del paquete está permitida','no la rechaces por no estar dentro de','confirmación explícita en el chat','No exijas correo, acta, imágenes ni otros adjuntos','execution_mode: "agent-authorized"')) {
        if ($coordinationText.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "workspace_wizard:$requirement" }
    }
}

$socTriageSkillPath = Join-Path $skillsPath 'soc-incident-triage\SKILL.md'
$staticAnalysisSkillPath = Join-Path $skillsPath 'safe-threat-deobfuscation\SKILL.md'
$committeeSkillPath = Join-Path $skillsPath 'soc-specialist-committee\SKILL.md'
foreach ($skillPath in @($socTriageSkillPath,$staticAnalysisSkillPath,$committeeSkillPath)) {
    if (Test-Path -LiteralPath $skillPath -PathType Leaf) {
        $skillText = [IO.File]::ReadAllText($skillPath)
        if ($skillText -notmatch '(?s)^---\s*\r?\nname:\s*[a-z0-9-]+\r?\ndescription:\s*.+?\r?\n---') { Add-Error "soc_skill_frontmatter:$skillPath" }
    }
}
if (Test-Path -LiteralPath $socTriageSkillPath -PathType Leaf) {
    $socTriagePolicy = [IO.File]::ReadAllText($socTriageSkillPath)
    foreach ($requirement in @('solo lectura','indicadores','Measure-SocSeverity.ps1','conserva el enrutamiento','evidencia directa')) {
        if ($socTriagePolicy.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "soc_triage_policy:$requirement" }
    }
}
if (Test-Path -LiteralPath $staticAnalysisSkillPath -PathType Leaf) {
    $staticAnalysisPolicy = [IO.File]::ReadAllText($staticAnalysisSkillPath)
    foreach ($requirement in @('Extract-StaticIndicators.ps1','200 KB','tres capas','no ejecutes','no expongas indicadores internos')) {
        if ($staticAnalysisPolicy.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "static_analysis_policy:$requirement" }
    }
}
if (Test-Path -LiteralPath $committeeSkillPath -PathType Leaf) {
    $committeePolicy = [IO.File]::ReadAllText($committeeSkillPath)
    foreach ($requirement in @('conserva desacuerdos','go/no-go','no afirmes que se consultaron personas','no autoriza ni ejecuta acciones')) {
        if ($committeePolicy.IndexOf($requirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "committee_policy:$requirement" }
    }
}
foreach ($agentName in @('agente-ciberseguridad-loto.agent.md','blue-team.agent.md')) {
    $agentText = [IO.File]::ReadAllText((Join-Path $agentsPath $agentName))
    foreach ($skillName in @('soc-incident-triage','safe-threat-deobfuscation','soc-specialist-committee')) {
        if ($agentText.IndexOf($skillName,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "soc_agent_reference:${agentName}:$skillName" }
    }
    if ($agentName -eq 'agente-ciberseguridad-loto.agent.md') {
        $workflowStart = $agentText.IndexOf('completo con contenido sospechoso',[StringComparison]::OrdinalIgnoreCase)
        $staticStep = if ($workflowStart -ge 0) { $agentText.IndexOf('safe-threat-deobfuscation',$workflowStart,[StringComparison]::OrdinalIgnoreCase) } else { -1 }
        $triageStep = if ($staticStep -ge 0) { $agentText.IndexOf('soc-incident-triage',$staticStep + 1,[StringComparison]::OrdinalIgnoreCase) } else { -1 }
        $committeeStep = if ($triageStep -ge 0) { $agentText.IndexOf('soc-specialist-committee',$triageStep + 1,[StringComparison]::OrdinalIgnoreCase) } else { -1 }
        if ($staticStep -lt 0 -or $triageStep -lt 0 -or $committeeStep -lt 0 -or $staticStep -ge $triageStep -or $triageStep -ge $committeeStep) { Add-Error "soc_workflow_order:$agentName" }
    }
}
$dfirText = [IO.File]::ReadAllText((Join-Path $agentsPath 'dfir.agent.md'))
if ($dfirText.IndexOf('safe-threat-deobfuscation',[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error 'soc_agent_reference:dfir.agent.md:safe-threat-deobfuscation' }
$observations.Add('soc_triage:static-extraction-score-committee')

$markdownLink = [regex]'\[[^\]]*\]\(([^)]+)\)'
$absoluteWindows = [regex]'(?i)(?<![A-Za-z0-9])[A-Z]:\\(?:[A-Za-z0-9._-]+\\)+'
$dependencyUrl = [regex]'(?i)https?://[^\s)\]`"'']+'
$secret = [regex]'(?i)(?:api[_-]?key|client[_-]?secret|password|passwd|access[_-]?token)\s*[:=]\s*["''][^"''\s]{8,}["'']|-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----'
$incomplete = [regex]'\b(?:TODO|TBD|FIXME|CHANGEME|REPLACE_ME)\b|<([A-Z][A-Z0-9_-]{2,})>'
$pythonImport = [regex]'(?m)^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import|import\s+([A-Za-z_][\w.]*))'
$nodeRequirement = [regex]'(?i)(?:\brequire\s*\(|\bfrom\s+["''](?:@|[A-Za-z])|\bimport\s+["''](?:@|[A-Za-z])|node_modules|npm\s+(?:install|ci)|package\.json)'

$files = @(Get-SafeTreeItem -Root $rootPath -ExcludeRootNames @('.git', '.loto-local') | Where-Object { -not $_.PSIsContainer })
foreach ($file in $files) {
    $relative = Rel $file.FullName
    if ($file.Extension -notin @('.md','.json','.ps1','.py','.mjs','.js')) { continue }
    # The generated Cline tree is validated byte-for-byte against .github separately.
    if ($relative -match '^\.clinerules/(?:agents|skills)/') { continue }
    $text = [IO.File]::ReadAllText($file.FullName)
    $isSkillContent = $relative -match '^\.github/skills/'
    $isTestFixture = $relative -like 'tests/*' -or $relative -match '^scripts/test_[^/]+\.py$'
    if (-not $isSkillContent -and -not $isTestFixture -and $secret.IsMatch($text)) { Add-Error "possible_secret:$relative" }
    $derivedDocumentIndex = $false
    if (-not $isSkillContent -and $relative -ne 'scripts/Test-Package.ps1' -and -not $derivedDocumentIndex) {
        # tasks.json contains escaped repository-relative command paths, not host paths.
        if ($relative -ne '.vscode/tasks.json' -and -not $isTestFixture) {
            foreach ($match in $absoluteWindows.Matches($text)) { Add-Error "absolute_path:$($relative):$($match.Value)" }
        }
        if ($file.Extension -in @('.ps1','.py','.js','.mjs') -and $relative -notin @('scripts/New-ControlTemplates.ps1')) {
            foreach ($match in $dependencyUrl.Matches($text)) {
                $fixtureUrl = $isTestFixture
                $templateUrl = $relative -eq 'scripts/loto_assessment_core.py' -and $match.Value -eq 'https://{target}/health'
                $taskSchema = $relative -in @('scripts/loto_feed_update.py', 'scripts/test_loto_offline_intelligence.py') -and
                    $match.Value -eq 'http://schemas.microsoft.com/windows/2004/02/mit/task'
                $documentedReference = $relative -eq 'src/loto/cvss4.py' -and $match.Value -eq 'https://www.first.org/cvss/v4-0/specification-document'
                $svgNamespace = $match.Value -in @('http://www.w3.org/2000/svg','http://graphml.graphdrawing.org/xmlns','http://graphml.graphdrawing.org/xmlns/1.0','http://www.w3.org/1999/xhtml')
                $integrationTemplate = $relative -eq 'src/loto/integrations.py' -and $match.Value -eq 'https://{clean_dest}'
                $nvdReference = $relative -eq 'src/loto/rules.py' -and $match.Value -eq 'https://nvd.nist.gov/vuln/detail/{cve}'
                $repositoryReference = $match.Value -in @('https://github.com/LetusAbaasy/Agente-Ciberseguridad-Loto','https://json.schemastore.org/sarif-2.1.0.json')
                $vexReference = $match.Value -in @('https://openvex.dev','https://openvex.dev/ns/v0.2.0','https://loto.local') -or $match.Value.StartsWith('https://loto.local/vex/')
                if ($fixtureUrl -or $templateUrl -or $taskSchema -or $documentedReference -or $svgNamespace -or $integrationTemplate -or $nvdReference -or $repositoryReference -or $vexReference) { continue }
                Add-Error "dependency_url:$($relative):$($match.Value)"
            }
        }
    }

    if ($file.Extension -eq '.json') {
        try { $null = $text | ConvertFrom-Json } catch { Add-Error "invalid_json:$($relative):$($_.Exception.Message)" }
    }
    if ($file.Name -like '*.agent.md' -and $text -notmatch '(?s)^---\s*\r?\nname:\s*.+?\r?\n(?:\s*\r?\n)?description:\s*.+?\r?\n---') { Add-Error "invalid_agent_frontmatter:$relative" }
    if ($file.Extension -eq '.md') {
        foreach ($match in $markdownLink.Matches($text)) {
            $target = [string]$match.Groups[1].Value
            $target = $target.Split('#')[0]
            if (-not $target -or $target -match '^[a-z]+:' -or $target -match '[{}\[\]]' -or $target -match '_N_' -or $target.IndexOfAny([char[]]('*?"<>|')) -ge 0) { continue }
            $resolved = [IO.Path]::GetFullPath((Join-Path $file.DirectoryName $target))
            if (-not $resolved.StartsWith($rootPath + '\', [StringComparison]::OrdinalIgnoreCase)) { Add-Error "external_link:$($relative):$target" }
            elseif (-not (Test-Path -LiteralPath $resolved)) { Add-Error "broken_link:$($relative):$target" }
        }
    }
    if (-not $isSkillContent -and $file.Extension -eq '.py') {
        foreach ($match in $pythonImport.Matches($text)) {
            $module = if ($match.Groups[1].Success) { $match.Groups[1].Value } else { $match.Groups[2].Value }
            $top = $module.Split('.')[0]
            if ($standardModules -notcontains $top -and $optionalPythonModules -notcontains $top -and $localPythonModules -notcontains $top) { Add-Error "nonstandard_python_import:$($relative):$module" }
        }
    }
    if (-not $isSkillContent -and $relative -ne 'scripts/Test-Package.ps1' -and -not $derivedDocumentIndex -and ($file.Extension -in @('.js','.mjs') -or $nodeRequirement.IsMatch($text))) { Add-Error "node_requirement:$relative" }
    foreach ($match in $(if ($derivedDocumentIndex -or $isSkillContent) { @() } else { $incomplete.Matches($text) })) {
        if ($relative -match '^\.github/skills/.+/SKILL\.md$') { Add-Warning "intentional_template_marker:$($relative):$($match.Value)" }
        elseif ($relative -in @('scripts/Test-Package.ps1','scripts/Test-Rule.ps1')) { continue }
        else { Add-Error "incomplete_marker:$($relative):$($match.Value)" }
    }
}

$documentKnowledgePath = Join-Path $skillsPath 'document-knowledge\knowledge'
$controlsPath = Join-Path $documentKnowledgePath 'operational-controls.json'
if (Test-Path -LiteralPath $controlsPath -PathType Leaf) {
    try {
        $controls = Get-Content -LiteralPath $controlsPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -eq $controls.records -or [int]$controls.record_count -ne @($controls.records).Count -or @($controls.records).Count -eq 0) { Add-Error 'operational_controls_count' }
        if ([string]$controls.classification -ne 'Pública') { Add-Error 'operational_controls_classification_not_public' }
    } catch { Add-Error "operational_controls_invalid:$($_.Exception.Message)" }
}

$licenseText = [IO.File]::ReadAllText((Join-Path $rootPath 'LICENSE'))
if ($licenseText -notmatch 'Apache License\s+Version 2\.0') { Add-Error 'license_not_apache_2' }
$noticeText = [regex]::Replace([IO.File]::ReadAllText((Join-Path $rootPath 'NOTICE')), '\s+', ' ')
foreach ($requiredNotice in @('Sergio Martinez','@LetusAbaasy','github.com/LetusAbaasy/Agente-Ciberseguridad-Loto','removed third-party document collection')) {
    if ($noticeText.IndexOf($requiredNotice,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "notice_attribution:$requiredNotice" }
}
$citationText = [IO.File]::ReadAllText((Join-Path $rootPath 'CITATION.cff'))
foreach ($citationRequirement in @('cff-version: 1.2.0','title: "Agente de Ciberseguridad Loto"','family-names: Martinez','given-names: Sergio','@LetusAbaasy','license: Apache-2.0','repository-code:')) {
    if ($citationText.IndexOf($citationRequirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "citation_metadata:$citationRequirement" }
}
$workflowText = [IO.File]::ReadAllText((Join-Path $rootPath '.github\workflows\validate.yml'))
foreach ($workflowRequirement in @('runs-on: windows-latest','uses: actions/checkout@v4','shell: powershell','run: .\scripts\Test-Package.ps1','run: .\scripts\Test-Assessment.ps1 -Path assessment.json','run: .\scripts\Update-Manifest.ps1 -Mode Verify')) {
    if ($workflowText.IndexOf($workflowRequirement,[StringComparison]::OrdinalIgnoreCase) -lt 0) { Add-Error "workflow_validation:$workflowRequirement" }
}
$assessmentPath = Join-Path $rootPath 'assessment.json'
if (Test-Path -LiteralPath $assessmentPath -PathType Leaf) {
    try {
        $assessment = Get-Content -LiteralPath $assessmentPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]$assessment.classification -ne 'Pública') { Add-Error 'assessment_classification_not_public' }
    } catch { Add-Error "assessment_invalid:$($_.Exception.Message)" }
}

foreach ($validatorName in @('Test-Docx.ps1','Test-Governance.ps1','Test-ExecutionCoordination.ps1','Test-LotoWorkspace.ps1','Test-LotoVagrantLab.ps1','Test-LotoLabInventory.ps1','Test-LotoVagrantGuestIPv4.ps1','Test-LotoLabPrerequisiteFlow.ps1','Test-PdfExport.ps1','Test-Visualization.ps1','Test-SocTriage.ps1','Test-DocumentKnowledge.ps1','Test-SecurityAssessment.ps1','Test-SecurityAssessmentComparison.ps1','Test-DfirTools.ps1','Test-Manifest.ps1','Test-EvidenceBackup.ps1','Test-LotoClineSync.ps1')) {
    $validatorPath = Join-Path $rootPath ('scripts\' + $validatorName)
    if (Test-Path -LiteralPath $validatorPath -PathType Leaf) {
        $validatorOutput = & $validatorPath -Root $rootPath 2>&1
        try {
            $validatorResult = ($validatorOutput -join "`n") | ConvertFrom-Json
            if ($validatorResult.status -ne 'validated') { Add-Error ($validatorName + ':' + ($validatorOutput -join ' ')) }
            else { $observations.Add($validatorName + ':validated') }
        } catch { Add-Error ($validatorName + ':invalid_output:' + ($validatorOutput -join ' ')) }
    }
}

if (-not $SkipManifest) {
    $manifestScript = Join-Path $rootPath 'scripts\Update-Manifest.ps1'
    if (Test-Path $manifestScript) {
        $manifestOutput = & $manifestScript -Mode Verify -Root $rootPath 2>&1
        try {
            $manifestResult = ($manifestOutput -join "`n") | ConvertFrom-Json
            if ($manifestResult.status -ne 'verified') { Add-Error ('manifest:' + ($manifestOutput -join ' ')) }
            else {
                $manifestPayload = Get-Content -LiteralPath (Join-Path $rootPath 'MANIFEST.sha256.json') -Raw -Encoding UTF8 | ConvertFrom-Json
                if ([string]$manifestPayload.classification -ne 'Pública') { Add-Error 'manifest_classification_not_public' }
                if ($manifestPayload.human_review_required_before_distribution -ne $true) { Add-Error 'manifest_human_review_not_required' }
                $observations.Add('manifest_verified')
            }
        } catch { Add-Error ('manifest_output:' + ($manifestOutput -join ' ')) }
    }
}

$result = [ordered]@{
    status = if ($errors.Count -eq 0) { 'validated' } else { 'failed' }
    root = $rootPath
    checks = [ordered]@{ agents = $agents.Count; skills = $skills.Count; files = $files.Count; powershell_files = @($files | Where-Object Extension -eq '.ps1').Count; python_files = @($files | Where-Object Extension -eq '.py').Count; node_files = @($files | Where-Object { $_.Extension -in @('.js','.mjs') }).Count }
    errors = @($errors)
    warnings = @($warnings | Sort-Object -Unique)
    observations = @($observations)
    human_review_required = $true
}
$result | ConvertTo-Json -Depth 7
if ($errors.Count -gt 0) { exit 1 }
