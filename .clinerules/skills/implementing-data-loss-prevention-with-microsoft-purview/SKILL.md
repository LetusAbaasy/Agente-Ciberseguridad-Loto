---
name: implementing-data-loss-prevention-with-microsoft-purview
description: 'Implements DLP policies using Microsoft Purview PowerShell cmdlets and
  the Graph API to protect data across Exchange Online, SharePoint, OneDrive, Teams,
  endpoints, and Power BI, including sensitivity labels, custom sensitive information
  types with regex, endpoint DLP rules, and Activity Explorer monitoring. Use when
  stopping PII/PHI/PCI exfiltration, configuring sensitivity labels, or investigating
  DLP incidents for policy tuning.

  '
domain: cybersecurity
subdomain: data-protection
tags:
- DLP
- Microsoft-Purview
- sensitivity-labels
- endpoint-DLP
- data-classification
- compliance
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
- GV.PO-01
mitre_attack:
- T1486
- T1530
- T1537
- T1048
- T1573
---
# Implementación de prevención de pérdida de datos con Microsoft Purview

## Cuándo usarlo

- Deploying políticas de DLP un prevento datos confidenciales (PII, PHI, PCI, intellectual property) desde leaving el organization mediante correo electrónico, nube storage, chat, o endpoint archivo operations
- Configuring sensitivity labels con encryption, contenido marking, y auto-labeling un classify documentoos y correos electrónicos mediante confidentiality nivel
- Creating personalizado información confidencial types con regex patterns un detect organization-espec?fico datos formats (employee IDs, project codes, interno account numbers)
- Deploying endpoint DLP un control copy-to-USB, print, upload-to-nube, y copy-to-clipboard acciones para labeled o sensitive contenido en managed dispositivos
- Investigating DLP incidents mediante actividad Explorer un analizar política match eventoos, usuario actividad patterns, y falso positive rates para política tuning

**No usar** sin appropriate Microsoft 365 E5, E5 Compliance, o E5 información Protection licensing. Do not implementar políticas de DLP directly un production aplicación mode sin un simulation period. Do not configurar endpoint DLP sin coordinating con el endpoint administración team responsible para dispositivo onboarding.

## Requisitos previos

- Microsoft 365 E5 o E5 Compliance / E5 información Protection add-on license assigned un target usuarios
- global Administrator, Compliance Administrator, o Compliance datos Administrator role en el Microsoft Purview portal
- Exchange Online PowerShell module (ExchangeOnlineManagement v3.x) y seguridad & Compliance PowerShell para política automation
- dispositivos onboarded un Microsoft Purview endpoint DLP mediante Microsoft Intune o Configuration Manager (Windows 10/11 21H2+, macOS 12+)
- datos classification scan completed o contenido explorer populated un understand existente datos confidenciales distribution
- Stakeholder agreement en sensitivity label taxonomy (classification niveles, encryption requirements, scope)

## Flujo de trabajo

### Paso 1: Design el Sensitivity Label Taxonomy

Definir el classification hierarchy que maps un organizational datos handling requirements:

- **Establish label tiers**: Crear un label hierarchy reflecting datos sensitivity niveles. Un est?ndar enterprise taxonomy includes:
  ```
  Public           -> No protection, external sharing allowed
  General          -> No encryption, internal watermark "GENERAL"
  Confidential     -> Encryption (all employees), header/footer marking
    ├─ Confidential - All Employees
    ├─ Confidential - Finance
    └─ Confidential - HR
  Highly Confidential -> Encryption (specific users/groups), watermark, no forwarding
    ├─ Highly Confidential - Project X
    └─ Highly Confidential - Board Only
  ```
- **Definir protection configuración por label**: Para cada label, configurar encryption scope (todos employees, específico groups, o personalizado permissions), contenido marking (headers, footers, watermarks), y auto-labeling conditions:
  ```powershell
  # Connect to Security & Compliance PowerShell
  Connect-IPPSSession -UserPrincipalName admin@contoso.com

  # Create parent label
  New-Label -DisplayName "Confidential" `
    -Name "Confidential" `
    -Tooltip "Business data that could cause damage if disclosed to unauthorized parties" `
    -Comment "Apply to internal business documents, financial reports, and customer data"

  # Create sub-label with encryption
  New-Label -DisplayName "Confidential - Finance" `
    -Name "Confidential-Finance" `
    -ParentId (Get-Label -Identity "Confidential").Guid `
    -Tooltip "Financial data restricted to Finance department" `
    -EncryptionEnabled $true `
    -EncryptionProtectionType "Template" `
    -EncryptionRightsDefinitions "finance-group@contoso.com:VIEW,VIEWRIGHTSDATA,DOCEDIT,EDIT,PRINT,EXTRACT,OBJMODEL" `
    -ContentType "File, Email"
  ```
- **Configurar contenido marking**: Apply visual indicators que persist con el documento:
  ```powershell
  Set-Label -Identity "Confidential-Finance" `
    -HeaderEnabled $true `
    -HeaderText "CONFIDENTIAL - FINANCE" `
    -HeaderFontSize 10 `
    -HeaderFontColor "#FF0000" `
    -HeaderAlignment "Center" `
    -FooterEnabled $true `
    -FooterText "This document contains confidential financial information" `
    -WatermarkEnabled $true `
    -WatermarkText "CONFIDENTIAL" `
    -WatermarkFontSize 36
  ```
- **Publish labels via label política**: Labels debe ser published un usuarios mediante un label política que defines que usuarios see el labels y whether un predeterminado label o mandatory labeling es enforced:
  ```powershell
  New-LabelPolicy -Name "Corporate Label Policy" `
    -Labels "Public","General","Confidential","Confidential-Finance",
            "Confidential-HR","HighlyConfidential","HighlyConfidential-ProjectX" `
    -ExchangeLocation "All" `
    -ModernGroupLocation "All" `
    -Comment "Standard corporate sensitivity labels"

  # Require justification for label downgrade
  Set-LabelPolicy -Identity "Corporate Label Policy" `
    -AdvancedSettings @{RequireDowngradeJustification="True";
                        DefaultLabelId="General"}
  ```

### Paso 2: Crear DLP políticas con Sensitive información Tipos

Configurar políticas de DLP que detect y proteger sensitive contenido en Microsoft 365 cargas de trabajo:

- **Crear un política de DLP usando built-in información confidencial types**: Microsoft Purview includes 300+ built-in SITs para credit card numbers, Social seguridad numbers, passport numbers, y health records. Crear un política targeting financial datos:
  ```powershell
  # Create DLP policy scoped to Exchange, SharePoint, OneDrive
  New-DlpCompliancePolicy -Name "Financial Data Protection" `
    -ExchangeLocation "All" `
    -SharePointLocation "All" `
    -OneDriveLocation "All" `
    -TeamsLocation "All" `
    -Mode "TestWithNotifications" `
    -Comment "Protects credit card numbers, bank account numbers, and financial identifiers"

  # Create rule for high-volume credit card detection
  New-DlpComplianceRule -Name "Block Bulk Credit Card Sharing" `
    -Policy "Financial Data Protection" `
    -ContentContainsSensitiveInformation @{
      Name = "Credit Card Number";
      MinCount = 5;
      MinConfidence = 85
    } `
    -BlockAccess $true `
    -BlockAccessScope "All" `
    -NotifyUser "SiteAdmin","LastModifier" `
    -NotifyUserType "NotSet" `
    -GenerateIncidentReport "SiteAdmin" `
    -IncidentReportContent "All" `
    -ReportSeverityLevel "High"

  # Create rule for low-volume with user override
  New-DlpComplianceRule -Name "Warn on Credit Card Sharing" `
    -Policy "Financial Data Protection" `
    -ContentContainsSensitiveInformation @{
      Name = "Credit Card Number";
      MinCount = 1;
      MaxCount = 4;
      MinConfidence = 75
    } `
    -NotifyUser "LastModifier" `
    -NotifyUserType "NotSet" `
    -GenerateAlert "Low" `
    -NotifyOverride "WithJustification"
  ```
- **Crear personalizado información confidencial types con regex**: Definir organization-espec?fico patterns para datos que built-in SITs do not cover:
  ```powershell
  # Create custom SIT for employee ID format (EMP-XXXXXX)
  $rulePackXml = @"
  <RulePackage xmlns="http://schemas.microsoft.com/office/2011/mce">
    <RulePack id="$(New-Guid)">
      <Version major="1" minor="0" build="0" revision="0"/>
      <Publisher id="$(New-Guid)"/>
    </RulePack>
    <Rules>
      <Entity id="$(New-Guid)" patternsProximity="300"
              recommendedConfidence="85">
        <Pattern confidenceLevel="85">
          <IdMatch idRef="EmployeeId_Regex"/>
        </Pattern>
        <Pattern confidenceLevel="95">
          <IdMatch idRef="EmployeeId_Regex"/>
          <Match idRef="EmployeeId_Keyword"/>
        </Pattern>
      </Entity>
      <Regex id="EmployeeId_Regex">EMP-[0-9]{6}</Regex>
      <Keyword id="EmployeeId_Keyword">
        <Group matchStyle="word">
          <Term>employee</Term>
          <Term>employee id</Term>
          <Term>emp id</Term>
          <Term>staff number</Term>
        </Group>
      </Keyword>
      <LocalizedStrings>
        <Resource idRef="EmployeeId_Regex">
          <Name default="true" langcode="en-us">Contoso Employee ID</Name>
          <Description default="true" langcode="en-us">
            Detects Contoso employee IDs in format EMP-XXXXXX
          </Description>
        </Resource>
      </LocalizedStrings>
    </Rules>
  </RulePackage>
  "@

  # Save and import the rule package
  $rulePackXml | Out-File -FilePath "EmployeeID_SIT.xml" -Encoding utf8
  New-DlpSensitiveInformationTypeRulePackage -FileData (
    [System.IO.File]::ReadAllBytes("EmployeeID_SIT.xml")
  )
  ```
- **usar sensitivity labels as DLP conditions**: Crear políticas que apply different restrictions basado en el label applied un el contenido:
  ```powershell
  New-DlpCompliancePolicy -Name "Highly Confidential Sharing Control" `
    -ExchangeLocation "All" `
    -SharePointLocation "All" `
    -OneDriveLocation "All" `
    -Mode "Enable"

  New-DlpComplianceRule -Name "Block External Sharing of HC Content" `
    -Policy "Highly Confidential Sharing Control" `
    -ContentContainsSensitiveInformation $null `
    -ContentPropertyContainsWords "MSIP_Label_$(
      (Get-Label -Identity 'HighlyConfidential').Guid
    )_Enabled=True" `
    -BlockAccess $true `
    -BlockAccessScope "NotInOrganization" `
    -NotifyUser "LastModifier" `
    -GenerateIncidentReport "SiteAdmin" `
    -ReportSeverityLevel "High"
  ```

### Paso 3: Implementar Endpoint DLP reglas

Extend DLP protection un managed Windows y macOS endpoints un control archivo operations:

- **Verificar dispositivo onboarding**: Confirm dispositivos son onboarded un Microsoft Purview endpoint DLP mediante Microsoft Intune o el local onboarding script:
  ```powershell
  # Check onboarding status via Intune Graph API
  # GET https://graph.microsoft.com/beta/deviceManagement/managedDevices
  # Filter for complianceState and dlpOnboardingStatus

  # Local verification on Windows endpoint
  # Check registry key:
  # HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status
  # OnboardingState should be 1
  ```
- **Configurar endpoint DLP configuración**: Definir global configuración que control que aplicaciones y archivo types endpoint DLP monitors:
  ```powershell
  # Configure unallowed apps (browsers, cloud sync clients)
  Set-PolicyConfig -EndpointDlpGlobalSettings `
    -UnallowedApps @(
      @{Name="Chrome"; Executable="chrome.exe"},
      @{Name="Firefox"; Executable="firefox.exe"},
      @{Name="PersonalDropbox"; Executable="Dropbox.exe"}
    )

  # Configure unallowed Bluetooth apps
  Set-PolicyConfig -EndpointDlpGlobalSettings `
    -UnallowedBluetoothApps @(
      @{Name="BluetoothFileTransfer"; Executable="fsquirt.exe"}
    )

  # Configure network share groups
  Set-PolicyConfig -EndpointDlpGlobalSettings `
    -NetworkShareGroups @(
      @{
        Name = "Authorized Shares";
        NetworkPaths = @("\\server01\approved$", "\\server02\secure$")
      }
    )

  # Configure sensitive service domains (allowed cloud destinations)
  Set-PolicyConfig -EndpointDlpGlobalSettings `
    -SensitiveServiceDomains @(
      @{
        Name = "Approved Cloud Storage";
        Domains = @("sharepoint.com", "onedrive.com")
        MatchType = "Allow"
      },
      @{
        Name = "Blocked Cloud Storage";
        Domains = @("dropbox.com", "box.com", "drive.google.com")
        MatchType = "Block"
      }
    )
  ```
- **Crear endpoint-espec?fico DLP reglas**: Definir reglas que control copy-to-USB, print, upload, y clipboard operations para sensitive contenido:
  ```powershell
  # Add endpoint location to existing policy
  Set-DlpCompliancePolicy -Identity "Financial Data Protection" `
    -EndpointDlpLocation "All"

  # Create endpoint-specific rule
  New-DlpComplianceRule -Name "Block USB Copy of Financial Data" `
    -Policy "Financial Data Protection" `
    -ContentContainsSensitiveInformation @{
      Name = "Credit Card Number";
      MinCount = 1;
      MinConfidence = 85
    } `
    -EndpointDlpRestrictions @(
      @{Setting="CopyToRemovableMedia"; Value="Block"},
      @{Setting="CopyToNetworkShare"; Value="Audit"},
      @{Setting="CopyToClipboard"; Value="Block"},
      @{Setting="Print"; Value="Warn"},
      @{Setting="UploadToCloudService"; Value="Block"},
      @{Setting="UnallowedBluetoothApp"; Value="Block"}
    ) `
    -NotifyUser "LastModifier" `
    -GenerateIncidentReport "SiteAdmin"
  ```
- **Configurar printer groups y USB dispositivo exceptions**: Permitir específico printers y approved USB dispositivos while blocking unauthorized removable media:
  ```powershell
  # Define authorized USB devices by vendor/product ID
  Set-PolicyConfig -EndpointDlpGlobalSettings `
    -RemovableMediaGroups @(
      @{
        Name = "Approved Encrypted USBs";
        Devices = @(
          @{VendorId="0781"; ProductId="5583"; SerialNumber="*"}  # SanDisk Extreme
        )
      }
    )

  # Define authorized printers
  Set-PolicyConfig -EndpointDlpGlobalSettings `
    -PrinterGroups @(
      @{
        Name = "Corporate Printers";
        Printers = @(
          @{PrinterName="*Corporate*"; PrinterType="Corporate"},
          @{PrinterName="PDF Printer"; PrinterType="Print to PDF"}
        )
      }
    )
  ```

### Paso 4: Configurar Auto-Labeling políticas

Implementar servicio-side auto-labeling un automatically classify contenido at rest y en transit:

- **Crear auto-labeling política para correo electrónico**: Automatically label inbound y outbound correos electrónicos containing información confidencial:
  ```powershell
  New-AutoSensitivityLabelPolicy -Name "Auto-Label Financial Emails" `
    -ExchangeLocation "All" `
    -Mode "TestWithNotifications" `
    -Comment "Automatically labels emails containing financial data as Confidential-Finance"

  New-AutoSensitivityLabelRule -Name "Financial SIT Match" `
    -Policy "Auto-Label Financial Emails" `
    -SensitiveInformationType @{
      Name = "Credit Card Number";
      MinCount = 1;
      MinConfidence = 85
    },@{
      Name = "U.S. Bank Account Number";
      MinCount = 1;
      MinConfidence = 85
    } `
    -WorkloadDomain "Exchange" `
    -ApplySensitivityLabel "Confidential-Finance"
  ```
- **Crear auto-labeling política para SharePoint y OneDrive**: Label existente archivos at rest que match información confidencial patterns:
  ```powershell
  New-AutoSensitivityLabelPolicy -Name "Auto-Label SP Financial Docs" `
    -SharePointLocation "https://contoso.sharepoint.com/sites/finance" `
    -OneDriveLocation "All" `
    -Mode "TestWithNotifications"

  New-AutoSensitivityLabelRule -Name "Financial Docs SIT Match" `
    -Policy "Auto-Label SP Financial Docs" `
    -SensitiveInformationType @{
      Name = "Credit Card Number"; MinCount = 1; MinConfidence = 85
    } `
    -WorkloadDomain "SharePoint" `
    -ApplySensitivityLabel "Confidential-Finance"
  ```
- **Simulate antes de enforcing**: Always run auto-labeling en simulation mode primero. Revisar el simulation resultadoados en el Microsoft Purview portal under información Protection > Auto-labeling. El simulation shows estimated matches por ubicaci?n y sample contenido matches para validation. solo switch un aplicación mode después de confirming accuracy:
  ```powershell
  # Check simulation results
  Get-AutoSensitivityLabelPolicy -Identity "Auto-Label Financial Emails" |
    Select-Object Name, Mode, WhenCreated, DistributionStatus

  # Switch to enforcement after validation
  Set-AutoSensitivityLabelPolicy -Identity "Auto-Label Financial Emails" `
    -Mode "Enable"
  ```

### Paso 5: Supervisar con actividad Explorer y Manage DLP alertas

usar actividad Explorer y el DLP alertaas dashboard un supervisar política effectiveness y investigate incidents:

- **Acceder un actividad Explorer**: Navigate un Microsoft Purview portal > datos Classification > actividad Explorer. Filter mediante actividad type "DLPRuleMatch" un see todos política de DLP matches. Key columns incluir:
  - actividad timestamp y usuario principal name
  - Sensitive información type matched y confidence nivel
  - política y regla name que triggered
  - acción taken (Audit, bloquear, Warn con Override)
  - Location (Exchange, SharePoint, OneDrive, Endpoint)
  - archivo name y site URL
- **analizar falso positive rates**: Export actividad Explorer datos filtered mediante "Override" acciones con justification text un identificar reglas que usuarios frequently override. Un alto override rate (>20%) indicates el regla may ser too aggressive o matching non-sensitive contenido:
  ```
  Activity Explorer filter:
    Activity type = DLPRuleMatch
    Action = Override
    Date range = Last 30 days
    Policy name = Financial Data Protection

  Export to CSV for analysis of override justifications and
  affected file types to refine SIT confidence thresholds.
  ```
- **Configurar DLP alertaas**: Configurar alerta políticas en Microsoft Purview > datos Loss Preventoion > alertas un receive notifications para alto-severity matches:
  ```powershell
  # DLP alerts are configured within the DLP rule itself
  # Adjust alert volume thresholds on high-traffic rules
  Set-DlpComplianceRule -Identity "Block Bulk Credit Card Sharing" `
    -GenerateAlert "High" `
    -AlertProperties @{
      AggregationType = "SimpleAggregation";
      Threshold = 1;
      TimeWindow = "00:05:00"
    }
  ```
- **Consultar DLP eventoos via Microsoft Graph API**: Programmatically retrieve DLP alertaas y política match details para integration con SIEM o personalizado dashboards:
  ```python
  import requests

  # Authenticate with Microsoft Graph (client credentials flow)
  token_url = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
  token_response = requests.post(token_url, data={
      "client_id": client_id,
      "client_secret": client_secret,
      "scope": "https://graph.microsoft.com/.default",
      "grant_type": "client_credentials"
  })
  access_token = token_response.json()["access_token"]

  headers = {"Authorization": f"Bearer {access_token}"}

  # Retrieve DLP alerts
  alerts_url = "https://graph.microsoft.com/v1.0/security/alerts_v2"
  params = {
      "$filter": "serviceSource eq 'microsoftDataLossPrevention'",
      "$top": 50,
      "$orderby": "createdDateTime desc"
  }
  response = requests.get(alerts_url, headers=headers, params=params)
  alerts = response.json().get("value", [])

  for alert in alerts:
      print(f"Alert: {alert['title']}")
      print(f"  Severity: {alert['severity']}")
      print(f"  Status: {alert['status']}")
      print(f"  Created: {alert['createdDateTime']}")
      print(f"  User: {alert.get('userStates', [{}])[0].get('userPrincipalName', 'N/A')}")
  ```
- **Retrieve política de DLP match details para compliance informeing**: usar el unified audit log un extract granular DLP match datos incluidos el matched contenido, SIT type, y confidence nivel:
  ```powershell
  # Search unified audit log for DLP policy matches
  Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) `
    -EndDate (Get-Date) `
    -RecordType "DLP" `
    -ResultSize 1000 |
    Select-Object CreationDate, UserIds, Operations,
      @{N='PolicyName';E={($_.AuditData | ConvertFrom-Json).PolicyDetails.PolicyName}},
      @{N='RuleName';E={($_.AuditData | ConvertFrom-Json).PolicyDetails.Rules.RuleName}},
      @{N='SITMatched';E={($_.AuditData | ConvertFrom-Json).SensitiveInfoDetections.SensitiveType}} |
    Export-Csv -Path "DLP_Audit_Report.csv" -NoTypeInformation
  ```

## Conceptos clave

| Term | Definition |
|------|------------|
| **Sensitivity Label** | Un classification tag applied un documentoos y correos electrónicos que puede enforce encryption, contenido marking (headers/footers/watermarks), y access restrictions. Labels persist con el contenido y travel con archivos cuando shared externally. |
| **Sensitive información Tipo (SIT)** | Un pattern-based classifier que detects específico datos patterns (credit card numbers, SSNs, personalizado regex) en contenido. Cada SIT has un confidence nivel (bajo/medio/alto) determined mediante primary pattern match plus corroborating evidence (keywords, proximity). |
| **DLP política** | Un set de reglas que detect información confidencial en Microsoft 365 ubicaciones (Exchange, SharePoint, OneDrive, Teams, Endpoints) y apply protective acciones (audit, warn con override, bloquear) basado en el sensitivity de matched contenido y el sharing context. |
| **Endpoint DLP** | Extension de DLP protection un managed Windows y macOS dispositivos que monitors y controls archivo operations incluidos copy-to-USB, print, upload-to-nube, copy-to-clipboard, y access mediante unalbajoed aplicaciones para archivos containing información confidencial. |
| **actividad Explorer** | Un supervisión dashboard en Microsoft Purview que displays un historical view (up un 30 days) de labeled contenido actividades, política de DLP matches, y usuario interacciones con classified datos en todos monitored ubicaciones. |
| **Auto-Labeling** | Service-side automatic classification que applies sensitivity labels un documentoos y correos electrónicos matching specified SIT patterns sin requiring usuario interacci?n. Runs en simulation mode primero un preview matches antes de aplicaci?n. |
| **contenido Marking** | Visual indicators (headers, footers, watermarks) applied mediante sensitivity labels un documentoos y correos electr?nicos. Markings persist en el archivo y son visible cuando printed o shared, serving as un visual classification reminder. |
| **DLP alerta** | Un notification generated cuando un DLP regla match meets el configured severity threshold. alertas appear en el Microsoft Purview DLP alertaas dashboard y puede ser routed un Microsoft Sentinel o otro SIEM platforms. |

## Herramientas y sistemas

- **Microsoft Purview Compliance Portal**: Web-based administration interface para creating y managing sensitivity labels, políticas de DLP, auto-labeling reglas, y reviewing actividad Explorer datos y DLP alertaas.
- **seguridad & Compliance PowerShell**: PowerShell module (Connect-IPPSSession) providing cmdlets para programmatic administración de labels (New-Label, Set-Label), label políticas (New-LabelPolicy), políticas de DLP (New-DlpCompliancePolicy, New-DlpComplianceRule), y información confidencial types.
- **Microsoft Graph seguridad API**: REST API providing programmatic access un DLP alertaas (seguridad/alertaas_v2), datos classification insights, y protection scope evaluation para integrating Purview DLP con personalizado aplicaciones y SIEM platforms.
- **Microsoft Intune**: Endpoint administración platform utilizado un onboard Windows y macOS dispositivos un endpoint DLP, implementar configuración proarchivos, y manage dispositivo compliance states.
- **Microsoft Sentinel**: Cloud-native SIEM que ingests DLP alertaas y audit logs desde Microsoft Purview via el Microsoft 365 Defender datos connector para correlation con otro seguridad eventoos y automated incident response.
- **Unified Audit Log**: Microsoft 365 audit servicio recording todos política de DLP match eventoos (RecordTipo "DLP") con detailed match metadata para compliance informeing y forensic investigation.

## Escenarios comunes

### Escenario: Protecting Financial datos Across un Multinational Organization

**Contexto**: Un financial servicios company con 15,000 usuarios en 12 countries needs un prevento credit card numbers, bank account details, y financial statements desde being shared externally mediante correo electrónico, Teams, SharePoint, y endpoint archivo operations. El company debe comply con PCI-DSS y GDPR.

**Enfoque**:
1. Design un four-tier sensitivity label taxonomy: público, interno, Confidential (con sub-labels para Finance, Legal, HR), y Highly Confidential. Publish labels un todos usuarios con "interno" as el predeterminado label y mandatory labeling habilitado para correo electr?nico.
2. Crear un política de DLP "PCI-DSS Financial datos Protection" scoped un todos Exchange, SharePoint, OneDrive, Teams, y Endpoint ubicaciones. Configurar two reglas: un warning regla para 1-4 credit card numbers (notify usuario, albajo override con justification) y un blocking regla para 5+ credit card numbers (bloquear externo sharing, generate incident informe un compliance team).
3. Implementar endpoint DLP con reglas blocking copy-to-USB y upload-to-unapproved-nube para cualquier archivo containing credit card numbers o labeled "Confidential - Finance". Permitir printing con audit logging. Configurar approved USB dispositivo exceptions para encrypted corporate drives mediante vendor/product ID.
4. Crear auto-labeling políticas que scan existente SharePoint finance sites y OneDrive ubicaciones, automatically applying "Confidential - Finance" un documentoos matching credit card number o bank account number SITs con confidence nivel 85+.
5. Ejecutar todos políticas en simulation mode para 14 days. Revisar actividad Explorer para falso positive rates, override patterns, y unprotected sensitive contenido ubicaciones. Tune SIT confidence thresholds desde 75 un 85 en el credit card SIT después de identifying falso positives desde partial number sequences en meeting notes.
6. Cambiar un aplicación mode después de stakeholder sign-off. Configurar DLP alertaas con Microsoft Sentinel integration para real-time incident correlation. Schedule monthly actividad Explorer reviews un track política effectiveness metrics.

**Errores comunes**:
- Deploying políticas de DLP en aplicación mode sin simulation, causing mass blocking de legitimate business communications y usuario productivity disruption
- usando bajo confidence thresholds (65) para SITs, generating excessive falso positives que erode usuario trust y lead un política override fatigue
- Not configuring endpoint DLP exceptions para approved encrypted USB dispositivos, blocking legitimate datos transfers un authorized externo parties
- Forgetting un publish sensitivity labels via un label política después de creation, resultadoing en labels being invisible un end usuarios en Office aplicaciones
- Not coordinating auto-labeling deployment con documento library owners, leading un unexpected label changes en existente contenido que alter access permissions

### Escenario: Implementing personalizado DLP para Intellectual Property Protection

**Contexto**: Un pharmaceutical company needs un prevento research datos identified mediante interno project codes (format: RX-YYYY-NNNN) y compound identifiers desde being shared outside el research department. El datos appears en lab informes, research presentations, y correo electrónico communications.

**Enfoque**:
1. Crear un personalizado información confidencial type usando regex `RX-20[2-3][0-9]-[0-9]{4}` con corroborating keywords ("compound", "trial", "formulation", "assay", "efficacy") within 300-character proximity. Set primary pattern at 85% confidence y keyword-corroborated pattern at 95%.
2. Crear un second personalizado SIT para compound identifiers usando regex `CPD-[A-Z]{3}-[0-9]{5}` con keywords ("molecule", "synthesis", "pharmacokinetics") para altoer confidence matching.
3. Implementar un política de DLP scoped un el Research department's Exchange distribution list, SharePoint research site collection, y research team OneDrive accounts. Bloquear externo sharing, bloquear forwarding un non-research interno usuarios, y generate alertaas para el research compliance officer.
4. Configurar endpoint DLP un prevento copy-to-USB y screen capture de documentoos containing el personalizado SITs en research department laptops. Permitir printing solo un approved secure printers en el research facility.
5. Crear un sensitivity label "Highly Confidential - Research" con encryption restricting access un el Research seguridad group. Configurar auto-labeling un apply esta label un documentoos matching either personalizado SIT.
6. Supervisar actividad Explorer weekly para 30 days post-deployment. El compliance team identifies que el RX-YYYY-NNNN regex matches historical project codes en archived documentoos. Refine el regex un `RX-202[4-6]-[0-9]{4}` un target solo active project codes y reduce falso positives mediante 60%.

**Errores comunes**:
- usando positional regex anchors (^ y $) en personalizado SITs, que do not work as expected en Microsoft Purview regex evaluation y cause pattern match failures
- Setting MinCount too bajo (1) para el project code SIT sin keyword corroboration, matching isolated instances en general business correspondence que happen un folbajo el same format
- Not testing el personalizado SIT against un representative sample corpus antes de deploying el política de DLP, missing edge cases en el regex pattern
- Scoping el política too broadly (entire organization) instead de targeting el research department, causing alertaas en legitimate references un project codes en executive summaries

## Formato de salida

```
## DLP Policy Deployment Report

**Policy Name**: PCI-DSS Financial Data Protection
**Deployment Date**: 2026-03-19
**Current Mode**: Simulation (TestWithNotifications)
**Locations**: Exchange Online, SharePoint Online, OneDrive, Teams, Endpoints

---

### Simulation Results (14-Day Period)

**Total Policy Matches**: 4,287
**Unique Users Affected**: 892
**Unique Files/Messages**: 3,641

| Rule | Matches | Action | Override Rate |
|------|---------|--------|---------------|
| Block Bulk Credit Card Sharing (5+) | 47 | Block | N/A |
| Warn on Credit Card Sharing (1-4) | 4,240 | Warn | 12.3% |

### Sensitive Information Type Breakdown

| SIT | Matches | Avg Confidence | False Positive Est. |
|-----|---------|----------------|---------------------|
| Credit Card Number | 3,891 | 87% | 8.2% |
| U.S. Bank Account Number | 312 | 82% | 15.1% |
| ABA Routing Number | 84 | 79% | 22.6% |

### Recommendations

1. **Enable enforcement** for "Block Bulk Credit Card Sharing" rule -
   47 matches are all true positives involving bulk credit card data in
   spreadsheet attachments.

2. **Increase confidence threshold** for ABA Routing Number from 75 to 85 -
   22.6% false positive rate driven by 9-digit numbers in invoice references
   matching the routing number pattern.

3. **Add file type exception** for password-protected ZIP attachments that
   trigger false positives when the credit card SIT matches encrypted content
   metadata.

4. **Deploy endpoint DLP** in audit mode for 7 additional days before
   enabling block actions on USB copy and cloud upload.

---

### DLP Alert Summary (Last 7 Days)

| Severity | Count | Top Policy | Top User |
|----------|-------|------------|----------|
| High | 12 | Financial Data Protection | j.smith@contoso.com |
| Medium | 89 | IP Protection - Research | r.chen@contoso.com |
| Low | 234 | General PII Protection | (distributed) |

### Activity Explorer Insights

- Peak DLP match activity: Monday 09:00-11:00 UTC (weekly report distribution)
- Top matched location: Finance SharePoint site (62% of all matches)
- Most overridden rule: "Warn on Credit Card Sharing" (523 overrides, 12.3%)
- Override justification analysis: 78% "Business requirement", 15% "False positive",
  7% "Other"
```
