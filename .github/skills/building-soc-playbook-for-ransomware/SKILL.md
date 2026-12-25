---`r`n---
name: building-soc-playbook-for-ransomware
description: Crear un manual estructurado de respuesta del SOC para ataques de ransomware que
  cubra detecci?n, contenci?n, erradicaci?n y recuperaci?n con consultas SIEM
  espec?ficas, procedimientos de aislamiento y ?rboles de decisi?n. Usar cuando los
  equipos del SOC necesiten procedimientos formales alineados con NIST SP 800-61 y
  las t?cnicas de ransomware de MITRE ATT&CK.
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- ransomware
- incident-response
- playbook
- nist
- mitre-attack
- contenci?n
mitre_attack:
- T1486
- T1490
- T1489
- T1566
- T1059.001
mitre_f3:
  tactics:
  - initial-access
  - monetization
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1110
    name: Brute Force
    tactic: initial-access
    source: attack
  - id: F1018
    name: Convert un Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1047
    name: Transfer de funds
    tactic: monetization
    source: f3
d3fend_techniques:
- Platform Hardening
- Restaurar Object
- Restaurar Configuration
- Restaurar Software
- Software Actualizar
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
---`r`n# Construcci?n de un manual del SOC para ransomware

## Cu?ndo usarlo

Use este skill when:
- SOC equipos need un standardized ransomware respuesta playbook para Tier 1-3 analistas
- An organization lacks documented procedures para ransomware contenci?n y recuperaci?n
- Tabletop exercises reveal gaps en ransomware respuesta coordination
- Compliance requisitos (NIST CSF, ISO 27001) mandate documented incidente playbooks

**No usar** durante un activo ransomware incidente como el sole guide â€” have pre-built playbooks tested y rehearsed antes de incidentes occur.

## Requisitos previos

- SIEM plataforma (Splunk ES, Elastic Security, o Sentinel) con endpoint y red datos
- EDR solution (CrowdStrike, SentinelOne, o Microsoft Defender para Endpoint) con red isolation capability
- Backup infrastructure con tested recuperaci?n procedures y offline/immutable backups
- Communication plan con legal, executive leadership, y external IR retainer contacts
- MITRE ATT&CK knowledge para ransomware technique chains

## Flujo de trabajo

### Paso 1: Define Detection Triggers

Crear SIEM detecci?n rules para early ransomware indicators:

**Mass File Encryption Detection (Splunk):**
```spl
index=sysmon EventCode=11
| bin _time span=1m
| stats dc(TargetFilename) AS unique_files, values(TargetFilename) AS sample_files by Computer, Image, _time
| where unique_files > 100
| eval suspicious_extensions = if(match(mvjoin(sample_files, ","), "\.(encrypted|locked|crypt|enc|ransom)"), "YES", "NO")
| where suspicious_extensions="YES" OR unique_files > 500
| sort - unique_files
```

**Shadow Copy Deletion (T1490):**
```spl
index=wineventlog sourcetype="WinEventLog:Security" OR index=sysmon EventCode=1
(CommandLine="*vssadmin*delete*shadows*" OR CommandLine="*wmic*shadowcopy*delete*"
 OR CommandLine="*bcdedit*/set*recoveryenabled*no*" OR CommandLine="*wbadmin*delete*catalog*")
| table _time, Computer, User, ParentImage, Image, CommandLine
```

**Ransomware Note File Creation:**
```spl
index=sysmon EventCode=11
TargetFilename IN ("*README*.txt", "*DECRYPT*.txt", "*RANSOM*.txt", "*RECOVER*.html", "*HOW_TO*.txt")
| stats count by Computer, Image, TargetFilename
| where count > 5
```

**Elastic Security EQL variant:**
```eql
sequence by host.name with maxspan=2m
  [process where event.type == "start" and
    process.args : ("*vssadmin*", "*delete*", "*shadows*")]
  [file where event.type == "creation" and
    file.name : ("*README*DECRYPT*", "*RANSOM*", "*HOW_TO_RECOVER*")]
```

### Paso 2: Crear Triage Decision Tree

```
RANSOMWARE ALERT TRIAGE
â”‚
â”œâ”€â”€ Is encryption actively occurring?
â”‚   â”œâ”€â”€ YES â†’ IMMEDIATE: Isolate host from network (Step 3)
â”‚   â”‚         Do NOT power off (preserve memory for forensics)
â”‚   â””â”€â”€ NO â†’ Is this a pre-encryption indicator?
â”‚       â”œâ”€â”€ Shadow copy deletion â†’ HIGH PRIORITY: Isolate and investigate
â”‚       â”œâ”€â”€ Known ransomware hash â†’ HIGH PRIORITY: Block hash, scan enterprise
â”‚       â””â”€â”€ Suspicious process behavior â†’ MEDIUM: Investigate, prepare isolation
â”‚
â”œâ”€â”€ How many hosts affected?
â”‚   â”œâ”€â”€ Single host â†’ Contained incident, follow host isolation procedure
â”‚   â”œâ”€â”€ Multiple hosts (2-10) â†’ Escalate to Tier 2, begin enterprise-wide scan
â”‚   â””â”€â”€ Enterprise-wide (>10) â†’ Activate full IR team, engage external retainer
â”‚
â””â”€â”€ Is data exfiltration confirmed?
    â”œâ”€â”€ YES â†’ Double extortion scenario, engage legal for breach notification
    â””â”€â”€ NO/UNKNOWN â†’ Check for Cobalt Strike/C2 beacons, review outbound transfers
```

### Paso 3: Containment Procedures

**Network Isolation via EDR (CrowdStrike Falcon):**
```bash
# Isolate host using CrowdStrike Falcon API
curl -X POST "https://api.crowdstrike.com/devices/entities/devices-actions/v2?action_name=contain" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ids": ["device_id_here"]}'
```

**Network Isolation via Microsoft Defender para Endpoint:**
```powershell
# Isolate machine via MDE API
$headers = @{Authorization = "Bearer $token"}
$body = @{Comment = "Ransomware containment - IR-2024-0500"; IsolationType = "Full"} | ConvertTo-Json
Invoke-RestMethod -Uri "https://api.securitycenter.microsoft.com/api/machines/$machineId/isolate" `
    -Method Post -Headers $headers -Body $body -ContentType "application/json"
```

**Firewall Emergency Rules:**
```
# Palo Alto â€” Block SMB lateral spread
set rulebase security rules RansomwareContainment from Trust to Trust
set rulebase security rules RansomwareContainment application ms-ds-smb
set rulebase security rules RansomwareContainment action deny
set rulebase security rules RansomwareContainment disabled no
commit
```

**Active Directory Emergency Actions:**
```powershell
# Disable compromised account
Disable-ADAccount -Identity "compromised_user"

# Reset Kerberos TGT (if domain admin compromised)
# WARNING: This resets krbtgt and requires two resets 12+ hours apart
Reset-KrbtgtKeys -Server "DC-PRIMARY" -Force

# Block lateral movement by disabling remote services
Set-Service -Name "RemoteRegistry" -StartupType Disabled -Status Stopped
```

### Paso 4: Evidence Collection y Preservation

Recopilar forensic artifacts antes de remediation:

```powershell
# Capture running processes and network connections
Get-Process | Export-Csv "C:\IR\processes_$(hostname).csv"
Get-NetTCPConnection | Export-Csv "C:\IR\netstat_$(hostname).csv"

# Capture memory dump (if host still running)
winpmem_mini_x64.exe C:\IR\memory_$(hostname).raw

# Collect ransomware artifacts
Copy-Item "C:\Users\*\Desktop\*README*" "C:\IR\ransom_notes\" -Recurse
Copy-Item "C:\Users\*\Desktop\*.encrypted" "C:\IR\encrypted_samples\" -Force

# Capture event logs
wevtutil epl Security "C:\IR\Security_$(hostname).evtx"
wevtutil epl System "C:\IR\System_$(hostname).evtx"
wevtutil epl "Microsoft-Windows-Sysmon/Operational" "C:\IR\Sysmon_$(hostname).evtx"
```

### Paso 5: Eradication y Recovery

**Identificar ransomware variant:**
- Upload cifrado sample y ransom note un ID Ransomware (https://id-ransomware.malwarehunterteam.com/)
- Comprobar No More Ransom Project (https://www.nomoreransom.org/) para disponible decryptors
- Search para ransomware family IOCs en MalwareBazaar

**Enterprise-wide IOC scan en Splunk:**
```spl
index=sysmon (EventCode=1 OR EventCode=11 OR EventCode=3)
(TargetFilename="*ransomware_binary_name*" OR sha256="KNOWN_HASH"
 OR DestinationIp="C2_IP_ADDRESS" OR CommandLine="*malicious_command*")
| stats count by Computer, EventCode, Image, CommandLine
| sort - count
```

**Recovery desde backups:**
1. Verificar backup integrity (offline/immutable backups no affected)
2. Rebuild affected sistemas desde known-good images
3. Restaurar datos desde last clean backup
4. Validate restored sistemas antes de reconnecting un red
5. Supervisar restored sistemas para 72 horas para reinfection

### Paso 6: Post-Incident Documentation

Structure el playbook conclusion con lessons learned:

```
POST-INCIDENT REVIEW TEMPLATE
1. Timeline of events (detection to full recovery)
2. Initial access vector identification
3. Dwell time analysis (time from initial compromise to encryption)
4. Detection gaps identified
5. Response effectiveness metrics (MTTD, MTTC, MTTR)
6. Playbook improvements recommended
7. New detection rules deployed
8. Backup and recovery procedure updates
```

## Conceptos clave

| Term | Definici?n |
|------|-----------|
| **Double Extortion** | Ransomware tactic combining datos encryption con datos theft, threatening public release if ransom unpaid |
| **Dwell Time** | Duration between inicial compromise y detecci?n â€” ransomware operators average 5-9 d?como antes de encryption |
| **MTTC** | Mean Time un Contain â€” time desde detecci?n un exitoso isolation de affected sistemas |
| **Kill Chain** | Ransomware progression: Initial Access -> Execution -> Persistence -> Privilege Escalation -> Lateral Movement -> Collection -> Exfiltration -> Impact |
| **Immutable Backup** | Backup almacenamiento que cannot be modified o deleted para un defined retention period (WORM almacenamiento) |
| **RTO/RPO** | Recovery Time Objective / Recovery Point Objective â€” maximum acceptable downtime y datos loss thresholds |

## Herramientas y sistemas

- **CrowdStrike Falcon / SentinelOne**: EDR platforms con red isolation, proceso kill, y amenaza hunting capabilities
- **Splunk ES / Elastic Security**: SIEM platforms para detecci?n rule deployment y enterprise-wide IOC scanning
- **ID Ransomware**: Online service identifying ransomware variants desde cifrado archivo samples y ransom notes
- **No More Ransom Project**: Europol-backed initiative providing free decryption herramientas para conocido ransomware families
- **Veeam / Rubrik**: Enterprise backup solutions con immutable backup support y instant recuperaci?n capabilities

## Escenarios habituales

- **LockBit Attack**: Detected via SMB lateral movement y mass archivo encryption â€” isolate, scan para Cobalt Strike beacons
- **BlackCat/ALPHV**: Detected via ransomware note creation â€” check para datos exfiltration via Rclone o Mega upload
- **Conti/Royal**: Detected via shadow copy deletion â€” check para prior BazarLoader/Emotet inicial acceso
- **RansomHub**: Detected via anomalous proceso execution â€” investigate para compromised VPN o RDP credentials
- **Play Ransomware**: Detected via service account abuse â€” audit AD para newly created accounts y group membership changes

## Formato de salida

```
RANSOMWARE PLAYBOOK EXECUTION â€” IR-2024-0500
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
Phase 1 - Detection:
  Alert:      Mass file encryption detected on FILESERVER-03
  Variant:    LockBit 3.0 (confirmed via ID Ransomware)
  MTTD:       12 minutes from first encryption to SOC alert

Phase 2 - Containment:
  [DONE] FILESERVER-03 isolated via CrowdStrike at 14:35 UTC
  [DONE] SMB blocked enterprise-wide via firewall emergency rule
  [DONE] Compromised service account disabled in AD
  MTTC:       23 minutes

Phase 3 - Eradication:
  [DONE] 3 additional hosts with C2 beacon identified and isolated
  [DONE] Cobalt Strike C2 domain (c2[.]evil[.]com) sinkholed
  [DONE] Enterprise-wide IOC scan completed â€” no additional infections

Phase 4 - Recovery:
  [DONE] FILESERVER-03 rebuilt from gold image
  [DONE] Data restored from immutable Veeam backup (RPO: 4 hours)
  [DONE] Systems monitored 72 hours â€” no reinfection
  MTTR:       18 hours

Total Affected: 1 server, 3 workstations
Data Loss:      4 hours of file modifications (backup RPO)
Exfiltration:   No evidence of data exfiltration confirmed
```