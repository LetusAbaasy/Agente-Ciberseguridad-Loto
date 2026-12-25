---
name: detección-de-ntlm-relay-mediante-correlación-de-eventos
description: Detecta ataques de retransmisión NTLM (T1557.001) correlacionando el Evento de Windows 4624 LogonType 3 para desajustes entre IP y nombre de host, identificando artefactos de envenenamiento Responder/LLMNR, auditando la firma SMB/LDAP y marcando degradaciones de NTLMv2 a NTLMv1. Úsalo para cazar retransmisión de credenciales en AD con NTLM habilitado, investigar anomalías de origen de autenticación, crear reglas de correlación SIEM o responder a alertas de PetitPotam/DFSCoerce/PrinterBug.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- NTLM-relay
- correlación-de-eventos
- T1557.001
- Evento-4624
- Responder
- firma-SMB
- firma-LDAP
- degradación-NTLM
- PetitPotam
- Active-Directory
atlas_techniques:
- AML.T0051
- AML.T0054
- AML.T0056
- AML.T0020
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
nist_ai_rmf:
- MEASURE-2.7
- MEASURE-2.5
- GOVERN-6.1
- MAP-5.1
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1069
---

# Detección de NTLM Relay Mediante Correlación de Eventos

> **Aviso de Pruebas Autorizadas**: Las técnicas ofensivas y simulaciones de ataque descritas en esta habilidad están destinadas exclusivamente a pruebas de penetración autorizadas, ejercicios de red team, ejercicios de purple team e investigación de seguridad realizada con permiso explícito por escrito del propietario del sistema. El uso no autorizado de estas técnicas contra sistemas que no posees o no tienes permiso para probar es ilegal y poco ético. Opera siempre dentro del alcance de tu compromiso y cumple con las leyes y regulaciones aplicables.

## Visión General

Los ataques de retransmisión NTLM (NTLM relay) interceptan mensajes de autenticación NTLM y los reenvían a un servicio objetivo para obtener acceso no autorizado. Los atacantes utilizan herramientas como Responder para envenenamiento de LLMNR/NBT-NS/mDNS, ntlmrelayx (Fox-IT/Impacket) para retransmisión multiprotocolo y técnicas de coerción como PetitPotam (MS-EFSRPC) y DFSCoerce para forzar la autenticación de objetivos de alto valor como controladores de dominio. Esta habilidad proporciona un marco integral de correlación de eventos usando análisis del Evento de Seguridad de Windows 4624 LogonType 3, detección de desajustes entre IP y nombre de host, identificación de tráfico de Responder, auditoría de firma SMB/LDAP y detección de degradación NTLM para identificar ataques de retransmisión en entornos de Active Directory.

## Cuándo Usar

- Cazar actividad de retransmisión de credenciales en entornos de Active Directory donde la autenticación NTLM sigue en uso
- Investigar alertas por anomalías de autenticación donde la IP de origen no coincide con la estación de trabajo esperada
- Auditar la aplicación de firmas SMB y LDAP para evaluar la exposición a ataques de retransmisión
- Detectar ataques de degradación NTLM donde NTLMv2 se fuerza a NTLMv1 para facilitar el descifrado fuera de línea o la retransmisión
- Construir reglas de correlación SIEM para MITRE ATT&CK T1557.001 (LLMNR/NBT-NS Poisoning and SMB Relay)
- Responder a alertas de coerción de PetitPotam, DFSCoerce o PrinterBug que pueden preceder a ataques de retransmisión
- Durante ejercicios de purple team validando la detección de NTLM relay y la aplicación de firma SMB

**No usar** sin recopilación centralizada de registros de eventos de seguridad de Windows, como sustituto de la aplicación de firma SMB y Extended Protection for Authentication (EPA) que previenen ataques de retransmisión a nivel de protocolo, ni sin un inventario de IP a nombre de host para la correlación.

## Requisitos Previos

- Política de auditoría avanzada de Windows configurada para capturar los Event IDs 4624, 4625, 4648, 4776 y 8004
- Recopilación centralizada de registros mediante Windows Event Forwarding (WEF) o envío basado en agentes al SIEM
- Plataforma SIEM (Splunk, Elastic, Microsoft Sentinel) con capacidad de correlación y alertas
- Inventario de mapeo de direcciones IP a nombres de host (registros DHCP, registros DNS o CMDB)
- Monitoreo de red para tráfico LLMNR (UDP 5355), NBT-NS (UDP 137) y mDNS (UDP 5353)
- Comprensión de MITRE ATT&CK T1557.001 y T1187 (Forced Authentication)

## Flujo de Trabajo

### Paso 1: Comprender el Flujo del Ataque NTLM Relay

El ataque de retransmisión NTLM sigue un patrón de tres fases: coerción/envenenamiento, intercepción y retransmisión.

**Fase 1 -- Coerción o Envenenamiento**: El atacante fuerza o engaña a una víctima para iniciar una autenticación NTLM. Los métodos incluyen envenenamiento LLMNR/NBT-NS (Responder), PetitPotam (abuso de MS-EFSRPC), PrinterBug (SpoolService) y DFSCoerce.

**Fase 2 -- Intercepción**: El atacante captura los mensajes NTLM Tipo 1 (Negotiate) y Tipo 3 (Authenticate) de la víctima.

**Fase 3 -- Retransmisión**: El atacante reenvía los mensajes NTLM capturados a un servicio objetivo (SMB, LDAP, HTTP, MSSQL) para autenticarse como la víctima. Esto solo tiene éxito cuando la firma de mensajes no está exigida.

```
Victim ──NTLM Negotiate──> Attacker ──NTLM Negotiate──> Target
Victim <──NTLM Challenge── Attacker <──NTLM Challenge── Target
Victim ──NTLM Authenticate──> Attacker ──NTLM Authenticate──> Target
                                                         ↓
                                              Attacker authenticated
                                              as Victim on Target
```

**Información Clave de Detección**: En un ataque de retransmisión, el Evento 4624 en el objetivo mostrará el nombre de usuario de la víctima pero la dirección IP del atacante. El campo WorkstationName puede seguir reflejando la máquina de la víctima. Este desajuste entre IP y nombre de host es la señal principal de detección.

### Paso 2: Análisis del Evento 4624 LogonType 3 para Detección de Relay

```spl
# Splunk: Detect IP-to-Hostname Mismatches in Network Logons
# Core NTLM relay detection -- correlates WorkstationName with IpAddress

index=wineventlog EventCode=4624 LogonType=3
    AuthenticationPackageName="NTLM" LmPackageName="NTLM V2"
| where TargetUserName != "ANONYMOUS LOGON"
    AND TargetUserName != "-"
    AND NOT match(TargetUserName, ".*\\$$")
| eval workstation_lower=lower(WorkstationName)
| lookup dns_inventory.csv hostname AS workstation_lower OUTPUT expected_ip
| where isnotnull(expected_ip) AND IpAddress != expected_ip
| table _time ComputerName TargetUserName WorkstationName IpAddress expected_ip
    LogonProcessName AuthenticationPackageName
| sort -_time
| rename ComputerName as TargetHost, IpAddress as ActualSourceIP,
    expected_ip as ExpectedSourceIP
```

```spl
# Splunk: Detect Rapid Multi-Host Authentication (Relay Spraying)
# Attackers relay captured credentials to multiple targets quickly

index=wineventlog EventCode=4624 LogonType=3
    AuthenticationPackageName="NTLM"
| where TargetUserName != "ANONYMOUS LOGON"
    AND NOT match(TargetUserName, ".*\\$$")
| bin _time span=2m
| stats dc(ComputerName) as target_count values(ComputerName) as targets
    values(IpAddress) as source_ips by _time TargetUserName
| where target_count > 3
| table _time TargetUserName source_ips target_count targets
| sort -target_count
```

```spl
# Splunk: Detect NTLM Authentication from Non-Workstation IPs
# Relay tools often run from Linux attack boxes not in DNS/DHCP inventory

index=wineventlog EventCode=4624 LogonType=3
    AuthenticationPackageName="NTLM"
| where TargetUserName != "ANONYMOUS LOGON"
    AND NOT match(TargetUserName, ".*\\$$")
| lookup dhcp_leases.csv ip AS IpAddress OUTPUT mac_address hostname
| where isnull(hostname)
| stats count dc(ComputerName) as targets_hit values(ComputerName) as target_hosts
    by IpAddress TargetUserName WorkstationName
| where count > 1
| table IpAddress TargetUserName WorkstationName targets_hit target_hosts count
| sort -targets_hit
```

```kql
-- Microsoft Sentinel KQL: NTLM Relay Detection via IP-Hostname Mismatch

let known_hosts = datatable(WorkstationName:string, ExpectedIP:string)
[
    // Populate from CMDB or use DeviceNetworkInfo table
];
SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM"
| where TargetUserName !endswith "$"
| where TargetUserName != "ANONYMOUS LOGON"
| where IpAddress != "-" and IpAddress != "::1" and IpAddress != "127.0.0.1"
| extend WorkstationClean = toupper(trim_end(@"\s+", WorkstationName))
| join kind=inner (known_hosts) on WorkstationName
| where IpAddress != ExpectedIP
| project TimeGenerated, Computer, TargetUserName, WorkstationName,
    IpAddress, ExpectedIP, LogonProcessName, AuthenticationPackageName,
    LmPackageName
| sort by TimeGenerated desc
```

```kql
-- Microsoft Sentinel KQL: Rapid NTLM Authentication to Multiple Targets

SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM"
| where TargetUserName !endswith "$"
| where TargetUserName != "ANONYMOUS LOGON"
| summarize TargetCount=dcount(Computer),
    Targets=make_set(Computer),
    SourceIPs=make_set(IpAddress),
    AuthCount=count()
    by TargetUserName, bin(TimeGenerated, 2m)
| where TargetCount > 3
| project TimeGenerated, TargetUserName, SourceIPs, TargetCount, Targets, AuthCount
| sort by TargetCount desc
```

### Paso 3: Detección de Responder Mediante Análisis de Red y Eventos

```spl
# Splunk: Detect Responder LLMNR/NBT-NS Poisoning via Network Logs
# Responder answers LLMNR (UDP 5355) and NBT-NS (UDP 137) queries

index=network sourcetype=zeek_dns
| where query_type IN ("LLMNR", "NBNS")
    OR id.resp_p IN (5355, 137)
| stats dc(id.orig_h) as victims count by id.resp_h answers
| where count > 10
| rename id.resp_h as responder_ip
| table responder_ip victims answers count
| sort -count
```

```spl
# Splunk: Detect LLMNR/NBT-NS Response from Non-DNS Servers
# Legitimate DNS servers respond to these; Responder impersonates them

index=network sourcetype="bro:dns:json" OR sourcetype="zeek:conn:json"
| where id_resp_p=5355 OR id_resp_p=137
| where NOT cidrmatch("10.10.0.0/24", id_resp_h)
| stats count dc(id_orig_h) as unique_victims by id_resp_h
| where unique_victims > 3
| table id_resp_h unique_victims count
| rename id_resp_h as suspicious_responder
```

```powershell
# PowerShell: Detect LLMNR and NBT-NS activity on local network
# Run on a monitoring host to identify Responder-like behavior

# Check if LLMNR is disabled (should be disabled to prevent poisoning)
$llmnr = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" `
    -Name "EnableMulticast" -ErrorAction SilentlyContinue
Write-Host "[*] LLMNR Status: $(if ($llmnr.EnableMulticast -eq 0) { 'DISABLED (Good)' } else { 'ENABLED (Vulnerable to Responder)' })"

# Check if NBT-NS is disabled
$adapters = Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True"
foreach ($adapter in $adapters) {
    $nbtns = $adapter.TcpipNetbios
    $status = switch ($nbtns) {
        0 { "Default (Enabled)" }
        1 { "Enabled" }
        2 { "Disabled (Good)" }
    }
    Write-Host "[*] Adapter '$($adapter.Description)' NBT-NS: $status"
}

# Query Windows Firewall logs for LLMNR/NBT-NS traffic
Get-WinEvent -LogName "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall" `
    -MaxEvents 1000 -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Message -match "5355|137" -and $_.Message -match "UDP"
    } |
    Select-Object TimeCreated, @{N='Detail';E={$_.Message.Substring(0,200)}} |
    Format-Table -AutoSize
```

```yaml
# Sigma Rule: Responder LLMNR/NBT-NS Poisoning Detection
title: Potential Responder LLMNR/NBT-NS Poisoning Activity
id: 7a8b9c0d-e1f2-3a4b-5c6d-7e8f9a0b1c2d
status: stable
description: >
  Detects a single host responding to LLMNR (UDP 5355) or NBT-NS (UDP 137)
  queries from multiple unique sources, indicating possible Responder poisoning.
references:
    - https://www.hackthebox.com/blog/ntlm-relay-attack-detection
    - https://blog.fox-it.com/2017/05/09/relaying-credentials-everywhere-with-ntlmrelayx/
logsource:
    category: firewall
detection:
    selection:
        dst_port:
            - 5355
            - 137
        action: allow
    condition: selection | count(src_ip) by dst_ip > 5
    timeframe: 5m
level: high
tags:
    - attack.credential_access
    - attack.t1557.001
falsepositives:
    - Legitimate WINS servers or DNS servers responding to broadcast queries
    - Network discovery tools performing name resolution
```

### Paso 4: Auditoría de Aplicación de Firma SMB

```powershell
# PowerShell: Audit SMB Signing Status Across Domain
# SMB signing prevents NTLM relay to SMB services

# Check local SMB signing configuration
Write-Host "=== LOCAL SMB SIGNING STATUS ==="
$smbServer = Get-SmbServerConfiguration
Write-Host "[*] SMB Server RequireSecuritySignature: $($smbServer.RequireSecuritySignature)"
Write-Host "[*] SMB Server EnableSecuritySignature: $($smbServer.EnableSecuritySignature)"

$smbClient = Get-SmbClientConfiguration
Write-Host "[*] SMB Client RequireSecuritySignature: $($smbClient.RequireSecuritySignature)"
Write-Host "[*] SMB Client EnableSecuritySignature: $($smbClient.EnableSecuritySignature)"

# Check via registry (works on older systems)
$serverSigning = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters" `
    -Name "RequireSecuritySignature" -ErrorAction SilentlyContinue
$clientSigning = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanManWorkstation\Parameters" `
    -Name "RequireSecuritySignature" -ErrorAction SilentlyContinue

Write-Host "`n=== REGISTRY VALUES ==="
Write-Host "[*] Server RequireSecuritySignature: $($serverSigning.RequireSecuritySignature) (1=Required, 0=Not Required)"
Write-Host "[*] Client RequireSecuritySignature: $($clientSigning.RequireSecuritySignature) (1=Required, 0=Not Required)"
```

```powershell
# PowerShell: Domain-Wide SMB Signing Audit
# Scan all domain computers for SMB signing enforcement

$domainComputers = Get-ADComputer -Filter * -Properties OperatingSystem |
    Where-Object { $_.OperatingSystem -like "*Windows*" -and $_.Enabled -eq $true } |
    Select-Object -ExpandProperty DNSHostName

$results = @()
foreach ($computer in $domainComputers) {
    try {
        $session = New-CimSession -ComputerName $computer -ErrorAction Stop
        $smbConfig = Get-SmbServerConfiguration -CimSession $session -ErrorAction Stop
        $results += [PSCustomObject]@{
            Computer = $computer
            RequireSigning = $smbConfig.RequireSecuritySignature
            EnableSigning = $smbConfig.EnableSecuritySignature
            Status = if ($smbConfig.RequireSecuritySignature) { "ENFORCED" } else { "VULNERABLE" }
        }
        Remove-CimSession $session
    } catch {
        $results += [PSCustomObject]@{
            Computer = $computer
            RequireSigning = "ERROR"
            EnableSigning = "ERROR"
            Status = "UNREACHABLE"
        }
    }
}

# Display results sorted by vulnerability
$results | Sort-Object Status | Format-Table -AutoSize

# Export vulnerable hosts
$vulnerable = $results | Where-Object { $_.Status -eq "VULNERABLE" }
Write-Host "`n[!] VULNERABLE HOSTS (SMB Signing Not Required): $($vulnerable.Count)"
$vulnerable | Export-Csv -Path "smb_signing_audit.csv" -NoTypeInformation
```

```powershell
# PowerShell: Audit LDAP Signing Status on Domain Controllers
# LDAP signing prevents NTLM relay to LDAP/LDAPS services

# Check LDAP signing requirement on domain controllers
$dcs = Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName

foreach ($dc in $dcs) {
    # Check LDAP server signing requirement
    $ldapSigning = Invoke-Command -ComputerName $dc -ScriptBlock {
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
        $value = Get-ItemProperty -Path $regPath -Name "LDAPServerIntegrity" -ErrorAction SilentlyContinue
        return $value.LDAPServerIntegrity
    } -ErrorAction SilentlyContinue

    $status = switch ($ldapSigning) {
        0 { "NONE (Vulnerable)" }
        1 { "Negotiate Signing (Default - Vulnerable to relay)" }
        2 { "Require Signing (Secure)" }
        default { "Unknown/Error" }
    }
    Write-Host "[*] $dc LDAP Signing: $status"

    # Check LDAP channel binding
    $channelBinding = Invoke-Command -ComputerName $dc -ScriptBlock {
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
        $value = Get-ItemProperty -Path $regPath -Name "LdapEnforceChannelBinding" -ErrorAction SilentlyContinue
        return $value.LdapEnforceChannelBinding
    } -ErrorAction SilentlyContinue

    $cbStatus = switch ($channelBinding) {
        0 { "Disabled (Vulnerable)" }
        1 { "When Supported" }
        2 { "Always Required (Secure)" }
        default { "Not Configured (Vulnerable)" }
    }
    Write-Host "[*] $dc LDAP Channel Binding: $cbStatus"
}
```

```spl
# Splunk: Monitor for SMB sessions without signing
# Requires Zeek SMB logging or packet capture analysis

index=network sourcetype="zeek:smb_mapping:json" OR sourcetype="bro:smb_mapping:json"
| where NOT security_mode="signing_required"
| stats count dc(id_orig_h) as unique_clients by id_resp_h security_mode
| sort -unique_clients
| rename id_resp_h as smb_server
| table smb_server security_mode unique_clients count
```

### Paso 5: Detección de Degradación NTLM

```spl
# Splunk: Detect NTLMv1 Authentication (Downgrade from NTLMv2)
# NTLMv1 is weaker and easier to relay/crack -- should not be in use

index=wineventlog EventCode=4624 LogonType=3
    LmPackageName="NTLM V1"
| where TargetUserName != "ANONYMOUS LOGON"
    AND NOT match(TargetUserName, ".*\\$$")
| stats count values(ComputerName) as targets
    values(IpAddress) as source_ips
    by TargetUserName LmPackageName
| table TargetUserName LmPackageName source_ips targets count
| sort -count
```

```spl
# Splunk: Detect NTLM Downgrade Attack Pattern
# NTLMv1 appearing after a period of only NTLMv2 suggests active downgrade

index=wineventlog EventCode=4624 LogonType=3
    AuthenticationPackageName="NTLM"
| where TargetUserName != "ANONYMOUS LOGON"
| bin _time span=1h
| stats count(eval(LmPackageName="NTLM V1")) as ntlmv1_count
    count(eval(LmPackageName="NTLM V2")) as ntlmv2_count
    by _time
| where ntlmv1_count > 0
| eval ntlmv1_ratio = round(ntlmv1_count / (ntlmv1_count + ntlmv2_count) * 100, 2)
| table _time ntlmv1_count ntlmv2_count ntlmv1_ratio
| sort -_time
```

```kql
-- Microsoft Sentinel KQL: NTLMv1 Downgrade Detection

SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM"
| where LmPackageName == "NTLM V1"
| where TargetUserName !endswith "$"
| where TargetUserName != "ANONYMOUS LOGON"
| project TimeGenerated, Computer, TargetUserName, WorkstationName,
    IpAddress, LmPackageName, LogonProcessName
| sort by TimeGenerated desc
```

```powershell
# PowerShell: Detect NTLMv1 Authentication Events on Local System

$ntlmv1Events = Get-WinEvent -LogName Security -FilterXPath @"
*[System[(EventID=4624)]]
 and
*[EventData[Data[@Name='LmPackageName']='NTLM V1']]
"@ -MaxEvents 500 -ErrorAction SilentlyContinue

if ($ntlmv1Events.Count -gt 0) {
    Write-Host "[!] WARNING: $($ntlmv1Events.Count) NTLMv1 authentication events detected!" -ForegroundColor Red
    $ntlmv1Events | ForEach-Object {
        $xml = [xml]$_.ToXml()
        $eventData = $xml.Event.EventData.Data
        [PSCustomObject]@{
            Time         = $_.TimeCreated
            TargetUser   = ($eventData | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
            Workstation  = ($eventData | Where-Object { $_.Name -eq "WorkstationName" }).'#text'
            SourceIP     = ($eventData | Where-Object { $_.Name -eq "IpAddress" }).'#text'
            LmPackage    = ($eventData | Where-Object { $_.Name -eq "LmPackageName" }).'#text'
        }
    } | Format-Table -AutoSize
} else {
    Write-Host "[+] No NTLMv1 authentication events found (Good)" -ForegroundColor Green
}

# Audit GPO settings for NTLM restriction
Write-Host "`n=== NTLM RESTRICTION POLICY ==="
$ntlmPolicy = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
    -Name "LmCompatibilityLevel" -ErrorAction SilentlyContinue

$level = switch ($ntlmPolicy.LmCompatibilityLevel) {
    0 { "Send LM & NTLM responses (Most Vulnerable)" }
    1 { "Send LM & NTLM - use NTLMv2 session security if negotiated" }
    2 { "Send NTLM response only" }
    3 { "Send NTLMv2 response only (Recommended minimum)" }
    4 { "Send NTLMv2 response only, refuse LM" }
    5 { "Send NTLMv2 response only, refuse LM & NTLM (Most Secure)" }
    default { "Not configured (defaults to 3 on modern Windows)" }
}
Write-Host "[*] LmCompatibilityLevel: $($ntlmPolicy.LmCompatibilityLevel) - $level"
```

### Paso 6: Configuración de Auditoría y Política de Restricción de NTLM

```powershell
# PowerShell: Enable NTLM Auditing via Group Policy Registry Settings
# Must be applied via GPO for domain-wide coverage

# Audit all NTLM authentication in this domain
# GPO: Computer Configuration > Policies > Windows Settings > Security Settings >
#      Local Policies > Security Options >
#      Network Security: Restrict NTLM: Audit NTLM authentication in this domain = Enable all

# Registry equivalent (apply via GPO preferences or startup script)
# Domain Controller setting:
# Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters" `
#     -Name "AuditNTLMInDomain" -Value 7 -Type DWord

# Audit incoming NTLM traffic on all servers:
# Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" `
#     -Name "AuditReceivingNTLMTraffic" -Value 2 -Type DWord

# After enabling auditing, NTLM events appear in:
# Applications and Services Logs > Microsoft > Windows > NTLM > Operational

# Query NTLM operational log for audit events
Get-WinEvent -LogName "Microsoft-Windows-NTLM/Operational" -MaxEvents 200 -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -in @(8001, 8002, 8003, 8004) } |
    Select-Object TimeCreated, Id,
        @{N='EventType'; E={
            switch ($_.Id) {
                8001 { "NTLM client blocked audit" }
                8002 { "NTLM server blocked audit" }
                8003 { "NTLM server blocked in domain" }
                8004 { "NTLM authentication to DC audit" }
            }
        }},
        @{N='Detail'; E={$_.Message.Substring(0, [Math]::Min(300, $_.Message.Length))}} |
    Format-Table -AutoSize
```

```spl
# Splunk: Monitor NTLM Audit Events (Event ID 8004)
# Shows all NTLM authentications passing through domain controllers

index=wineventlog source="WinEventLog:Microsoft-Windows-NTLM/Operational"
    EventCode=8004
| rex field=Message "Calling client name:\s+(?<client_name>[^\r\n]+)"
| rex field=Message "Calling client IP:\s+(?<client_ip>[^\r\n]+)"
| rex field=Message "Server name:\s+(?<server_name>[^\r\n]+)"
| stats count dc(server_name) as unique_servers by client_name client_ip
| sort -count
| table client_name client_ip unique_servers count
```

### Paso 7: Detección de PetitPotam y Ataques de Coerción

```spl
# Splunk: Detect PetitPotam / EFSCoerce Attack
# Monitor for machine account NTLM authentications relayed to other services

index=wineventlog EventCode=4624 LogonType=3
    AuthenticationPackageName="NTLM"
    TargetUserName="*$"
| where match(TargetUserName, "^[A-Z0-9\\-]+\\$$")
| eval is_dc = if(match(TargetUserName, "(DC|DCSERVER|DOMCTRL)"), "Yes", "No")
| where IpAddress != "127.0.0.1" AND IpAddress != "::1"
| stats count values(ComputerName) as target_hosts
    values(IpAddress) as source_ips by TargetUserName
| where count > 2 OR mvcount(source_ips) > 1
| table TargetUserName source_ips target_hosts count
| sort -count
```

```kql
-- Microsoft Sentinel KQL: PetitPotam / Coercion Attack Detection
-- Detects domain controller machine account authenticating from unexpected IPs

let dc_accounts = SecurityEvent
| where EventID == 4624 and LogonType == 3
| where TargetUserName endswith "$"
| where Computer startswith "DC"
| distinct TargetUserName;

SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM"
| where TargetUserName in (dc_accounts)
| where IpAddress != "127.0.0.1" and IpAddress != "::1"
| extend SourceHostExpected = iff(
    Computer == replace_string(TargetUserName, "$", ""), true, false)
| where SourceHostExpected == false
| project TimeGenerated, Computer, TargetUserName, IpAddress,
    WorkstationName, LogonProcessName, AuthenticationPackageName
| sort by TimeGenerated desc
```

```yaml
# Sigma Rule: NTLM Relay - Computer Account Authentication from Unexpected Source
title: Potential NTLM Relay of Computer Account Credentials
id: 5e6f7a8b-9c0d-1e2f-3a4b-5c6d7e8f9a0b
status: stable
description: >
  Detects a computer account (ending in $) authenticating via NTLM LogonType 3
  where the source IP does not match the computer's known IP, indicating possible
  NTLM relay of coerced machine authentication (PetitPotam, DFSCoerce, PrinterBug).
references:
    - https://www.crowdstrike.com/en-us/blog/how-to-detect-domain-controller-account-relay-attacks-with-crowdstrike-identity-protection/
    - https://www.fox-it.com/nl-en/research-blog/detecting-and-hunting-for-the-petitpotam-ntlm-relay-attack/
    - https://www.nccgroup.com/research-blog/detecting-and-hunting-for-the-petitpotam-ntlm-relay-attack/
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4624
        LogonType: 3
        AuthenticationPackageName: NTLM
        TargetUserName|endswith: '$'
    filter_localhost:
        IpAddress:
            - '127.0.0.1'
            - '::1'
            - '-'
    condition: selection and not filter_localhost
level: high
tags:
    - attack.credential_access
    - attack.t1557.001
    - attack.t1187
falsepositives:
    - Legitimate NTLM authentication from machine accounts during failover
    - Cluster service machine account authentication
```

### Paso 8: Construir un Panel Integral de Correlación

```spl
# Splunk: NTLM Relay Detection Dashboard -- Combined Correlation Query

# Panel 1: IP-Hostname Mismatches (Core Relay Indicator)
index=wineventlog EventCode=4624 LogonType=3 AuthenticationPackageName="NTLM"
| where TargetUserName != "ANONYMOUS LOGON" AND NOT match(TargetUserName, ".*\\$$")
| eval mismatch=if(lower(WorkstationName) != lower(mvindex(split(IpAddress, "."), 0)),
    "POSSIBLE_MISMATCH", "OK")
| where mismatch="POSSIBLE_MISMATCH"
| stats count by TargetUserName WorkstationName IpAddress ComputerName

# Panel 2: NTLMv1 Downgrade Events
index=wineventlog EventCode=4624 LmPackageName="NTLM V1"
| timechart span=1h count by ComputerName

# Panel 3: Machine Account Relay (PetitPotam Indicator)
index=wineventlog EventCode=4624 LogonType=3 AuthenticationPackageName="NTLM"
    TargetUserName="*$"
| stats count values(IpAddress) as relay_sources by TargetUserName ComputerName

# Panel 4: NTLM Authentication Volume Anomaly
index=wineventlog EventCode=4624 LogonType=3 AuthenticationPackageName="NTLM"
| timechart span=15m count
| streamstats window=20 avg(count) as avg_count stdev(count) as stdev_count
| eval upper_bound=avg_count + (3 * stdev_count)
| where count > upper_bound

# Panel 5: SMB Signing Status (from audit results)
| inputlookup smb_signing_audit.csv
| stats count by Status
| table Status count
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **NTLM Relay (T1557.001)** | Ataque que intercepta mensajes de autenticación NTLM y los reenvía a un servicio objetivo, autenticándose como la víctima sin conocer su contraseña |
| **Evento 4624 LogonType 3** | Evento de seguridad de Windows para inicio de sesión de red exitoso; evento principal generado en objetivos de retransmisión cuyo campo de IP de origen revela la dirección del atacante |
| **Desajuste IP-Nombre de Host** | Cuando el campo WorkstationName del Evento 4624 no corresponde al campo IpAddress, indicando que la autenticación fue retransmitida por un tercero |
| **Responder** | Herramienta de ataque que envenena respuestas LLMNR (UDP 5355), NBT-NS (UDP 137) y mDNS (UDP 5353) para capturar autenticación NTLM de víctimas en la red local |
| **ntlmrelayx** | Herramienta de Fox-IT/Impacket que retransmite autenticación NTLM capturada a SMB, LDAP, HTTP, MSSQL y otros protocolos para obtener acceso no autorizado |
| **Firma SMB (SMB Signing)** | Firma criptográfica de paquetes SMB que previene ataques de retransmisión contra servicios SMB; debe configurarse como "Required" (no solo "Enabled") para protección |
| **Firma LDAP (LDAP Signing)** | Firma criptográfica de operaciones LDAP que previene ataques de retransmisión contra servicios LDAP en controladores de dominio; controlada por el valor de registro LDAPServerIntegrity |
| **LDAP Channel Binding** | Extended Protection for Authentication (EPA) que vincula la autenticación NTLM al canal TLS, previniendo la retransmisión hacia LDAPS |
| **Degradación a NTLMv1** | Ataque que fuerza la autenticación desde NTLMv2 al protocolo más débil NTLMv1, que es más fácil de descifrar fuera de línea y tiene protecciones de retransmisión más débiles |
| **PetitPotam** | Técnica de coerción que abusa de MS-EFSRPC para forzar a un controlador de dominio a autenticarse contra un host controlado por el atacante, habilitando la retransmisión a AD CS o LDAP |
| **LmCompatibilityLevel** | Configuración de registro que controla qué versión de NTLM se utiliza; un valor de 5 (enviar solo NTLMv2, rechazar LM y NTLM) ofrece la protección más sólida |
| **Evento 8004** | Evento del registro operacional de NTLM en controladores de dominio que muestra todas las autenticaciones NTLM que pasan a través de ellos, crítico para auditar el uso de NTLM antes de restringirlo |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| **Splunk / Elastic SIEM** | Agregación y correlación de registros para análisis del Evento 4624, detección de desajustes IP-hostname y monitoreo de degradación NTLM |
| **Microsoft Sentinel** | SIEM en la nube con consultas KQL para detección de NTLM relay y reglas analíticas integradas para PetitPotam |
| **CrowdStrike Falcon Identity Protection** | Detecta ataques de retransmisión NTLM contra cuentas de controladores de dominio independientemente del método de coerción utilizado |
| **Responder** | Herramienta de envenenamiento LLMNR/NBT-NS/mDNS utilizada por atacantes; comprender su comportamiento es esencial para la detección |
| **ntlmrelayx (Impacket)** | Herramienta multiprotocolo de retransmisión NTLM desarrollada por Fox-IT, utilizada en pruebas y por adversarios |
| **PingCastle** | Herramienta de evaluación de seguridad de Active Directory que audita firma SMB, firma LDAP y configuración NTLM |
| **Zeek** | Monitor de seguridad de red para capturar negociación de firma SMB, tráfico LLMNR y actividad DCE-RPC |
| **Sigma** | Formato de reglas de detección independiente del proveedor para reglas portables de detección de NTLM relay |

## Escenarios Comunes

### Escenario 1: Envenenamiento con Responder y NTLM Relay a Servidor de Archivos

**Contexto**: Un analista de SOC observa múltiples entradas del Evento 4624 LogonType 3 en un servidor de archivos (10.10.20.100) donde el campo WorkstationName muestra distintos nombres de estaciones de trabajo pero el campo IpAddress muestra consistentemente 10.10.5.50, un host que no está en el inventario de activos de TI.

**Enfoque**:
1. Consultar el Evento 4624 en 10.10.20.100 filtrado por `IpAddress=10.10.5.50`: encontrar 15 inicios de sesión NTLM exitosos en 30 minutos desde 8 cuentas de usuario diferentes
2. Cruzar 10.10.5.50 con los registros DHCP y DNS: el host no es miembro registrado del dominio y la dirección MAC muestra una NIC basada en Linux
3. Consultar los registros de red de Zeek para 10.10.5.50: identificar respuestas LLMNR (UDP 5355) a múltiples estaciones de trabajo y conexiones SMB a 10.10.20.100
4. Confirmar el desajuste IP-hostname: los valores de WorkstationName (WS-FINANCE01, WS-HR03, etc.) resuelven a IPs distintas en DNS, no a 10.10.5.50
5. Comprobar la firma SMB en 10.10.20.100: `RequireSecuritySignature` es False, lo que habilitó el ataque de retransmisión
6. Contener: bloquear 10.10.5.50 en el switch, forzar el restablecimiento de contraseña de las 8 cuentas afectadas y habilitar la firma SMB en el servidor de archivos
7. Remediar: deshabilitar LLMNR y NBT-NS mediante GPO y exigir la firma SMB en todo el dominio

**Errores Frecuentes**:
- Descartar los múltiples inicios de sesión como actividad normal de red sin verificar la correlación IP-hostname
- No comprobar el estado de la firma SMB en el servidor objetivo para entender por qué tuvo éxito la retransmisión
- Restablecer la contraseña únicamente de un usuario en lugar de todas las cuentas que fueron retransmitidas

### Escenario 2: Retransmisión PetitPotam hacia Servicios de Certificados de AD (AD CS)

**Contexto**: Durante una caza de amenazas, un analista encuentra el Evento 4624 LogonType 3 en el servidor de AD CS (ADCS01) que muestra la cuenta de máquina del controlador de dominio (DC01$) autenticándose vía NTLM desde la IP 10.10.5.50, que no es la IP del DC (10.10.1.10).

**Enfoque**:
1. Confirmar la anomalía: DC01$ solo debería autenticarse desde 10.10.1.10, pero el Evento 4624 muestra autenticación desde 10.10.5.50 vía NTLM (no Kerberos)
2. Verificar la inscripción de certificados: consultar los registros de AD CS para solicitudes de certificado de DC01$ alrededor de la misma marca de tiempo; encontrar un certificado emitido para DC01$
3. Identificar el ataque: PetitPotam coaccionó a DC01 para autenticarse en 10.10.5.50, que retransmitió la autenticación a ADCS01 para solicitar un certificado para DC01$
4. Evaluar el impacto: con un certificado de DC, el atacante puede autenticarse como DC01$ y ejecutar DCSync para extraer todas las credenciales del dominio
5. Revocar el certificado emitido fraudulentamente de inmediato
6. Verificar actividad de DCSync: consultar el Evento 4662 para replicación de directorio desde fuentes que no sean DC
7. Contener: aislar 10.10.5.50, revocar el certificado, parchear EFS (MS-EFSRPC), exigir EPA en AD CS y requerir firma LDAP en todos los DCs

**Errores Frecuentes**:
- No reconocer que la autenticación NTLM de una cuenta de máquina desde una IP inesperada es un indicador crítico de coerción + retransmisión
- No verificar AD CS en busca de emisión fraudulenta de certificados, que representa el objetivo real del ataque
- No auditar la firma LDAP y EPA en los servidores de AD CS, lo que habría evitado la retransmisión

## Formato de Salida

```
Hunt ID: TH-NTLM-RELAY-[DATE]-[SEQ]
Alert Severity: Critical
MITRE Technique: T1557.001 (LLMNR/NBT-NS Poisoning and SMB Relay)

Relay Indicators:
  Victim Account: [Domain\Username or Machine$]
  WorkstationName: [Victim hostname from Event 4624]
  Expected Source IP: [IP matching WorkstationName in DNS/DHCP]
  Actual Source IP: [Attacker/relay IP from Event 4624 IpAddress field]
  Target Host: [Server receiving the relayed authentication]

Authentication Details:
  Event ID: 4624
  LogonType: 3 (Network)
  AuthenticationPackage: NTLM
  LmPackageName: [NTLM V1 or NTLM V2]
  LogonProcess: [NtLmSsp]
  Timestamp: [Event time]

Signing Status:
  Target SMB Signing: [Required/Not Required]
  Target LDAP Signing: [Required/Not Required]
  LDAP Channel Binding: [Required/Not Required]

Poisoning Evidence:
  LLMNR Activity: [Detected/Not Detected from relay IP]
  NBT-NS Activity: [Detected/Not Detected from relay IP]
  Coercion Method: [PetitPotam/DFSCoerce/PrinterBug/Unknown]

Risk Assessment: [Critical - relay from DC / High - relay from user account]
Recommended Actions:
  - Immediate: [Block relay IP, reset affected credentials]
  - Short-term: [Enable SMB/LDAP signing, disable LLMNR/NBT-NS]
  - Long-term: [Migrate to Kerberos, enforce EPA, restrict NTLM via GPO]
```
