---
name: hunting-for-dcom-lateral-movement
description: 'Busca movimiento lateral basado en DCOM (MITRE ATT&CK T1021.003) detectando el abuso de objetos COM MMC20.Application, ShellBrowserWindow y ShellWindows mediante correlación de Event ID 1/3 de Sysmon, análisis de eventos WMI y tráfico del asignador de puntos finales RPC en el puerto 135. Usar al investigar procesos secundarios sospechosos de mmc.exe/dllhost.exe, construir detecciones T1021.003 o auditar exposición DCOM durante ejercicios de purple team.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- DCOM
- lateral-movement
- T1021.003
- Sysmon
- MMC20
- ShellWindows
- ShellBrowserWindow
- COM-objects
- WMI
- RPC
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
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
- T1021
---

# Búsqueda de Movimiento Lateral mediante DCOM

> **Aviso de Pruebas Autorizadas**: Las técnicas ofensivas y simulaciones de ataque descritas en esta habilidad están destinadas exclusivamente a pruebas de penetración autorizadas, ejercicios de red team, ejercicios de purple team e investigación de seguridad realizada con permiso explícito por escrito del propietario del sistema. El uso no autorizado de estas técnicas contra sistemas que no posees o no tienes permiso para probar es ilegal y poco ético. Opera siempre dentro del alcance de tu evaluación y cumple con las leyes y regulaciones aplicables.

## Descripción General

El Modelo de Objetos de Componentes Distribuido (DCOM) permite la ejecución remota de objetos COM a través de una red utilizando RPC. Los adversarios abusan de objetos DCOM específicos —`MMC20.Application` (CLSID `{49B2791A-B1AE-4C90-9B8E-E860BA07F889}`), `ShellBrowserWindow` (CLSID `{C08AFD90-F2A1-11D1-8455-00A0C91F3880}`) y `ShellWindows` (CLSID `{9BA05972-F6A8-11CF-A442-00A0C90A8F39}`)— para ejecutar comandos en hosts remotos sin soltar archivos en disco, lo que convierte a esta técnica en un método sigiloso de movimiento lateral mapeado a MITRE ATT&CK T1021.003. Esta habilidad proporciona estrategias de detección utilizando telemetría de Sysmon, correlación de eventos de seguridad de Windows, monitoreo de red y reglas de detección SIEM para identificar el abuso de DCOM en entornos empresariales.

## Cuándo Usar

- Al realizar búsqueda proactiva de movimiento lateral en entornos Active Directory donde DCOM esté habilitado
- Al investigar alertas por creación sospechosa de procesos secundarios de `mmc.exe`, `dllhost.exe` o `explorer.exe` en servidores
- Al construir reglas de detección para MITRE ATT&CK T1021.003 (Servicios Remotos: Modelo de Objetos de Componentes Distribuido)
- Al correlacionar el Event ID 1 (Creación de procesos) y el Event ID 3 (Conexión de red) de Sysmon para rastrear cadenas de ejecución de comandos basadas en DCOM
- Al auditar la exposición de DCOM en el dominio para reducir la superficie de ataque de movimiento lateral
- Durante ejercicios de purple team para validar la cobertura de detección de técnicas basadas en DCOM

**No usar** como reemplazo de la detección de movimiento lateral basada en EDR, sin Sysmon o telemetría de procesos equivalente desplegada en los endpoints, ni de forma aislada sin correlacionar indicadores a nivel de red y de host.

## Requisitos Previos

- Sysmon desplegado en endpoints con una configuración que capture Event ID 1 (Creación de procesos), Event ID 3 (Conexión de red), Event ID 7 (Imagen cargada) y Event ID 10 (Acceso a procesos)
- Registros de eventos de seguridad de Windows reenviados al SIEM (Event IDs 4624, 4672, 4688)
- Plataforma SIEM (Splunk, Elastic, Microsoft Sentinel) con capacidad de correlación
- Monitoreo de red para tráfico RPC (TCP 135 y puertos dinámicos altos 49152-65535)
- Inventario base del uso legítimo de DCOM en el entorno
- Comprensión de la táctica de Movimiento Lateral de MITRE ATT&CK (TA0008) y T1021.003

## Flujo de Trabajo

### Paso 1: Comprender los Vectores de Ataque de Movimiento Lateral por DCOM

El movimiento lateral mediante DCOM explota tres objetos COM principales. Cada uno genera artefactos forenses distintos.

**MMC20.Application**: El atacante instancia de forma remota el complemento MMC y llama a `ExecuteShellCommand` para ejecutar comandos arbitrarios en el objetivo. Esto genera `mmc.exe` como proceso hijo de `svchost.exe` (servicio `DcomLaunch`) en el objetivo.

**ShellBrowserWindow**: Utiliza el método `Document.Application.ShellExecute` para ejecutar comandos a través de un proceso `explorer.exe` existente. A diferencia de MMC20, no crea un nuevo proceso para el servidor COM en sí, lo que lo hace más sigiloso.

**ShellWindows**: Similar a ShellBrowserWindow, se activa dentro de una instancia existente de `explorer.exe` y ejecuta procesos secundarios desde `explorer.exe`. La ausencia de un nuevo proceso de servidor COM dificulta su detección sin la telemetría adecuada.

```powershell
# ATTACK SIMULATION (authorized testing only)
# These commands demonstrate what adversaries execute -- use only in lab environments

# MMC20.Application lateral movement
# $dcom = [System.Activator]::CreateInstance(
#     [Type]::GetTypeFromProgID("MMC20.Application", "TARGET_IP"))
# $dcom.Document.ActiveView.ExecuteShellCommand(
#     "cmd.exe", $null, "/c whoami > C:\temp\output.txt", "7")

# ShellWindows lateral movement
# $dcom = [System.Activator]::CreateInstance(
#     [Type]::GetTypeFromCLSID(
#         [guid]"9BA05972-F6A8-11CF-A442-00A0C90A8F39", "TARGET_IP"))
# $dcom.item().Document.Application.ShellExecute(
#     "cmd.exe", "/c calc.exe", "C:\windows\system32", $null, 0)

# ShellBrowserWindow lateral movement
# $dcom = [System.Activator]::CreateInstance(
#     [Type]::GetTypeFromCLSID(
#         [guid]"C08AFD90-F2A1-11D1-8455-00A0C91F3880", "TARGET_IP"))
# $dcom.Document.Application.ShellExecute(
#     "cmd.exe", "/c net user", "C:\windows\system32", $null, 0)
```

### Paso 2: Configurar Sysmon para Detección de DCOM

```xml
<!-- Sysmon configuration excerpt for DCOM lateral movement detection -->
<!-- Add these rules to your existing Sysmon config -->

<Sysmon schemaversion="4.90">
  <EventFiltering>

    <!-- Event ID 1: Process Creation - Detect DCOM-spawned processes -->
    <RuleGroup name="DCOM_ProcessCreate" groupRelation="or">
      <ProcessCreate onmatch="include">
        <!-- MMC20.Application: mmc.exe spawning child processes -->
        <ParentImage condition="end with">mmc.exe</ParentImage>
        <!-- DcomLaunch service spawning COM servers -->
        <ParentCommandLine condition="contains">DcomLaunch</ParentCommandLine>
        <!-- dllhost.exe spawning suspicious children -->
        <ParentImage condition="end with">dllhost.exe</ParentImage>
        <!-- explorer.exe spawning cmd/powershell (ShellWindows/ShellBrowserWindow) -->
        <Rule groupRelation="and">
          <ParentImage condition="end with">explorer.exe</ParentImage>
          <Image condition="end with">cmd.exe</Image>
        </Rule>
        <Rule groupRelation="and">
          <ParentImage condition="end with">explorer.exe</ParentImage>
          <Image condition="end with">powershell.exe</Image>
        </Rule>
      </ProcessCreate>
    </RuleGroup>

    <!-- Event ID 3: Network Connection - Track DCOM RPC connections -->
    <RuleGroup name="DCOM_NetworkConnect" groupRelation="or">
      <NetworkConnect onmatch="include">
        <!-- RPC Endpoint Mapper -->
        <DestinationPort condition="is">135</DestinationPort>
        <!-- DCOM processes making network connections -->
        <Image condition="end with">mmc.exe</Image>
        <Image condition="end with">dllhost.exe</Image>
        <!-- svchost.exe DcomLaunch connections -->
        <Rule groupRelation="and">
          <Image condition="end with">svchost.exe</Image>
          <DestinationPort condition="more than">49151</DestinationPort>
        </Rule>
      </NetworkConnect>
    </RuleGroup>

    <!-- Event ID 7: Image Loaded - DCOM-related DLLs -->
    <RuleGroup name="DCOM_ImageLoaded" groupRelation="or">
      <ImageLoad onmatch="include">
        <ImageLoaded condition="end with">comsvcs.dll</ImageLoaded>
        <ImageLoaded condition="end with">ole32.dll</ImageLoaded>
        <ImageLoaded condition="end with">rpcrt4.dll</ImageLoaded>
      </ImageLoad>
    </RuleGroup>

  </EventFiltering>
</Sysmon>
```

```bash
# Deploy or update Sysmon configuration
# sysmon64.exe -c dcom-detection-sysmon.xml

# Verify Sysmon is capturing DCOM events
# PowerShell: Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 10 |
#   Where-Object { $_.Id -in @(1,3) } | Format-Table TimeCreated, Id, Message -Wrap
```

### Paso 3: Construir Reglas de Detección SIEM para Abuso de Objetos DCOM

```yaml
# Sigma Rule: MMC20.Application DCOM Lateral Movement
title: DCOM Lateral Movement via MMC20.Application
id: 8a3b5f2e-c1d4-4a9f-b237-1e6f8d2c3a4b
status: stable
description: >
  Detects remote instantiation of MMC20.Application DCOM object by monitoring
  for mmc.exe spawned by svchost.exe DcomLaunch service with subsequent child
  process creation, indicating T1021.003 lateral movement.
references:
    - https://attack.mitre.org/techniques/T1021/003/
    - https://www.cybereason.com/blog/dcom-lateral-movement-techniques
    - https://www.mdsec.co.uk/2020/09/i-like-to-move-it-windows-lateral-movement-part-2-dcom/
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith: '\mmc.exe'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\wscript.exe'
            - '\cscript.exe'
            - '\mshta.exe'
            - '\rundll32.exe'
            - '\regsvr32.exe'
    filter_legitimate:
        ParentCommandLine|contains:
            - 'devmgmt.msc'
            - 'diskmgmt.msc'
            - 'services.msc'
            - 'compmgmt.msc'
    condition: selection_parent and selection_child and not filter_legitimate
level: high
tags:
    - attack.lateral_movement
    - attack.t1021.003
falsepositives:
    - Legitimate remote MMC administration by authorized IT staff
    - SCCM or other management tools using DCOM for remote management
```

```yaml
# Sigma Rule: ShellWindows/ShellBrowserWindow DCOM Lateral Movement
title: DCOM Lateral Movement via ShellWindows or ShellBrowserWindow
id: 2f7c9d1e-a8b3-4c5f-9012-3e4d5f6a7b8c
status: stable
description: >
  Detects DCOM lateral movement using ShellWindows (CLSID 9BA05972) or
  ShellBrowserWindow (CLSID C08AFD90) by monitoring for explorer.exe spawning
  cmd.exe or powershell.exe on systems where no user is interactively logged on,
  or where the network logon (Type 3) precedes the process creation.
references:
    - https://attack.mitre.org/techniques/T1021/003/
    - https://www.elastic.co/guide/en/security/8.19/incoming-dcom-lateral-movement-with-shellbrowserwindow-or-shellwindows.html
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\explorer.exe'
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\mshta.exe'
            - '\wscript.exe'
            - '\cscript.exe'
    filter_interactive:
        LogonId: '0x3e7'
    condition: selection and not filter_interactive
level: medium
tags:
    - attack.lateral_movement
    - attack.t1021.003
falsepositives:
    - Users launching command prompts from Explorer context menus
    - Software installers launching child processes from explorer.exe
```

```yaml
# Sigma Rule: Sysmon Network Connection to RPC Endpoint Mapper from DCOM Process
title: DCOM Process Inbound RPC Connection Followed by Process Creation
id: 4d9e2f1a-b3c5-4a7f-8901-2c3d4e5f6a7b
status: experimental
description: >
  Correlates Sysmon Event ID 3 (Network Connection) on port 135 with
  subsequent Event ID 1 (Process Create) from DCOM parent processes
  (mmc.exe, dllhost.exe, explorer.exe) within a short time window.
logsource:
    product: windows
    service: sysmon
detection:
    network_connection:
        EventID: 3
        DestinationPort: 135
        Initiated: 'false'
    process_creation:
        EventID: 1
        ParentImage|endswith:
            - '\mmc.exe'
            - '\dllhost.exe'
            - '\svchost.exe'
    timeframe: 30s
    condition: network_connection | near process_creation
level: high
tags:
    - attack.lateral_movement
    - attack.t1021.003
```

### Paso 4: Desplegar Consultas de Detección en Splunk y KQL

```spl
# Splunk: Detect MMC20.Application DCOM Lateral Movement
# Correlates network logon (4624 Type 3) with mmc.exe process creation

index=wineventlog sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1 ParentImage="*\\mmc.exe"
(Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\pwsh.exe"
 OR Image="*\\wscript.exe" OR Image="*\\cscript.exe" OR Image="*\\mshta.exe")
| eval target_host=ComputerName
| join target_host type=inner
    [search index=wineventlog EventCode=4624 LogonType=3
    | where AuthenticationPackageName="NTLM" OR AuthenticationPackageName="Kerberos"
    | eval target_host=ComputerName
    | rename IpAddress as source_ip, TargetUserName as logon_user
    | fields target_host source_ip logon_user _time]
| where abs(_time - relative_time(now(), "-5m")) < 300
| table _time target_host Image ParentImage CommandLine source_ip logon_user
| sort -_time
```

```spl
# Splunk: Detect ShellWindows/ShellBrowserWindow DCOM Lateral Movement
# Identifies explorer.exe spawning suspicious child processes on servers

index=wineventlog sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1 ParentImage="*\\explorer.exe"
(Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| eval target_host=ComputerName
| join target_host type=inner
    [search index=wineventlog sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
     EventCode=3 DestinationPort=135 Initiated="false"
    | eval target_host=ComputerName
    | rename SourceIp as dcom_source_ip
    | fields target_host dcom_source_ip _time]
| where abs(_time - relative_time(now(), "-2m")) < 120
| stats count values(Image) as child_processes values(CommandLine) as commands
    by target_host dcom_source_ip
| where count > 0
| table target_host dcom_source_ip child_processes commands count
```

```spl
# Splunk: DCOM RPC Endpoint Mapper Connection Anomaly
# Identifies hosts receiving unusual volumes of inbound RPC connections

index=wineventlog sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=3 DestinationPort=135 Initiated="false"
| stats dc(SourceIp) as unique_sources count by ComputerName
| where unique_sources > 3 OR count > 10
| sort -unique_sources
| table ComputerName unique_sources count
```

```kql
-- Microsoft Sentinel KQL: DCOM Lateral Movement via MMC20.Application

let dcom_network = SysmonEvent
| where EventID == 3
| where DestinationPort == 135
| where InitiatedConnection == false
| project NetworkTime=TimeGenerated, TargetComputer=Computer,
    SourceIP=SourceIp, DestPort=DestinationPort;

let dcom_process = SysmonEvent
| where EventID == 1
| where ParentImage endswith "\\mmc.exe"
    or ParentImage endswith "\\dllhost.exe"
| where Image endswith "\\cmd.exe"
    or Image endswith "\\powershell.exe"
    or Image endswith "\\pwsh.exe"
    or Image endswith "\\wscript.exe"
    or Image endswith "\\mshta.exe"
| project ProcessTime=TimeGenerated, TargetComputer=Computer,
    ParentImage, Image, CommandLine, User;

dcom_network
| join kind=inner (dcom_process) on TargetComputer
| where abs(datetime_diff('second', NetworkTime, ProcessTime)) < 60
| project NetworkTime, ProcessTime, TargetComputer, SourceIP,
    ParentImage, Image, CommandLine, User
| sort by NetworkTime desc
```

```kql
-- Microsoft Sentinel KQL: ShellWindows DCOM Lateral Movement

SecurityEvent
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName in ("NTLM", "Kerberos")
| project LogonTime=TimeGenerated, TargetComputer=Computer,
    SourceIP=IpAddress, LogonUser=TargetUserName
| join kind=inner (
    SysmonEvent
    | where EventID == 1
    | where ParentImage endswith "\\explorer.exe"
    | where Image endswith "\\cmd.exe"
        or Image endswith "\\powershell.exe"
        or Image endswith "\\pwsh.exe"
    | project ProcessTime=TimeGenerated, TargetComputer=Computer,
        Image, CommandLine, User
) on TargetComputer
| where ProcessTime between (LogonTime .. (LogonTime + 2m))
| project LogonTime, ProcessTime, TargetComputer, SourceIP,
    LogonUser, Image, CommandLine
| sort by LogonTime desc
```

### Paso 5: Correlación de Eventos WMI para Actividad DCOM

```spl
# Splunk: Correlate WMI events with DCOM lateral movement
# WMI-Activity operational log captures DCOM-triggered WMI calls

index=wineventlog source="WinEventLog:Microsoft-Windows-WMI-Activity/Operational"
| where EventCode IN (5857, 5858, 5859, 5860, 5861)
| eval event_type=case(
    EventCode=5857, "WMI Provider Loaded",
    EventCode=5858, "WMI Query Error",
    EventCode=5859, "WMI Provider Event",
    EventCode=5860, "WMI Temporary Event Registration",
    EventCode=5861, "WMI Permanent Event Registration")
| stats count values(event_type) as wmi_events by ComputerName
| where count > 5
| table ComputerName wmi_events count
```

```powershell
# PowerShell: Query WMI operational log for DCOM-related activity
# Run on target systems during investigation

Get-WinEvent -LogName "Microsoft-Windows-WMI-Activity/Operational" -MaxEvents 500 |
    Where-Object {
        $_.Id -in @(5857, 5858, 5860, 5861) -and
        $_.Message -match "DCOM|MMC20|ShellWindows|ShellBrowserWindow"
    } |
    Select-Object TimeCreated, Id,
        @{N='Detail'; E={$_.Message.Substring(0, [Math]::Min(200, $_.Message.Length))}} |
    Format-Table -AutoSize

# Query Sysmon for DCOM parent-child process chains
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -FilterXPath @"
*[System[(EventID=1)]] and
*[EventData[
    (Data[@Name='ParentImage'] and
     (contains(Data[@Name='ParentImage'],'mmc.exe') or
      contains(Data[@Name='ParentImage'],'dllhost.exe')))
]]
"@ -MaxEvents 100 |
    Select-Object TimeCreated,
        @{N='ParentImage'; E={$_.Properties[20].Value}},
        @{N='Image'; E={$_.Properties[4].Value}},
        @{N='CommandLine'; E={$_.Properties[10].Value}},
        @{N='User'; E={$_.Properties[12].Value}} |
    Format-Table -AutoSize
```

### Paso 6: Detección de DCOM a Nivel de Red con Zeek

```bash
# Zeek script for detecting DCOM lateral movement at the network level
# Monitors RPC Endpoint Mapper (port 135) and subsequent high-port connections

cat > /opt/zeek/share/zeek/site/custom-detections/dcom-lateral-movement.zeek << 'ZEEKEOF'
@load base/frameworks/notice
@load base/frameworks/sumstats
@load base/protocols/dce-rpc

module DCOMLateralMovement;

export {
    redef enum Notice::Type += {
        DCOM_Lateral_Movement_Suspected,
        DCOM_RPC_Scan
    };

    # Threshold for unique targets receiving RPC connections from single source
    const rpc_target_threshold: count = 3 &redef;
    const rpc_time_window: interval = 10min &redef;
}

event zeek_init()
{
    local r1 = SumStats::Reducer(
        $stream="dcom.rpc_targets",
        $apply=set(SumStats::UNIQUE)
    );

    SumStats::create([
        $name="detect-dcom-lateral",
        $epoch=rpc_time_window,
        $reducers=set(r1),
        $threshold_val(key: SumStats::Key, result: SumStats::Result) = {
            return result["dcom.rpc_targets"]$unique + 0.0;
        },
        $threshold=rpc_target_threshold + 0.0,
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) = {
            NOTICE([
                $note=DCOM_RPC_Scan,
                $msg=fmt("Host %s connected to %d hosts on RPC/135 in %s - possible DCOM lateral movement",
                         key$str, result["dcom.rpc_targets"]$unique, rpc_time_window),
                $identifier=key$str
            ]);
        }
    ]);
}

event connection_state_remove(c: connection)
{
    if ( c$id$resp_p == 135/tcp && c$id$resp_h in Site::local_nets )
    {
        SumStats::observe("dcom.rpc_targets",
            [$str=cat(c$id$orig_h)],
            [$str=cat(c$id$resp_h)]
        );
    }
}
ZEEKEOF

# Monitor DCE-RPC operations related to DCOM objects
cat /opt/zeek/logs/current/dce_rpc.log | \
  zeek-cut ts id.orig_h id.resp_h endpoint operation | \
  grep -iE "IDispatch|IRemoteActivation|IRemUnknown|IObjectExporter" | \
  sort -t$'\t' -k2 | uniq -c | sort -rn

# Track RPC endpoint mapper connections between internal hosts
cat /opt/zeek/logs/current/conn.log | \
  zeek-cut ts id.orig_h id.resp_h id.resp_p duration | \
  awk '$4 == 135' | \
  awk '{print $2, "->", $3}' | sort | uniq -c | sort -rn | head -20
```

### Paso 7: Auditoría y Endurecimiento de la Superficie de Ataque DCOM

```powershell
# Audit DCOM configuration across the domain
# Enumerate remotely accessible DCOM objects

# List DCOM applications registered on local system
Get-CimInstance -ClassName Win32_DCOMApplication |
    Select-Object AppID, Name |
    Sort-Object Name |
    Format-Table -AutoSize

# Check DCOM launch permissions for high-risk objects
$clsids = @{
    "MMC20.Application"    = "{49B2791A-B1AE-4C90-9B8E-E860BA07F889}"
    "ShellWindows"         = "{9BA05972-F6A8-11CF-A442-00A0C90A8F39}"
    "ShellBrowserWindow"   = "{C08AFD90-F2A1-11D1-8455-00A0C91F3880}"
    "Excel.Application"    = "{00024500-0000-0000-C000-000000000046}"
    "Outlook.Application"  = "{0006F03A-0000-0000-C000-000000000046}"
}

foreach ($name in $clsids.Keys) {
    $clsid = $clsids[$name]
    $regPath = "HKLM:\SOFTWARE\Classes\CLSID\$clsid"
    if (Test-Path $regPath) {
        $launchPermission = (Get-ItemProperty -Path "$regPath" -Name "LaunchPermission" -ErrorAction SilentlyContinue)
        Write-Host "[*] $name ($clsid): $(if ($launchPermission) { 'Custom permissions set' } else { 'DEFAULT permissions (potentially exploitable)' })"
    } else {
        Write-Host "[-] $name ($clsid): Not found on this system"
    }
}

# Check if DCOM is enabled (should be restricted on servers that don't need it)
$dcomEnabled = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Ole" -Name "EnableDCOM").EnableDCOM
Write-Host "`n[*] DCOM Enabled: $dcomEnabled"

# Check remote launch and activation permissions
$remoteLaunch = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Ole" -Name "DefaultLaunchPermission" -ErrorAction SilentlyContinue)
Write-Host "[*] Default Launch Permission: $(if ($remoteLaunch) { 'Custom' } else { 'System Default' })"
```

```powershell
# Hardening: Restrict DCOM remote access via Group Policy
# These settings should be applied via GPO in production

# Disable DCOM on systems that do not require it
# Computer Configuration > Administrative Templates > System > Distributed COM >
#   Application Compatibility > Enable Distributed COM on this computer = Disabled

# Restrict DCOM launch permissions via registry
# Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Ole" -Name "EnableDCOM" -Value "N"

# Block RPC/DCOM at the host firewall for non-admin traffic
# New-NetFirewallRule -DisplayName "Block Inbound DCOM/RPC" `
#     -Direction Inbound -LocalPort 135 -Protocol TCP `
#     -Action Block -RemoteAddress "Any" `
#     -Group "DCOM Hardening"
#
# New-NetFirewallRule -DisplayName "Allow DCOM from Admin Subnets" `
#     -Direction Inbound -LocalPort 135 -Protocol TCP `
#     -Action Allow -RemoteAddress "10.10.0.0/24" `
#     -Group "DCOM Hardening"

# Windows Firewall: Restrict dynamic RPC port range
# netsh int ipv4 set dynamicport tcp start=49152 num=1024
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **DCOM (T1021.003)** | Modelo de Objetos de Componentes Distribuido: extiende COM para permitir la instanciación remota de objetos e invocación de métodos sobre RPC, abusado para movimiento lateral |
| **MMC20.Application** | Objeto COM (CLSID `{49B2791A-B1AE-4C90-9B8E-E860BA07F889}`) que controla complementos MMC; el método `ExecuteShellCommand` permite ejecución remota de comandos |
| **ShellWindows** | Objeto COM (CLSID `{9BA05972-F6A8-11CF-A442-00A0C90A8F39}`) que se activa dentro de un proceso `explorer.exe` existente, ejecutando comandos sin crear un nuevo proceso de servidor COM |
| **ShellBrowserWindow** | Objeto COM (CLSID `{C08AFD90-F2A1-11D1-8455-00A0C91F3880}`) similar a ShellWindows; utiliza `Document.Application.ShellExecute` para ejecución sigilosa de comandos |
| **RPC Endpoint Mapper** | Servicio en el puerto TCP 135 que asigna interfaces RPC a puertos dinámicos; toda comunicación DCOM comienza con una consulta a este asignador |
| **Sysmon Event ID 1** | Evento de creación de procesos que captura relaciones padre-hijo, líneas de comandos y contexto de usuario; crítico para identificar procesos generados por DCOM |
| **Sysmon Event ID 3** | Evento de conexión de red que captura IPs y puertos de origen/destino; utilizado para correlacionar conexiones RPC con la posterior creación de procesos |
| **DcomLaunch** | Servicio de Windows (`svchost.exe -k DcomLaunch`) que gestiona la activación de procesos de servidor DCOM; proceso padre de servidores COM iniciados vía llamadas remotas DCOM |
| **WMI-Activity ETW** | Proveedor de Event Tracing for Windows que registra llamadas a métodos WMI, creaciones de instancias y consultas; brinda visibilidad sobre operaciones WMI disparadas por DCOM |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| **Sysmon** | Telemetría de endpoints para creación de procesos (EID 1), conexiones de red (EID 3) y carga de imágenes (EID 7), esencial para la detección de DCOM |
| **Splunk / Elastic SIEM** | Plataforma de agregación y correlación de registros para reglas de detección DCOM y consultas de threat hunting |
| **Microsoft Sentinel** | SIEM en la nube con consultas KQL integradas y reglas analíticas para detección de movimiento lateral por DCOM |
| **Sigma** | Formato de reglas de detección independiente del fabricante para reglas portables de DCOM |
| **Zeek** | Monitor de seguridad de red para análisis del protocolo DCE-RPC y monitoreo del tráfico del asignador de puntos finales RPC |
| **Atomic Red Team** | Framework de pruebas MITRE ATT&CK con pruebas atómicas T1021.003 para validar cobertura de detección DCOM |
| **Impacket (dcomexec.py)** | Herramienta de ejecución DCOM basada en Python utilizada por atacantes y red teamers para probar movimiento lateral por DCOM |
| **CIMSession / PowerShell** | Herramientas nativas de Windows para instanciación de objetos DCOM empleadas tanto en administración legítima como en ataques |

## Escenarios Comunes

### Escenario 1: Movimiento Lateral mediante MMC20.Application hacia Servidor de Archivos

**Contexto**: Un analista del SOC recibe una alerta de `mmc.exe` generando `cmd.exe` en un servidor de archivos (`10.10.20.50`) a las 03:22 UTC. No hay actividad administrativa programada a esa hora.

**Enfoque**:
1. Consultar el Event ID 1 de Sysmon en `10.10.20.50`: confirmar que `mmc.exe` (padre: `svchost.exe -k DcomLaunch`) generó `cmd.exe` con la línea de comandos `/c net user /domain > C:\temp\users.txt`
2. Consultar el Event ID 3 de Sysmon en `10.10.20.50`: identificar una conexión TCP entrante en el puerto 135 desde `10.10.5.30` a las 03:22:01, seguida de una conexión a puerto alto a las 03:22:02
3. Correlacionar el Event ID 4624 en `10.10.20.50`: encontrar `LogonType 3` desde `10.10.5.30` a las 03:22:00 con credenciales de administrador
4. Investigar `10.10.5.30`: buscar indicadores de compromiso; se hallan artefactos de Mimikatz en memoria y evidencia de volcado de credenciales a las 03:15
5. Rastrear la cadena de ataque: compromiso inicial por phishing a las 02:45, robo de credenciales a las 03:15, movimiento lateral por DCOM a las 03:22
6. Contener: aislar `10.10.5.30` y `10.10.20.50`, forzar el restablecimiento de contraseña de la cuenta administrativa comprometida y bloquear RPC entrante desde subredes no administrativas

**Errores Comunes**:
- Descartar la actividad de `mmc.exe` como administración legítima sin revisar el proceso padre ni la línea de comandos
- No correlacionar el inicio de sesión de red (4624) con la creación del proceso para identificar el host de origen real
- No investigar el host de origen en busca de indicadores de compromiso inicial

### Escenario 2: Movimiento Lateral Sigiloso mediante ShellWindows

**Contexto**: Durante un threat hunt, un analista consulta procesos `explorer.exe` que generan `cmd.exe` en controladores de dominio y encuentra varias instancias en `DC01` sin sesiones interactivas iniciadas.

**Enfoque**:
1. Verificar la ausencia de sesiones interactivas: consultar Event ID 4624 `LogonType 2` o `10` en `DC01`; no se encuentra ninguna durante la ventana de tiempo
2. Consultar el Event ID 1 de Sysmon: `explorer.exe` genera `cmd.exe` con comandos de PowerShell codificados a las 14:05, 14:12 y 14:18
3. Decodificar PowerShell: revela comandos de reconocimiento (`Get-ADUser`, `Get-ADGroup`, `Get-ADComputer`)
4. Consultar el Event ID 3 de Sysmon: conexiones RPC entrantes desde `10.10.3.15` preceden cada creación de proceso
5. Identificar el patrón ShellWindows: no se crea ningún nuevo proceso `mmc.exe` ni `dllhost.exe`; los comandos se ejecutan a través del `explorer.exe` existente, lo que coincide con abuso DCOM de ShellWindows/ShellBrowserWindow
6. Investigar `10.10.3.15`: estación de trabajo comprometida con artefactos de beacon de Cobalt Strike

**Errores Comunes**:
- Pasar por alto el ataque porque ShellWindows no crea un proceso de servidor COM independiente; requiere monitorear procesos secundarios de `explorer.exe`
- No tener configurado el Event ID 3 de Sysmon para capturar conexiones de red de `explorer.exe`
- Filtrar `explorer.exe` como proceso padre legítimo sin considerar el contexto de servidor

## Formato de Salida

```
Hunt ID: TH-DCOM-[DATE]-[SEQ]
Alert Severity: High
MITRE Technique: T1021.003 (Remote Services: DCOM)

Source Host: [IP/Hostname of attacker's machine]
Target Host: [IP/Hostname where DCOM executed]
DCOM Object: [MMC20.Application | ShellWindows | ShellBrowserWindow]
CLSID: [COM object class identifier]

Process Chain:
  Parent: [svchost.exe -k DcomLaunch | explorer.exe | mmc.exe]
  Child:  [cmd.exe | powershell.exe | ...]
  Command Line: [Full command executed]

Network Indicators:
  RPC Connection: [Source IP]:port -> [Target IP]:135 at [timestamp]
  DCOM Port: [Source IP]:port -> [Target IP]:[high-port] at [timestamp]

Authentication Context:
  Event 4624: LogonType 3 from [Source IP] at [timestamp]
  Account: [Domain\Username]
  Logon ID: [Logon session identifier]

Risk Assessment: [Critical/High/Medium]
Recommended Action: [Isolate, investigate source, reset credentials, restrict DCOM]
```
