---
name: analizando-registros-de-seguridad-con-splunk
description: 'Utiliza Splunk Enterprise seguridad y SPL (Lenguaje de Procesamiento de Búsqueda)
  para investigar incidentes de seguridad mediante correlación de registros, reconstrucción de cronología,
  y detección de anomalías. Cubre análisis de registros de eventos de Windows, firewalls, proxies, autenticaciones
  y datos de exfiltración. Activa para solicitudes que involucren investigación en Splunk,
  consultas SPL, análisis de registros SIEM, correlación de eventos de seguridad o investigación basada en logs
  de incidentes.

  '
domain: ciberseguridad
subdomain: respuesta-a-incidencias
tags:
- splunk
- SPL
- SIEM
- analisis-de-registros
- monitoreo-de-seguridad
mitre_attack:
- T1110
- T1550.002
- T1021.001
- T1059.001
- T1003.001
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
d3fend_techniques:
- Denegación de ejecutables por lista negra
- Aislamiento de ejecución
- Validación de consistencia de metadatos de archivos
- Conversión del formato de contenido
- Análisis de contenido de archivos
nist_ai_rmf:
- MEDIDA-2.7
- MAPA-5.1
- GESTIÓN-2.4
- GESTIÓN-3.1
- MEDIDA-3.1
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---
# análisis de registros de seguridad con Splunk

## Cuándo usarlo

- Investigar un incidente de seguridad que requiera correlación entre múltiples fuentes de registros
- Buscar actividad del adversario mediante TTPs y IOCs conocidos
- Construir reglas de detección para patrones específicos de ataques
- Reconstruir la cronología de un incidente a partir de fuentes de registro dispersas
- Analizar anomalías en autenticaciones, movimiento lateral o patrones de exfiltración de datos

**No usar** para análisis en tiempo real a nivel de paquetes; utilizar Wireshark o Zeek para análisis completo de captura de paquetes.

## Requisitos previos

- Splunk Enterprise o Splunk Cloud con la aplicación Enterprise Security (ES) instalada
- Fuentes de registros ingeridas: registros de eventos de Windows (mediante Splunk Universal Forwarder o WEF), firewall, proxy, DNS, EDR, gateway de correo electrónico
- Modelos de datos CIM (Common Information Model) configurados para nombres de campos normalizados
- Proficiencia intermedia o superior en SPL
- Acceso basado en roles con capacidades `search` y `accelerate_search` en Splunk

## Flujo de trabajo

### Paso 1: Definir el alcance de la investigación en Splunk

Define parámetros de búsqueda basados en datos de triaje del incidente:

```spl
| Set initial investigation scope
index=windows OR index=firewall OR index=proxy
  earliest="2025-11-14T00:00:00" latest="2025-11-16T00:00:00"
  (host="WKSTN-042" OR src_ip="10.1.5.42" OR user="jsmith")
| stats count by index, sourcetype, host
| sort -count
```

Esta consulta establece qué fuentes de registros contienen datos pertinentes para el período de tiempo y activos afectados de la investigación.

### Paso 2: Analizar eventos de autenticación

Investiga patrones sospechosos de autenticación mediante registros de seguridad de Windows:

```spl
| Detect brute force and credential stuffing
index=windows sourcetype="WinEventLog:Security" EventCode=4625
  earliest=-24h
| stats count as failed_attempts, values(src_ip) as source_ips,
  dc(src_ip) as unique_sources by TargetUserName
| where failed_attempts > 10
| sort -failed_attempts

| Detect pass-the-hash (Logon Type 9 - NewCredentials)
index=windows sourcetype="WinEventLog:Security" EventCode=4624
  Logon_Type=9
| table _time, host, TargetUserName, src_ip, LogonProcessName

| Detect lateral movement via RDP
index=windows sourcetype="WinEventLog:Security" EventCode=4624
  Logon_Type=10
| stats count, values(host) as targets by TargetUserName, src_ip
| where count > 3
| sort -count
```

### Paso 3: Rastrear cadenas de ejecución de procesos

Usa registros de Sysmon para reconstruir cadenas de ejecución de procesos:

```spl
| Process creation with parent chain (Sysmon Event ID 1)
index=sysmon EventCode=1 host="WKSTN-042"
  earliest="2025-11-15T14:00:00" latest="2025-11-15T15:00:00"
| table _time, ParentImage, ParentCommandLine, Image, CommandLine, User, Hashes
| sort _time

| Detect suspicious PowerShell execution
index=sysmon EventCode=1 Image="*\\powershell.exe"
  (CommandLine="*-enc*" OR CommandLine="*-encodedcommand*"
   OR CommandLine="*downloadstring*" OR CommandLine="*iex*")
| table _time, host, User, ParentImage, CommandLine
| sort _time

| Detect LSASS credential dumping
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
  GrantedAccess=0x1010
| table _time, host, SourceImage, SourceUser, GrantedAccess
```

### Paso 4: Analizar actividad de red

Correlacionar registros de red con eventos de endpoint:

```spl
| Detect C2 beaconing pattern
index=proxy OR index=firewall dest_ip="185.220.101.42"
| timechart span=1m count by src_ip
| where count > 0

| Detect DNS tunneling (high query volume to single domain)
index=dns
| rex field=query "(?<subdomain>[^\.]+)\.(?<domain>[^\.]+\.[^\.]+)$"
| stats count, avg(len(query)) as avg_query_len by domain, src_ip
| where count > 500 AND avg_query_len > 40
| sort -count

| Detect large data transfers (potential exfiltration)
index=proxy action=allowed
| stats sum(bytes_out) as total_bytes by src_ip, dest_ip, dest_host
| eval total_MB=round(total_bytes/1024/1024,2)
| where total_MB > 100
| sort -total_MB
```

### Paso 5: Construir la cronología del incidente

Reconstruye una cronología unificada a través de todas las fuentes de registro:

```spl
| Unified incident timeline
index=windows OR index=sysmon OR index=proxy OR index=firewall
  (host="WKSTN-042" OR src_ip="10.1.5.42" OR user="jsmith")
  earliest="2025-11-15T14:00:00" latest="2025-11-15T16:00:00"
| eval event_summary=case(
    sourcetype=="WinEventLog:Security" AND EventCode==4624, "Logon: ".TargetUserName." from ".src_ip,
    sourcetype=="WinEventLog:Security" AND EventCode==4625, "Failed logon: ".TargetUserName,
    sourcetype=="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" AND EventCode==1,
      "Process: ".Image." by ".User,
    sourcetype=="proxy", "Web: ".http_method." ".url,
    1==1, sourcetype.": ".EventCode)
| table _time, sourcetype, host, event_summary
| sort _time
```

### Paso 6: Crear reglas de detección

Convertir hallazgos de investigación en búsquedas persistentes de correlación en Splunk:

```spl
| Correlation search: PowerShell spawned by Office applications
index=sysmon EventCode=1
  Image="*\\powershell.exe"
  (ParentImage="*\\winword.exe" OR ParentImage="*\\excel.exe"
   OR ParentImage="*\\outlook.exe")
| eval severity="high"
| eval mitre_technique="T1059.001"
| collect index=notable_events
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **SPL (Lenguaje de Procesamiento de Búsqueda)** | Lenguaje de consulta de Splunk para buscar, filtrar, transformar y visualizar datos de máquinas |
| **CIM (Modelo de Información Común)** | Estándar de normalización de campos de Splunk que mapea nombres específicos del proveedor a nombres comunes para consultas transversales |
| **Evento notable** | Un evento en Splunk Enterprise Security marcado para revisión por analistas basado en coincidencia con una búsqueda de correlación |
| **Modelo de datos** | Representación estructurada de datos indexados en Splunk que permite búsquedas aceleradas y análisis basado en pivote |
| **Fuentetype** | Etiqueta de clasificación en Splunk que define el formato y reglas de parsing para un tipo específico de registro |
| **Búsqueda de correlación** | Búsqueda programada de Splunk que se ejecuta continuamente y genera eventos notables cuando se cumplen condiciones |
| **Timechart** | Comando SPL que crea visualizaciones en serie temporal para identificar patrones, anomalías y tendencias |

## Herramientas & sistemas

- **Splunk Enterprise Security (ES)**: Aplicación premium de SIEM que proporciona búsquedas de correlación, alertas basadas en riesgo y entorno de investigación
- **Splunk SOAR**: Plataforma de orquestación integrada con Splunk ES para playbooks automatizados de respuesta
- **Sysmon**: Herramienta de supervisión de Microsoft que proporciona telemetría detallada de procesos, red y cambios de archivos ingerida en Splunk
- **Splunk Attack Analyzer**: Análisis automatizado de amenazas que detonan archivos y URLs sospechosos, alimentando resultados en Splunk
- **BOSS del SOC (BOTS)**: Conjunto de datos de entrenamiento de SANS/Splunk para practicar consultas SPL de investigación de incidentes

## Escenarios comunes

### Escenario: Investigación de credencial stuffing que lleva a una toma de cuenta

**Contexto**: Las operaciones de seguridad reciben una alerta sobre múltiples logins exitosos a una sola cuenta desde IPs geográficamente dispersas, dentro de un período de 30 minutos.

**Enfoque**:
1. Consultar evento ID 4624 para la cuenta afectada para mapear todas las fuentes de login y tiempos
2. Correlacionar IPs de login contra feeds de inteligencia de amenazas mediante una tabla de lookup en Splunk
3. Comprobar registros de proxy para actividad sospechosa durante sesiones autenticadas
4. Buscar movimiento lateral desde la cuenta comprometida (evento ID 4624 Tipo 3 a otros hosts)
5. Construir una cronología que muestre intentos de credencial stuffing, login exitoso y actividad posterior al compromiso
6. Crear una búsqueda de correlación para detectar patrones similares en otras cuentas

**Errores comunes**:
- Buscar solo los últimos 24 horas cuando el credencial stuffing pudo haber ocurrido hace semanas
- No verificar registros de VPN que podrían mostrar la misma cuenta autenticándose desde distancias imposibles de viaje
- Fallar al normalizar timestamps entre fuentes de registro en diferentes zonas horarias

## Formato de salida

```
SPLUNK INVESTIGATION REPORT
============================
Incident:        INC-2025-1547
Analyst:         [Name]
Investigation Period: 2025-11-14 00:00 UTC - 2025-11-16 00:00 UTC

SEARCH SCOPE
Indexes:         windows, sysmon, proxy, firewall, dns
Hosts:           WKSTN-042, SRV-FILE01
Users:           jsmith, svc-backup
Source IPs:      10.1.5.42, 10.1.10.15

KEY FINDINGS
1. [timestamp] - Initial compromise via phishing (Sysmon Event 1)
2. [timestamp] - C2 established (proxy logs, beacon pattern detected)
3. [timestamp] - Credential theft (Sysmon Event 10, LSASS access)
4. [timestamp] - Lateral movement to SRV-FILE01 (Event 4624 Type 3)
5. [timestamp] - Data staging and exfiltration (proxy bytes_out anomaly)

SPL QUERIES USED
[numbered list of key queries with descriptions]

DETECTION GAPS IDENTIFIED
- No Sysmon deployed on SRV-FILE01 (blind spot)
- Proxy logs missing SSL inspection for C2 domain
- PowerShell ScriptBlock logging not enabled

RECOMMENDED DETECTIONS
1. Correlation search for Office-spawned PowerShell
2. Threshold alert for LSASS access patterns
3. Behavioral rule for beacon-interval network traffic
```