---
name: caza-de-amenazas-con-elastic-siem
description: 'Realiza caza proactiva de amenazas en Elastic Security SIEM utilizando consultas
  KQL/EQL, reglas de detección e investigación con Timeline para identificar amenazas que evaden
  la detección automatizada. Úsese cuando los equipos SOC necesiten buscar técnicas específicas
  de ATT&CK, investigar comportamientos anómalos o validar brechas de cobertura de detección
  con Elasticsearch y Kibana Security.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- elastic
- siem
- caza-amenazas
- kql
- eql
- mitre-attack
- kibana
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
- T1027
---
# Realización de caza de amenazas con Elastic SIEM

## Cuándo usar

Use esta habilidad cuando:
- Los equipos SOC necesiten buscar proactivamente amenazas no detectadas por las reglas existentes
- Los informes de inteligencia de amenazas describan nuevas TTPs que requieran validación contra datos históricos
- Los ejercicios de Red Team revelen brechas de detección que requieran desarrollar consultas de caza
- La cadencia periódica de caza requiera investigaciones estructuradas basadas en hipótesis

**No usar** para triaje de alertas en tiempo real — eso pertenece a la cola de alertas de Elastic Security con reglas de detección automatizadas.

## Requisitos previos

- Elastic Security 8.x+ con la aplicación Security habilitada en Kibana
- Ingestión de datos mediante Elastic Agent (integración Endpoint Security) o Beats (Winlogbeat, Filebeat, Packetbeat)
- Datos normalizados a los mapeos de campos de Elastic Common Schema (ECS)
- Rol de usuario con `kibana_security_solution` y acceso `read` a los índices relevantes
- Conocimiento del marco MITRE ATT&CK para la generación de hipótesis

## Flujo de trabajo

### Paso 1: Desarrollar la hipótesis de caza

Comience con una hipótesis basada en inteligencia de amenazas, una técnica de ATT&CK o una anomalía:

**Ejemplo de hipótesis**: "Los atacantes están utilizando binarios living-off-the-land (LOLBins) para ejecución, específicamente certutil.exe para descargar archivos (T1105 — Ingress Tool Transfer)."

Defina el alcance:
- **Fuentes de datos**: `logs-endpoint.events.process-*`, `logs-windows.sysmon_operational-*`
- **Rango de tiempo**: Últimos 30 días
- **Indicadores esperados**: certutil.exe con las banderas `-urlcache`, `-split` o `-decode`

### Paso 2: Cazar usando KQL en Discover

Abra Kibana Discover y consulte con KQL (Kibana Query Language):

```kql
process.name: "certutil.exe" and process.args: ("-urlcache" or "-split" or "-decode" or "-encode" or "-verifyctl")
```

Refine para excluir usos legítimos conocidos:

```kql
process.name: "certutil.exe"
  and process.args: ("-urlcache" or "-split" or "-decode")
  and not process.parent.name: ("sccm*.exe" or "ccmexec.exe")
  and not user.name: "SYSTEM"
```

Para caza basada en PowerShell con comandos codificados (T1059.001):

```kql
process.name: "powershell.exe"
  and process.args: ("-enc" or "-encodedcommand" or "-e " or "frombase64string" or "iex" or "invoke-expression")
  and not process.parent.executable: "C:\\Windows\\System32\\svchost.exe"
```

### Paso 3: Usar EQL para detección de secuencias

Elastic Event Query Language (EQL) permite buscar secuencias de ataque de múltiples pasos:

**Detectar anomalías de procesos padre-hijo (T1055 — Process Injection):**

```eql
sequence by host.name with maxspan=5m
  [process where event.type == "start" and process.name == "explorer.exe"]
  [process where event.type == "start" and process.parent.name == "explorer.exe"
    and process.name in ("cmd.exe", "powershell.exe", "rundll32.exe", "regsvr32.exe")]
```

**Detectar secuencia de volcado de credenciales (T1003):**

```eql
sequence by host.name with maxspan=2m
  [process where event.type == "start"
    and process.name in ("procdump.exe", "procdump64.exe", "rundll32.exe", "taskmgr.exe")
    and process.args : "*lsass*"]
  [file where event.type == "creation"
    and file.extension in ("dmp", "dump", "bin")]
```

**Detectar movimiento lateral vía PsExec (T1021.002):**

```eql
sequence by source.ip with maxspan=1m
  [authentication where event.outcome == "success" and winlog.logon.type == "Network"]
  [process where event.type == "start"
    and process.name == "psexesvc.exe"]
```

### Paso 4: Investigar con Elastic Security Timeline

Cree una investigación Timeline en Elastic Security para análisis colaborativo:

1. Navegue a **Security > Timelines > Create new timeline**
2. Agregue eventos desde las consultas de caza usando "Add to timeline" en Discover
3. Fije los eventos críticos y agregue notas de investigación
4. Utilice la barra de consulta de Timeline para filtrado adicional:

```kql
host.name: "WORKSTATION-042" and event.category: ("process" or "network" or "file")
```

Agregue columnas para los campos clave: `@timestamp`, `event.action`, `process.name`, `process.args`, `user.name`, `source.ip`, `destination.ip`

### Paso 5: Construir reglas de detección a partir de los hallazgos

Convierta las consultas de caza exitosas en reglas de detección de Elastic:

```json
{
  "name": "Certutil Download Activity",
  "description": "Detects certutil.exe used for file download, a common LOLBin technique",
  "risk_score": 73,
  "severity": "high",
  "type": "eql",
  "query": "process where event.type == \"start\" and process.name == \"certutil.exe\" and process.args : (\"-urlcache\", \"-split\", \"-decode\") and not process.parent.name : (\"ccmexec.exe\", \"sccm*.exe\")",
  "threat": [
    {
      "framework": "MITRE ATT&CK",
      "tactic": {
        "id": "TA0011",
        "name": "Command and Control"
      },
      "technique": [
        {
          "id": "T1105",
          "name": "Ingress Tool Transfer"
        }
      ]
    }
  ],
  "tags": ["Hunting", "LOLBins", "T1105"],
  "interval": "5m",
  "from": "now-6m",
  "enabled": true
}
```

Despliegue a través de la API de Elastic Security:

```bash
curl -X POST "https://kibana:5601/api/detection_engine/rules" \
  -H "kbn-xsrf: true" \
  -H "Content-Type: application/json" \
  -H "Authorization: ApiKey YOUR_API_KEY" \
  -d @certutil_rule.json
```

### Paso 6: Agregar y visualizar hallazgos

Cree un panel de caza con agregaciones:

```json
GET logs-endpoint.events.process-*/_search
{
  "size": 0,
  "query": {
    "bool": {
      "must": [
        {"term": {"process.name": "certutil.exe"}},
        {"range": {"@timestamp": {"gte": "now-30d"}}}
      ]
    }
  },
  "aggs": {
    "by_host": {
      "terms": {"field": "host.name", "size": 20},
      "aggs": {
        "by_user": {
          "terms": {"field": "user.name", "size": 10}
        },
        "by_args": {
          "terms": {"field": "process.args", "size": 10}
        }
      }
    }
  }
}
```

### Paso 7: Documentar la caza y cerrar el ciclo

Registre los hallazgos en un informe estructurado de caza y actualice la cobertura de detección:

- Hipótesis validada o refutada
- IOCs y hosts afectados descubiertos
- Reglas de detección creadas o actualizadas
- Capa de ATT&CK Navigator actualizada con la nueva cobertura
- Recomendaciones para mejoras en los controles de seguridad

## Conceptos clave

| Término | Definición |
|---------|------------|
| **KQL** | Kibana Query Language — sintaxis de consulta simplificada para filtrar datos en Kibana Discover y paneles |
| **EQL** | Event Query Language — lenguaje de consulta consciente de secuencias de Elastic para detectar patrones de ataque de múltiples pasos |
| **ECS** | Elastic Common Schema — convención estandarizada de nombres de campos que permite la correlación entre fuentes |
| **Timeline** | Espacio de trabajo de investigación de Elastic Security para análisis y anotación colaborativa de eventos |
| **Caza basada en hipótesis** | Enfoque estructurado que parte de una teoría sobre el comportamiento del atacante, probada contra datos de telemetría |
| **LOLBins** | Living Off the Land Binaries — herramientas legítimas de Windows (certutil, mshta, rundll32) abusadas por atacantes |

## Herramientas y sistemas

- **Elastic Security**: Plataforma SIEM construida sobre Elasticsearch con reglas de detección, Timeline y gestión de casos
- **Elastic Agent**: Agente unificado de recolección de datos que reemplaza a Beats para telemetría de endpoints y red
- **Elastic Endpoint Security**: Capacidades EDR integradas en Elastic Agent para monitoreo de procesos, archivos y red
- **ATT&CK Navigator**: Herramienta de MITRE para rastrear la cobertura de detección y caza en la matriz ATT&CK

## Escenarios comunes

- **Abuso de LOLBins**: Cazar ejecuciones de `mshta.exe`, `regsvr32.exe`, `rundll32.exe`, `certutil.exe` con argumentos sospechosos
- **Mecanismos de persistencia**: Consultar creación de tareas programadas, modificación de claves Run del registro y suscripciones WMI
- **Beaconing C2**: Analizar datos de flujo de red en busca de conexiones salientes periódicas con intervalos consistentes
- **Preparación de datos (Data Staging)**: Cazar compresión masiva de archivos (7z, rar, zip) seguida de transferencias salientes
- **Manipulación de cuentas**: Buscar creación de usuarios con `net.exe`, cambios de membresía en grupos o restablecimientos de contraseñas por usuarios no administradores

## Formato de salida

```
THREAT HUNT REPORT — TH-2024-012
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Hypothesis:   Attackers using certutil.exe for tool download (T1105)
Period:       2024-02-15 to 2024-03-15
Data Sources: Elastic Endpoint (process events), Sysmon

Findings:
  Total certutil executions:     342
  With -urlcache flag:           12 (3.5%)
  Suspicious (non-SCCM):        3 confirmed anomalous

Affected Hosts:
  WORKSTATION-042 (Finance)  — certutil downloading payload.exe from external IP
  SERVER-DB-03 (Database)    — certutil decoding base64 encoded binary
  LAPTOP-EXEC-07 (Executive) — certutil downloading script from Pastebin

Actions Taken:
  [DONE] 3 hosts isolated for forensic investigation
  [DONE] Detection rule "Certutil Download Activity" deployed (ID: elastic-th012)
  [DONE] ATT&CK Navigator updated: T1105 coverage = GREEN

Verdict:      HYPOTHESIS CONFIRMED — 3 true positive findings escalated to IR
```
