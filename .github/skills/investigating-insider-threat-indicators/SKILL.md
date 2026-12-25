---
name: investigacion-de-indicadores-de-amenazas-internas
description: 'Investiga indicadores de amenazas internas, incluidos intentos de exfiltración de datos, patrones de acceso no autorizado, infracciones de políticas y comportamientos previos a la salida mediante analítica SIEM, alertas DLP y correlación con datos de RR. HH. Úsese cuando los equipos SOC reciban derivaciones de amenazas internas desde RR. HH., detecten movimiento anómalo de datos por parte de empleados o necesiten construir cronologías de investigación para posibles amenazas internas.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- amenaza-interna
- exfiltracion-de-datos
- dlp
- ueba
- investigacion
- correlacion-rrhh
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
- T1048
---

# Investigación de Indicadores de Amenazas Internas

## Cuándo utilizarlo

Utiliza esta habilidad cuando:
- RR. HH. derive a un empleado saliente para su monitoreo durante el período de preaviso
- Las alertas DLP indiquen descargas masivas de datos o transferencias a almacenamiento personal
- UEBA detecte patrones de acceso anómalos que se desvían significativamente de las líneas base de sus pares
- La dirección reporte inquietudes sobre un empleado que accede a datos sensibles fuera de su rol

**No utilizar** sin la debida autorización legal — las investigaciones de amenazas internas deben coordinarse con los equipos de RR. HH., Legal y Privacidad antes de iniciar el monitoreo.

## Requisitos previos

- Autorización legal y derivación de RR. HH. que documente la justificación de la investigación
- SIEM con fuentes de registros de DLP, endpoint, correo electrónico, proxy y autenticación
- Sistema de Prevención de Pérdida de Datos (DLP) (Microsoft Purview, Symantec, Forcepoint) con alertas de políticas
- Capacidad de monitoreo en endpoints (EDR con registro de USB/medios extraíbles)
- Flujo de datos de RR. HH. que proporcione estado laboral, fechas de preaviso y permisos de acceso
- Procedimientos de cadena de custodia para la preservación de evidencia

## Flujo de trabajo

### Paso 1: Establecer el Alcance de la Investigación y la Autorización Legal

Antes de iniciar cualquier monitoreo, asegura la autorización adecuada:

```
INSIDER THREAT INVESTIGATION AUTHORIZATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Case ID:           IT-2024-0089
Subject:           [Employee Name] — [Department]
Authorized By:     [CISO / General Counsel]
Referral Source:   HR — Employee submitted resignation, 2-week notice
Justification:     Employee has access to trade secrets and customer PII
Scope:             Email, file access, USB, cloud storage, printing
Duration:          2024-03-15 to 2024-03-29 (notice period)
Privacy Review:    Completed — compliant with acceptable use policy
```

### Paso 2: Construir la Cronología de Actividad desde el SIEM

Consulta toda la actividad del sujeto de investigación:

```spl
index=* (user="jsmith" OR src_user="jsmith" OR sender="jsmith@company.com"
         OR SubjectUserName="jsmith")
earliest="2024-03-01" latest=now
| eval event_category = case(
    sourcetype LIKE "%dlp%", "DLP",
    sourcetype LIKE "%proxy%", "Web Access",
    sourcetype LIKE "%email%", "Email",
    sourcetype LIKE "%WinEventLog%", "Endpoint",
    sourcetype LIKE "%o365%", "Cloud",
    sourcetype LIKE "%vpn%", "VPN",
    sourcetype LIKE "%badge%", "Physical Access",
    1=1, sourcetype
  )
| stats count by event_category, sourcetype, _time
| timechart span=1d count by event_category
```

### Paso 3: Detectar Indicadores de Exfiltración de Datos

**Descargas Masivas de Archivos (SharePoint/OneDrive):**

```spl
index=o365 sourcetype="o365:management:activity" Operation IN ("FileDownloaded", "FileSynced")
UserId="jsmith@company.com" earliest=-30d
| stats count AS downloads, sum(eval(if(isnotnull(FileSize), FileSize, 0))) AS total_bytes,
        dc(SourceFileName) AS unique_files
  by UserId, SiteUrl, _time
| bin _time span=1d
| eval total_gb = round(total_bytes / 1073741824, 2)
| where downloads > 50 OR total_gb > 1
| sort - total_gb
```

**Uso de USB/Medios Extraíbles:**

```spl
index=sysmon EventCode=1 Computer="WORKSTATION-JSMITH"
(CommandLine="*removable*" OR CommandLine="*usb*"
 OR Image="*\\xcopy*" OR Image="*\\robocopy*")
| table _time, Computer, User, Image, CommandLine
| append [
    search index=endpoint sourcetype="endpoint:device_connect"
    user="jsmith" device_type="removable"
    | table _time, user, device_name, device_serial, action
  ]
| sort _time
```

**Exfiltración Basada en Correo Electrónico:**

```spl
index=email sourcetype="o365:messageTrace"
SenderAddress="jsmith@company.com"
| eval is_external = if(match(RecipientAddress, "@company\.com$"), 0, 1)
| eval has_attachment = if(isnotnull(AttachmentName), 1, 0)
| stats count AS total_emails,
        sum(is_external) AS external_emails,
        sum(has_attachment) AS with_attachments,
        sum(eval(if(is_external=1 AND has_attachment=1, 1, 0))) AS external_with_attach,
        sum(Size) AS total_size_bytes
  by SenderAddress
| eval external_attach_pct = round(external_with_attach / total_emails * 100, 1)
| eval total_size_mb = round(total_size_bytes / 1048576, 1)
```

**Detección de Carga a Almacenamiento en la Nube:**

```spl
index=proxy user="jsmith"
(dest IN ("*dropbox.com", "*drive.google.com", "*onedrive.live.com",
          "*box.com", "*wetransfer.com", "*mega.nz")
 OR category="cloud-storage")
http_method=POST
| stats count AS uploads, sum(bytes_out) AS total_uploaded
  by user, dest, category
| eval uploaded_mb = round(total_uploaded / 1048576, 1)
| sort - uploaded_mb
```

### Paso 4: Analizar Anomalías en Patrones de Acceso

**Acceso a Sistemas Sensibles Fuera del Alcance Normal:**

```spl
index=auth user="jsmith" action=success earliest=-30d
| stats dc(app) AS unique_apps, values(app) AS apps_accessed by user
| join user type=left [
    | inputlookup role_app_mapping.csv
    | search role="Financial Analyst"
    | stats values(authorized_app) AS authorized_apps by role
    | eval user="jsmith"
  ]
| eval unauthorized = mvfilter(NOT match(apps_accessed, mvjoin(authorized_apps, "|")))
| where isnotnull(unauthorized)
| table user, unauthorized, authorized_apps
```

**Actividad Fuera de Horario y en Fines de Semana:**

```spl
index=* user="jsmith" earliest=-30d
| eval hour = tonumber(strftime(_time, "%H"))
| eval is_offhours = if(hour < 7 OR hour > 19, 1, 0)
| eval day = strftime(_time, "%A")
| eval is_weekend = if(day IN ("Saturday", "Sunday"), 1, 0)
| stats count AS total, sum(is_offhours) AS offhours, sum(is_weekend) AS weekend by user
| eval offhours_pct = round(offhours / total * 100, 1)
| eval weekend_pct = round(weekend / total * 100, 1)
```

### Paso 5: Correlacionar con Datos de RR. HH. y Seguridad Física

**Comparar actividad con la cronología de renuncia:**

```spl
| makeresults
| eval user="jsmith",
       resignation_date="2024-03-15",
       last_day="2024-03-29",
       access_revocation="2024-03-29 17:00"
| join user [
    search index=* user="jsmith" earliest=-90d
    | bin _time span=1d
    | stats count AS daily_events, dc(sourcetype) AS data_sources by user, _time
  ]
| eval phase = case(
    _time < relative_time(now(), "-30d"), "Normal (Pre-Resignation)",
    _time >= strptime(resignation_date, "%Y-%m-%d") AND _time <= strptime(last_day, "%Y-%m-%d"),
      "Notice Period",
    1=1, "Transition"
  )
| chart avg(daily_events) AS avg_events by phase
```

**Correlación de Tarjeta/Acceso Físico:**

```spl
index=badge_access employee_id="jsmith" earliest=-30d
| stats count AS badge_events, values(door_name) AS doors_accessed,
        earliest(_time) AS first_badge, latest(_time) AS last_badge by employee_id
| eval areas = mvcount(doors_accessed)
```

### Paso 6: Preservar Evidencia y Documentar Hallazgos

Mantén la cadena de custodia para toda la evidencia recopilada:

```python
import hashlib
import json
from datetime import datetime

evidence_log = {
    "case_id": "IT-2024-0089",
    "investigator": "soc_analyst_tier2",
    "collection_time": datetime.utcnow().isoformat(),
    "items": [
        {
            "item_id": "EV-001",
            "description": "Splunk export — all user activity 2024-03-01 to 2024-03-15",
            "file": "jsmith_activity_export.csv",
            "sha256": hashlib.sha256(open("jsmith_activity_export.csv", "rb").read()).hexdigest(),
            "collected_by": "analyst_doe",
            "collection_method": "Splunk search export"
        },
        {
            "item_id": "EV-002",
            "description": "DLP alert details — 47 policy violations",
            "file": "dlp_alerts_jsmith.json",
            "sha256": hashlib.sha256(open("dlp_alerts_jsmith.json", "rb").read()).hexdigest(),
            "collected_by": "analyst_doe",
            "collection_method": "Microsoft Purview export"
        }
    ]
}

with open(f"evidence_log_{evidence_log['case_id']}.json", "w") as f:
    json.dump(evidence_log, f, indent=2)
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Amenaza Interna** | Riesgo planteado por individuos con acceso legítimo que hacen un uso indebido del mismo con fines no autorizados |
| **Exfiltración de Datos** | Transferencia no autorizada de datos fuera de la organización mediante correo, USB, nube u otros canales |
| **DLP** | Prevención de Pérdida de Datos — tecnología que monitorea y bloquea transferencias de datos no autorizadas según políticas de contenido |
| **Supervisión del Período de Preaviso** | Vigilancia reforzada de empleados salientes durante la ventana entre su renuncia y su salida |
| **Cadena de Custodia** | Procedimientos documentados de manejo de evidencia que garantizan su integridad forense para posibles procesos legales |
| **Violación de Necesidad de Saber** | Acceso a información o sistemas más allá de lo requerido para el rol o las tareas actuales de un empleado |

## Herramientas y Sistemas

- **Microsoft Purview (anteriormente DLP)**: Plataforma de clasificación y prevención de pérdida de datos que monitorea endpoints, correo electrónico y almacenamiento en la nube
- **Splunk UBA**: Analítica de comportamiento de usuarios que detecta patrones de amenaza interna mediante detección de anomalías basada en ML
- **Forcepoint Insider Threat**: Plataforma dedicada a la detección de amenazas internas con indicadores de comportamiento y puntuación de riesgo
- **DTEX InTERCEPT**: Detección de amenazas internas basada en endpoints centrada en la recopilación de metadatos de actividad de usuario
- **Code42 Incydr**: Plataforma de detección de riesgo de datos especializada en monitorear la exfiltración de archivos en endpoints y la nube

## Escenarios comunes

- **Empleado Saliente**: Descarga masiva de listas de clientes y hojas de ruta de productos durante el período de preaviso de dos semanas
- **Empleado Descontento**: Tras una evaluación de desempeño negativa, un empleado accede a datos salariales ejecutivos ajenos a su rol
- **Exceso de Alcance de Contratista**: Consultor externo que accede a sistemas fuera del alcance contratado y descarga código fuente
- **Uso Indebido de Cuenta**: Empleado que comparte credenciales con un tercero no autorizado para inteligencia competitiva
- **Indicador de Sabotaje**: Administrador de TI que crea cuentas traseras y modifica configuraciones del sistema antes de su salida

## Formato de salida

```
INSIDER THREAT INVESTIGATION REPORT — IT-2024-0089
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Subject:      jsmith (Financial Analyst, Finance Dept)
Period:       2024-03-01 to 2024-03-15
Status:       Employee resigned 2024-03-15, last day 2024-03-29

Key Findings:
  [HIGH]  3,847 files downloaded from SharePoint (12.4 GB) — 10x peer average
  [HIGH]  USB device connected 14 times during notice period (0 times prior month)
  [HIGH]  187 emails with attachments sent to personal Gmail
  [MEDIUM] After-hours activity increased 340% during notice period
  [MEDIUM] Accessed HR salary database 3 times (not authorized for role)

Timeline:
  Mar 01-14:  Normal activity baseline (avg 150 events/day)
  Mar 15:     Resignation submitted (activity spike to 890 events)
  Mar 16-17:  Weekend access — 2,100 SharePoint downloads
  Mar 18:     USB device first connected, DLP alert triggered

Evidence Collected:   4 items (SHA-256 verified, chain of custody documented)
Recommendation:       Immediate access revocation recommended
                      Evidence package prepared for Legal review
```
