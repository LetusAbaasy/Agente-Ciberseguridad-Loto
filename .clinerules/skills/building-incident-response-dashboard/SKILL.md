---
name: building-incident-response-dashboard
description: 'Construye paneles en tiempo real para respuesta a incidentes en Splunk, Elastic o Grafana. Proporciona a analistas del SOC y al liderazgo una visibilidad situacional durante incidentes activos, rastreando sistemas afectados, estado de contención, propagación de IOCs y línea temporal de respuesta. Úsalo cuando los equipos de respuesta a incidentes necesiten una visibilidad unificada durante la coordinación del incidente y la informe post-incidente.

'
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- panel
- incidente-response
- splunk
- visualization
- situational-awareness
- métricas
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1486
- T1071.001
- T1021.002
- T1041
- T1566
---
# Construcción de panel de respuesta a incidentes

## Cuándo usarlo

Usa esta habilidad cuando:
- Los equipos de respuesta a incidentes necesitan paneles en tiempo real durante incidentes activos para coordinación y seguimiento.
- El liderazgo del SOC requiere paneles operativos que muestren el estado del incidente y la carga de trabajo del analista.
- Las revisiones post-incidente necesitan líneas temporales visuales y evaluaciones de impacto.
- Las presentaciones ejecutivas requieren métricas de alto nivel sobre el incidente y análisis de tendencias.

**No usar** para paneles de supervisión diaria del SOC (Usa Incident Review en su lugar) — los paneles de respuesta a incidentes están diseñados para la coordinación durante incidentes activos y la gestión de informes post-incidente.

## Requisitos previos

- Plataforma SIEM (Splunk con Panel Studio, Elastic Kibana o Grafana).
- Datos de eventos y incidentes en el SIEM (índice Splunk ES incident_review).
- Integración con un sistema de tickets (ServiceNow, Jira) para el seguimiento de remedios.
- Tablas de lookup establecidas y de identidad para enriquecimiento contextual.
- Acceso a la publicación de paneles para el equipo del SOC y distribución gerencial.

## Flujo de trabajo

### Paso 1: Diseña el layout del panel de incidente activo

Construye un panel en Splunk Panel Studio para el seguimiento de incidentes activos:

```xml
<dashboard version="2" theme="dark">
  <label>Active Incident Response Dashboard</label>
  <description>Real-time tracking for IR-2024-0450</description>

  <row>
    <panel>
      <title>Incident Summary</title>
      <single>
        <search>
          <query>
| makeresults
| eval incident_id="IR-2024-0450",
       status="CONTAINMENT",
       severity="Critical",
       affected_hosts=7,
       contained_hosts=5,
       iocs_identified=23,
       hours_elapsed=round((now()-strptime("2024-03-15 14:00","%Y-%m-%d %H:%M"))/3600,1)
| table incident_id, status, severity, affected_hosts, contained_hosts, iocs_identified, hours_elapsed
          </query>
        </search>
      </single>
    </panel>
  </row>
</dashboard>
```

### Paso 2: Construye el panel de sistemas afectados en tiempo real

Rastrea los sistemas afectados y su estado de contención:

```spl
| inputlookup ir_affected_systems.csv
| eval status_color = case(
    status="Contained", "#2ecc71",
    status="Compromised", "#e74c3c",
    status="Investigating", "#f39c12",
    status="Recovered", "#3498db",
    1=1, "#95a5a6"
  )
| stats count by status
| eval order = case(status="Compromised", 1, status="Investigating", 2,
                    status="Contained", 3, status="Recovered", 4)
| sort order
| table status, count

--- Detailed host table
| inputlookup ir_affected_systems.csv
| lookup asset_lookup_by_cidr ip AS host_ip OUTPUT category, owner, priority
| table hostname, host_ip, category, owner, status, containment_time,
        compromise_vector, analyst_assigned
| sort status, hostname
```

### Paso 3: Construye el panel de rastreo de IOCs

Supervisa la propagación de IOCs en todo el entorno:

```spl
--- IOCs identified during incident
index=* (src_ip IN ("185.234.218.50", "45.77.123.45") OR
         dest IN ("evil-c2.com", "malware-drop.com") OR
         file_hash IN ("a1b2c3d4...", "e5f6a7b8..."))
earliest="2024-03-14"
| stats count AS hits, dc(src_ip) AS unique_sources,
        dc(dest) AS unique_dests, latest(_time) AS last_seen
  by sourcetype
| sort - hits

--- IOC timeline
index=* (src_ip IN ("185.234.218.50") OR dest="evil-c2.com")
earliest="2024-03-14"
| timechart span=1h count by sourcetype

--- New IOC discovery tracking
| inputlookup ir_ioc_list.csv
| stats count by ioc_type, source, discovery_time
| sort discovery_time
| table discovery_time, ioc_type, ioc_value, source, status
```

### Paso 4: Construye el panel de línea temporal de respuesta

Crea una línea temporal cronológica del incidente:

```spl
| inputlookup ir_timeline.csv
| sort _time
| eval phase = case(
    action_type="detection", "Detection",
    action_type="triage", "Triage",
    action_type="containment", "Containment",
    action_type="eradication", "Eradication",
    action_type="recovery", "Recovery",
    1=1, "Other"
  )
| eval phase_color = case(
    phase="Detection", "#e74c3c",
    phase="Triage", "#f39c12",
    phase="Containment", "#e67e22",
    phase="Eradication", "#2ecc71",
    phase="Recovery", "#3498db"
  )
| table _time, phase, action, analyst, details
```

Ejemplo de datos de línea temporal:
```csv
_time,action_type,action,analyst,details
2024-03-15 14:00,detection,Alert triggered - Cobalt Strike beacon detected,splunk_es,Notable event NE-2024-08921
2024-03-15 14:12,triage,Alert triaged - confirmed true positive,analyst_jdoe,VT score 52/72 on beacon hash
2024-03-15 14:23,containment,Host WORKSTATION-042 isolated,analyst_jdoe,CrowdStrike network isolation
2024-03-15 14:35,containment,C2 domain blocked on firewall,analyst_msmith,Palo Alto rule deployed
2024-03-15 15:00,eradication,Enterprise-wide IOC scan initiated,analyst_jdoe,Splunk search across all indices
2024-03-15 15:30,containment,3 additional hosts identified and isolated,analyst_msmith,Lateral movement confirmed
2024-03-15 16:00,eradication,Malware removed from all affected hosts,analyst_tier3,CrowdStrike RTR cleanup
2024-03-15 18:00,recovery,Systems restored and monitored,analyst_msmith,72-hour monitoring period started
```

### Paso 5: Construye el panel de operaciones del SOC

Rastrea métricas generales de rendimiento del SOC:

```spl
--- Incident volume by severity (last 30 days)
index=notable earliest=-30d
| stats count by urgency
| eval order = case(urgency="critical", 1, urgency="high", 2, urgency="medium", 3,
                    urgency="low", 4, urgency="informational", 5)
| sort order

--- MTTD (Mean Time to Detect)
index=notable earliest=-30d status_label="Resolved*"
| eval mttd_minutes = round((time_of_first_event - orig_time) / 60, 1)
| stats avg(mttd_minutes) AS avg_mttd, median(mttd_minutes) AS med_mttd,
        perc95(mttd_minutes) AS p95_mttd

--- MTTR (Mean Time to Respond/Resolve)
index=notable earliest=-30d status_label="Resolved*"
| eval mttr_hours = round((status_end - _time) / 3600, 1)
| stats avg(mttr_hours) AS avg_mttr, median(mttr_hours) AS med_mttr by urgency

--- Analyst workload distribution
index=notable earliest=-7d
| stats count by owner
| sort - count

--- Alert disposition breakdown
index=notable earliest=-30d status_label IN ("Resolved*", "Closed*")
| stats count by disposition
| eval percentage = round(count / sum(count) * 100, 1)
| sort - count
```

### Paso 6: Construye el panel de presentación ejecutiva

Crea un panel de alto nivel para el liderazgo durante incidentes mayores:

```spl
--- Executive summary panel
| makeresults
| eval metrics = "Business Impact: 1 file server offline (Finance dept), "
                ."Estimated Recovery: 4 hours, "
                ."Data Loss Risk: Low (backups verified), "
                ."Customer Impact: None, "
                ."Regulatory Notification: Not required (no PII exposure confirmed)"

--- Trend comparison (this month vs last month)
index=notable earliest=-60d
| eval period = if(_time > relative_time(now(), "-30d"), "Current Month", "Previous Month")
| stats count by period, urgency
| chart sum(count) AS incidents by period, urgency

--- Top threat categories
index=notable earliest=-30d
| top rule_name limit=10
| table rule_name, count, percent
```

### Paso 7: Automatiza la actualización de paneles

Usa búsquedas programadas en Splunk para mantener los datos del panel actualizados:

```spl
--- Scheduled search to update affected systems lookup (runs every 5 minutes)
index=* (src_ip IN [| inputlookup ir_ioc_list.csv | search ioc_type="ip"
                    | fields ioc_value | rename ioc_value AS src_ip])
earliest=-1h
| stats latest(_time) AS last_seen, count AS event_count,
        values(sourcetype) AS data_sources by src_ip
| eval status = if(last_seen > relative_time(now(), "-15m"), "Active", "Dormant")
| outputlookup ir_affected_systems_auto.csv
```

## Conceptos clave

| Término | Definición |
|---------|-----------|
| **Visibilidad situacional** | Entendimiento en tiempo real sobre el alcance del incidente, sistemas afectados y progreso de la respuesta. |
| **MTTD** | Tiempo medio para detectar — promedio de tiempo desde la ocurrencia de una amenaza hasta la generación de una alerta por parte del SOC. |
| **MTTR** | Tiempo medio para responder — promedio de tiempo desde la alerta hasta la resolución o contención del incidente. |
| **Tasa de contención** | Porcentaje de sistemas afectados correctamente aislados respecto al total comprometido. |
| **Gráfico de reducción de tareas** | Visualización del seguimiento de las tareas abiertas de investigación que quedan por completar con el tiempo durante un incidente. |
| **Presentación ejecutiva** | Panel resumen no técnico que muestra el impacto empresarial, línea temporal y estado de recuperación. |

## Herramientas y sistemas

- **Splunk Panel Studio**: Marco moderno de paneles con visualización drag-and-drop y datos en tiempo real.
- **Elastic Kibana Panel**: Plataforma de visualización con Lens, mapeos y Canvas para paneles de seguridad.
- **Grafana**: Plataforma de visualización de código abierto que admite múltiples fuentes de datos, incluidos Elasticsearch y Splunk.
- **Microsoft Sentinel Workbooks**: Marco nativo de Azure para paneles con visualización basada en Kusto Analytics.
- **TheHive**: Plataforma de respuesta a incidentes de código abierto con seguimiento de casos integrado y paneles métricos.

## Escenarios habituales

- **Incidente activo de ransomware**: Panel que muestra la propagación de cifrado, estado de contención, verificación de respaldos y progreso de recuperación.
- **Investigación de brecha de datos**: Panel para rastrear almacenamientos afectados, volumen de extracción y requisitos de notificación.
- **Respuesta a campaña de phishing**: Panel que muestra el número de destinatarios, tasa de clics, exposición de credenciales y estado de remedio.
- **Informe mensual del SOC**: Panel para liderazgo con tendencias de incidentes, métricas MTTD/MTTR y rendimiento del analista.
- **Auditoría de cumplimiento**: Panel que demuestra cobertura de detección, cumplimiento de SLA de respuesta e indicadores de cierre de incidentes.

## Formato de salida

```
INCIDENT RESPONSE DASHBOARD — IR-2024-0450
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

STATUS: CONTAINMENT PHASE (6h 30m elapsed)

Affected Systems:          Containment Progress:
  Compromised:   2         [==========----------] 71%
  Investigating: 1         5 of 7 systems contained
  Contained:     3
  Recovered:     1

IOC Summary:               Response Timeline:
  IPs:      4              14:00 — Alert triggered
  Domains:  2              14:12 — Confirmed malicious
  Hashes:   3              14:23 — First host isolated
  URLs:     5              15:00 — Enterprise scan started
  Emails:   1              15:30 — 3 more hosts isolated

Key Metrics:
  MTTD:    12 minutes
  MTTC:    23 minutes (first host)
  Analysts Active: 3 (Tier 2: 2, Tier 3: 1)

Business Impact: LOW — Finance file server offline, no customer-facing systems affected
```