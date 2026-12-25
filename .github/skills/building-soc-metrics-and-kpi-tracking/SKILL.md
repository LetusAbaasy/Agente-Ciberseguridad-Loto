---`r`n---
name: building-soc-metrics-and-kpi-tracking
description: Crear métricas de rendimiento del SOC y paneles de seguimiento de KPI que midan el
  tiempo medio de detección (MTTD), el tiempo medio de respuesta (MTTR), ratios de
  calidad de alertas, productividad de analistas y cobertura de detección mediante
  datos del SIEM. Usar cuando el liderazgo del SOC necesite visibilidad operativa,
  seguimiento de la mejora continua o informes ejecutivos sobre la eficacia de las
  operaciones de seguridad.
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- metrics
- kpi
- mttd
- mttr
- panel
- reporting
- continuous-improvement
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1071
---`r`n# Construcción del seguimiento de métricas y KPI del SOC

## Cuándo usarlo

Use este skill when:
- SOC leadership needs data-driven visibility en operational performance
- Continuous mejora programs require baseline measurements y trend seguimiento
- Executive reporting demands quantified seguridad posture y ROI metrics
- Staffing decisions need objective workload y capacity datos
- Compliance audits require documented SOC performance evidence

**No usar** metrics como punitive measures against analistas â€” metrics debe drive proceso mejora, no individual performance direcci?n.

## Requisitos previos

- SIEM con 90+ d?como de incidente y alert disposition datos
- Incident ticketing sistema (ServiceNow, Jira) con timestamp datos para incidente lifecycle
- Analyst shift schedules y staffing datos
- ATT&CK Navigator para detecci?n cobertura seguimiento
- Dashboard plataforma (Splunk, Grafana, o Power BI)

## Flujo de trabajo

### Paso 1: Define Core SOC Metrics Framework

Establish el key metrics aligned un NIST CSF functions:

| Metric | Definici?n | Objetivo | NIST CSF |
|--------|-----------|--------|----------|
| MTTD | Time desde amenaza occurrence un SOC detecci?n | <15 min | Detectar |
| MTTA | Time desde alert un analista acknowledgment | <5 min | Responder |
| MTTI | Time desde acknowledgment un investigaci?n start | <10 min | Responder |
| MTTC | Time desde investigaci?n un contenci?n | <1 hour | Responder |
| MTTR | Time desde detecci?n un full resoluci?n | <4 horas | Recuperar |
| FP Rate | Percentage de false positive alerts | <30% | Detectar |
| TP Rate | Percentage de true positive alerts | >40% | Detectar |
| Coverage | ATT&CK techniques con activo detecci?n | >60% | Detectar |
| Dwell Time | Attacker time en red antes de detecci?n | <24 horas | Detectar |
| Escalation Rate | % de Tier 1 alerts escalated un Tier 2/3 | 15-25% | Responder |

### Paso 2: Implementar MTTD/MTTR Measurement

**Mean Time un Detectar (MTTD):**
```spl
index=notable earliest=-30d status_label="Resolved*"
| eval mttd_seconds = _time - orig_time
| where mttd_seconds > 0 AND mttd_seconds < 86400  --- Exclude data quality issues
| stats avg(mttd_seconds) AS avg_mttd,
        median(mttd_seconds) AS med_mttd,
        perc90(mttd_seconds) AS p90_mttd,
        perc95(mttd_seconds) AS p95_mttd
  by urgency
| eval avg_mttd_min = round(avg_mttd / 60, 1)
| eval med_mttd_min = round(med_mttd / 60, 1)
| eval p90_mttd_min = round(p90_mttd / 60, 1)
| table urgency, avg_mttd_min, med_mttd_min, p90_mttd_min
```

**Mean Time un Responder (MTTR):**
```spl
index=notable earliest=-30d status_label="Resolved*"
| eval mttr_seconds = status_end - _time
| where mttr_seconds > 0 AND mttr_seconds < 604800  --- <7 days
| stats avg(mttr_seconds) AS avg_mttr,
        median(mttr_seconds) AS med_mttr,
        perc90(mttr_seconds) AS p90_mttr
  by urgency
| eval avg_mttr_hours = round(avg_mttr / 3600, 1)
| eval med_mttr_hours = round(med_mttr / 3600, 1)
| eval p90_mttr_hours = round(p90_mttr / 3600, 1)
| table urgency, avg_mttr_hours, med_mttr_hours, p90_mttr_hours
```

**MTTD/MTTR Trend Over Time:**
```spl
index=notable earliest=-90d status_label="Resolved*"
| eval mttd_min = (_time - orig_time) / 60
| eval mttr_hours = (status_end - _time) / 3600
| bin _time span=1w
| stats avg(mttd_min) AS avg_mttd_min, avg(mttr_hours) AS avg_mttr_hours,
        count AS incidents by _time
| table _time, incidents, avg_mttd_min, avg_mttr_hours
```

### Paso 3: Medir Alert Quality y Analyst Productivity

**Alert Disposition Analysis:**
```spl
index=notable earliest=-30d
| stats count AS total,
        sum(eval(if(status_label="Resolved - True Positive", 1, 0))) AS tp,
        sum(eval(if(status_label="Resolved - False Positive", 1, 0))) AS fp,
        sum(eval(if(status_label="Resolved - Benign", 1, 0))) AS benign,
        sum(eval(if(status_label="New" OR status_label="In Progress", 1, 0))) AS pending
| eval tp_rate = round(tp / total * 100, 1)
| eval fp_rate = round(fp / total * 100, 1)
| eval signal_noise = round(tp / (fp + 0.01), 2)
| table total, tp, fp, benign, pending, tp_rate, fp_rate, signal_noise
```

**Analyst Productivity Metrics:**
```spl
index=notable earliest=-30d status_label="Resolved*"
| stats count AS alerts_resolved,
        avg(eval((status_end - status_transition_time) / 60)) AS avg_triage_min,
        dc(rule_name) AS unique_rule_types
  by owner
| eval alerts_per_day = round(alerts_resolved / 30, 1)
| sort - alerts_resolved
| table owner, alerts_resolved, alerts_per_day, avg_triage_min, unique_rule_types
```

**Shift-Based Workload Distribution:**
```spl
index=notable earliest=-30d
| eval hour = strftime(_time, "%H")
| eval shift = case(
    hour >= 6 AND hour < 14, "Day (06-14)",
    hour >= 14 AND hour < 22, "Swing (14-22)",
    1=1, "Night (22-06)"
  )
| stats count AS alerts, dc(owner) AS analysts by shift
| eval alerts_per_analyst = round(alerts / analysts / 30, 1)
| table shift, alerts, analysts, alerts_per_analyst
```

### Paso 4: Seguir Detection Coverage

**ATT&CK Coverage Score:**
```spl
| inputlookup detection_rules_attack_mapping.csv
| stats dc(technique_id) AS covered_techniques by tactic
| join tactic type=left [
    | inputlookup attack_techniques_total.csv
    | stats dc(technique_id) AS total_techniques by tactic
  ]
| eval coverage_pct = round(covered_techniques / total_techniques * 100, 1)
| sort tactic
| table tactic, covered_techniques, total_techniques, coverage_pct
```

**Data Source Coverage:**
```spl
| inputlookup expected_data_sources.csv
| join data_source type=left [
    | tstats count where index=* by sourcetype
    | rename sourcetype AS data_source
    | eval status = "Active"
  ]
| eval source_status = if(isnotnull(status), "Collecting", "MISSING")
| stats count by source_status
| table source_status, count
```

### Paso 5: Crear Executive Reporting Dashboard

**Monthly SOC Executive Summary:**
```spl
--- Incident summary by category
index=notable earliest=-30d status_label="Resolved*"
| stats count by urgency
| eval order = case(urgency="critical", 1, urgency="high", 2, urgency="medium", 3,
                    urgency="low", 4, urgency="informational", 5)
| sort order

--- Month-over-month comparison
index=notable earliest=-60d
| eval period = if(_time > relative_time(now(), "-30d"), "This Month", "Last Month")
| stats count by period, urgency
| chart sum(count) AS incidents by urgency, period

--- Top 5 incident categories
index=notable earliest=-30d status_label="Resolved - True Positive"
| top rule_name limit=5
| table rule_name, count, percent
```

**Security Posture Scorecard:**
```spl
| makeresults
| eval metrics = mvappend(
    "MTTD: 8.3 min (Target: <15 min) | STATUS: GREEN",
    "MTTR: 3.2 hours (Target: <4 hours) | STATUS: GREEN",
    "FP Rate: 27% (Target: <30%) | STATUS: GREEN",
    "Detection Coverage: 64% (Target: >60%) | STATUS: GREEN",
    "Analyst Utilization: 78% (Target: 60-80%) | STATUS: GREEN",
    "Incident Backlog: 12 (Target: <20) | STATUS: GREEN"
  )
| mvexpand metrics
| table metrics
```

### Paso 6: Implementar Continuous Improvement Tracking

Seguir mejora initiatives y their impacto:

```spl
--- Improvement initiative tracking
| inputlookup soc_improvement_initiatives.csv
| eval status_color = case(
    status="Completed", "green",
    status="In Progress", "yellow",
    status="Planned", "gray"
  )
| table initiative, start_date, target_date, status, metric_impact, baseline, current
```

Example initiatives:
```csv
initiative,start_date,target_date,status,metric_impact,baseline,current
Risk-Based Alerting,2024-01-15,2024-03-15,Completed,Alert Volume,-84%,287/day
Sigma Rule Library,2024-02-01,2024-04-01,In Progress,ATT&CK Coverage,61%,64%
SOAR Phishing Playbook,2024-02-15,2024-03-30,In Progress,Phishing MTTR,45min,18min
Analyst Training Program,2024-01-01,2024-06-30,In Progress,TP Rate,31%,41%
```

## Conceptos clave

| Term | Definici?n |
|------|-----------|
| **MTTD** | Mean Time un Detectar â€” average time desde amenaza occurrence un SOC alert generation |
| **MTTR** | Mean Time un Responder â€” average time desde detecci?n un incidente resoluci?n |
| **MTTA** | Mean Time un Acknowledge â€” average time desde alert generation un analista assignment |
| **Signal-to-Noise Ratio** | Ratio de true positive alerts un total alerts â€” higher es better |
| **Dwell Time** | Duration un attacker remains undetected en el environment â€” key indicator de detecci?n effectiveness |
| **Analyst Utilization** | Percentage de analista time spent en productive investigaci?n vs. overhead tasks |

## Herramientas y sistemas

- **Splunk Dashboard Studio**: Advanced visualization marco para building interactive SOC metric dashboards
- **Grafana**: Open-source analytics y visualization plataforma supporting multiple datos sources
- **Power BI**: Microsoft business intelligence tool para executive-level reporting y trend un?lisis
- **ATT&CK Navigator**: MITRE tool para visualizing detecci?n cobertura como layered heatmaps
- **ServiceNow Performance Analytics**: ITSM analytics module para seguimiento incidente lifecycle metrics

## Escenarios habituales

- **Quarterly Business Revisar**: Present MTTD/MTTR trends, detecci?n cobertura growth, y alert calidad improvements
- **Staffing Justification**: Use workload metrics un justify adicional analista headcount o shift adjustments
- **Tool ROI Assessment**: Compare alert calidad y respuesta times antes de y despu?s de new tool deployment
- **Compliance Evidence**: Provide documented SOC performance metrics para ISO 27001 o SOC 2 audits
- **Vendor Comparison**: Benchmark SOC metrics against industry peers using surveys (SANS, Ponemon)

## Formato de salida

```
SOC PERFORMANCE REPORT â€” March 2024
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”

KEY METRICS:
  Metric              Current    Target     Trend    Status
  MTTD                8.3 min    <15 min    -12%     GREEN
  MTTR                3.2 hrs    <4 hrs     -18%     GREEN
  FP Rate             27%        <30%       -5%      GREEN
  TP Rate             41%        >40%       +3%      GREEN
  ATT&CK Coverage     64%        >60%       +3%      GREEN
  Alerts/Analyst/Day  24         <50        -84%     GREEN

INCIDENT SUMMARY:
  Total Incidents:     147 (Critical: 3, High: 23, Medium: 78, Low: 43)
  Avg Resolution:      3.2 hours (Critical: 1.8h, High: 2.9h, Medium: 4.1h)
  SLA Compliance:      94% (Target: >90%)

IMPROVEMENT HIGHLIGHTS:
  [1] RBA deployment reduced daily alerts from 1,847 to 287 (-84%)
  [2] New Sigma rules added 12 ATT&CK techniques to coverage
  [3] SOAR phishing playbook reduced phishing MTTR by 60%

AREAS FOR IMPROVEMENT:
  [1] Lateral movement detection coverage at 58% (below 60% target)
  [2] Night shift MTTD 23% slower than day shift
  [3] 4 critical vulnerability scan tickets overdue on SLA
```