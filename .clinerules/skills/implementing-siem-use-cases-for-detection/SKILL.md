---
name: implementando-casos-de-uso-siem-para-deteccion
description: 'Implementa casos de uso de detección SIEM diseñando reglas de correlación,
  alertas por umbral y analítica conductual mapeadas a técnicas de MITRE ATT&CK en
  Splunk, Elastic y Sentinel. Úsalo cuando los equipos SOC necesiten ampliar la cobertura de detección,
  formalizar la gestión del ciclo de vida de los casos de uso o construir una biblioteca de detección
  alineada con el perfil de amenazas de la organización.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- siem
- use-cases
- detection-engineering
- mitre-attack
- splunk
- elastic
- sentinel
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
d3fend_techniques:
- Token Binding
- Restore Access
- Password Authentication
- Reissue Credential
- Strong Password Policy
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
- T0816
---

# Implementación de casos de uso SIEM para detección

## Cuándo utilizarlo

Utiliza esta habilidad cuando:
- Los equipos SOC necesiten construir o ampliar su biblioteca de detección SIEM desde cero
- Las evaluaciones de amenazas identifiquen brechas en técnicas de ATT&CK que requieran nuevas reglas de detección
- Los ingenieros de detección necesiten un proceso estructurado para diseñar, probar y desplegar casos de uso
- Los requisitos de cumplimiento exijan capacidades específicas de detección (PCI DSS, HIPAA, SOX)

**No utilizar** para consultas exploratorias ad hoc de búsqueda de amenazas (threat hunting): los casos de uso son reglas de detección formalizadas, probadas y mantenidas, no búsquedas exploratorias.

## Requisitos previos

- Plataforma SIEM (Splunk ES, Elastic Security o Microsoft Sentinel) con datos de producción
- ATT&CK Navigator para análisis de brechas de cobertura
- Fuentes de registros normalizadas a los estándares de campos CIM/ECS
- Marco de documentación de casos de uso (wiki, repositorio Git o plataforma de ingeniería de detección)
- Entorno de pruebas con herramientas de simulación de ataques (Atomic Red Team, MITRE Caldera)

## Flujo de trabajo

### Paso 1: Evaluar brechas de cobertura de detección

Mapea las reglas de detección actuales a ATT&CK e identifica brechas:

```python
import json

# Load current detection rules mapped to ATT&CK
current_rules = [
    {"name": "Brute Force Detection", "techniques": ["T1110.001", "T1110.003"]},
    {"name": "Malware Hash Match", "techniques": ["T1204.002"]},
    {"name": "Suspicious PowerShell", "techniques": ["T1059.001"]},
]

# Load ATT&CK Enterprise techniques
with open("enterprise-attack.json") as f:
    attack = json.load(f)

all_techniques = set()
for obj in attack["objects"]:
    if obj["type"] == "attack-pattern":
        ext = obj.get("external_references", [])
        for ref in ext:
            if ref.get("source_name") == "mitre-attack":
                all_techniques.add(ref["external_id"])

covered = set()
for rule in current_rules:
    covered.update(rule["techniques"])

gaps = all_techniques - covered
print(f"Total techniques: {len(all_techniques)}")
print(f"Covered: {len(covered)} ({len(covered)/len(all_techniques)*100:.1f}%)")
print(f"Gaps: {len(gaps)}")

# Prioritize gaps by threat relevance
priority_techniques = [
    "T1003", "T1021", "T1053", "T1547", "T1078",
    "T1055", "T1071", "T1105", "T1036", "T1070"
]
priority_gaps = [t for t in priority_techniques if t in gaps]
print(f"Priority gaps: {priority_gaps}")
```

### Paso 2: Diseñar la especificación del caso de uso

Documenta cada caso de uso con una plantilla estandarizada:

```yaml
use_case_id: UC-2024-015
name: Credential Dumping via LSASS Access
description: Detects tools accessing LSASS process memory for credential extraction
mitre_attack:
  tactic: Credential Access (TA0006)
  technique: T1003.001 - LSASS Memory
  data_sources:
    - Process: OS API Execution (Sysmon EventCode 10)
    - Process: Process Access (Windows Security 4663)
log_sources:
  - index: sysmon, sourcetype: XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
  - index: wineventlog, sourcetype: WinEventLog:Security
severity: High
confidence: Medium-High
false_positive_sources:
  - Antivirus products scanning LSASS
  - CrowdStrike Falcon sensor
  - Windows Defender ATP
  - SCCM client
tuning_notes: >
  Maintain exclusion list for known security tools that legitimately access LSASS.
  Review exclusions quarterly for newly deployed security products.
sla: Alert within 5 minutes of detection
owner: detection_engineering_team
status: Production
created: 2024-03-15
last_tested: 2024-03-15
```

### Paso 3: Implementar la lógica de detección en las plataformas

**Búsqueda de correlación en Splunk ES:**
```spl
| tstats summariesonly=true count from datamodel=Endpoint.Processes
  where Processes.process_name="lsass.exe"
  by Processes.dest, Processes.user, Processes.process_name,
     Processes.parent_process_name, Processes.parent_process
| `drop_dm_object_name(Processes)`
| lookup lsass_access_whitelist parent_process AS parent_process OUTPUT is_whitelisted
| where isnull(is_whitelisted) OR is_whitelisted!="true"
| `credential_dumping_lsass_filter`
```

O mediante datos sin procesar de Sysmon:
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
GrantedAccess IN ("0x1010", "0x1038", "0x1fffff", "0x40")
NOT [| inputlookup lsass_whitelist.csv | fields SourceImage]
| stats count, values(GrantedAccess) AS access_flags by Computer, SourceImage, SourceUser
| where count > 0
```

**Regla EQL de Elastic Security:**
```eql
process where event.type == "access" and
  process.name == "lsass.exe" and
  not process.executable : (
    "?:\\Windows\\System32\\svchost.exe",
    "?:\\Windows\\System32\\csrss.exe",
    "?:\\Program Files\\CrowdStrike\\*",
    "?:\\ProgramData\\Microsoft\\Windows Defender\\*"
  )
```

**Regla KQL de Microsoft Sentinel:**
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName == "lsass.exe"
| where ActionType == "ProcessAccessed"
| where InitiatingProcessFileName !in ("svchost.exe", "csrss.exe", "MsMpEng.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, AccountName
```

### Paso 4: Probar con simulación de ataques

Valida las reglas de detección utilizando Atomic Red Team:

```bash
# Install Atomic Red Team
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics

# Execute T1003.001 - Credential Dumping
Invoke-AtomicTest T1003.001 -TestNumbers 1,2,3

# Execute T1053.005 - Scheduled Task
Invoke-AtomicTest T1053.005 -TestNumbers 1

# Execute T1547.001 - Registry Run Key
Invoke-AtomicTest T1547.001 -TestNumbers 1,2
```

Verifica la detección en el SIEM:
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
earliest=-1h
| stats count by Computer, SourceImage, GrantedAccess
| where count > 0
```

Documenta los resultados de la prueba:
```
TEST RESULTS — UC-2024-015
Atomic Test T1003.001-1 (Mimikatz):      DETECTED (alert fired in 47s)
Atomic Test T1003.001-2 (ProcDump):      DETECTED (alert fired in 32s)
Atomic Test T1003.001-3 (Task Manager):  FALSE NEGATIVE (excluded by whitelist — expected)
False Positive Rate (7-day backtest):     2 events (CrowdStrike scan — added to whitelist)
```

### Paso 5: Desplegar y supervisar la salud del caso de uso

Realiza el seguimiento de la eficacia de las reglas de detección:

```spl
-- Use case firing frequency
index=notable
| stats count AS fires, dc(src) AS unique_sources,
        dc(dest) AS unique_dests
  by rule_name, status_label
| eval true_positive_rate = round(
    sum(eval(if(status_label="Resolved - True Positive", 1, 0))) /
    count * 100, 1)
| sort - fires
| table rule_name, fires, unique_sources, unique_dests, true_positive_rate

-- Detection latency monitoring
index=notable
| eval detection_latency = _time - orig_time
| stats avg(detection_latency) AS avg_latency_sec,
        perc95(detection_latency) AS p95_latency_sec
  by rule_name
| eval avg_latency_min = round(avg_latency_sec / 60, 1)
| sort - avg_latency_sec
```

### Paso 6: Mantener la biblioteca de casos de uso

Establece la gestión del ciclo de vida para todos los casos de uso de detección:

```
USE CASE LIFECYCLE
━━━━━━━━━━━━━━━━━━
1. PROPOSED    → New detection need identified (threat intel, gap analysis, incident finding)
2. DEVELOPMENT → Query written, false positive analysis, tuning
3. TESTING     → Atomic Red Team validation, 7-day backtest
4. STAGING     → Deployed in alert-only mode (no incident creation) for 14 days
5. PRODUCTION  → Full production with incident creation and SOAR integration
6. REVIEW      → Quarterly review of effectiveness, false positive rate, relevance
7. DEPRECATED  → Technique no longer relevant or replaced by better detection
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Caso de uso** | Regla de detección formalizada con lógica documentada, pruebas, ajuste y gestión de ciclo de vida |
| **Ingeniería de detección** | Práctica de diseñar, probar y mantener reglas de detección SIEM como una disciplina de desarrollo de software |
| **Búsqueda de correlación** | Consulta SIEM que combina eventos de múltiples fuentes para identificar patrones de ataque |
| **Tasa de falsos positivos** | Porcentaje de alertas que corresponden a actividad benigna; objetivo <20 % para casos de uso en producción |
| **Latencia de detección** | Tiempo entre la ocurrencia del evento y la generación de la alerta; objetivo <5 minutos para detecciones críticas |
| **Cobertura ATT&CK** | Porcentaje de técnicas relevantes de ATT&CK con al menos una regla de detección en producción |

## Herramientas y sistemas

- **Splunk ES**: SIEM empresarial con búsquedas de correlación, alertas basadas en riesgo e Incident Review
- **Elastic Security**: SIEM con reglas de detección, secuencias EQL y detección de anomalías basada en ML
- **Microsoft Sentinel**: SIEM en la nube con reglas analíticas KQL, motor Fusion ML y soporte multi-inquilino con Lighthouse
- **Atomic Red Team**: Marco de simulación de ataques de código abierto para probar reglas de detección frente a técnicas de ATT&CK
- **ATT&CK Navigator**: Herramienta de visualización de MITRE para mapear y seguir la cobertura de detección entre técnicas

## Escenarios comunes

- **Caso de uso posterior a un incidente**: Tras un incidente de ransomware, crea una detección para el vector de acceso inicial descubierto durante la investigación
- **Impulsado por cumplimiento**: PCI DSS exige detectar el uso indebido de cuentas administrativas; crea casos de uso para eventos 4672/4720/4732
- **Impulsado por inteligencia de amenazas**: Un nuevo grupo APT ataca tu sector; crea casos de uso para sus TTP documentadas
- **Hallazgos de Red Team**: Un ejercicio de Purple Team identifica puntos ciegos; convierte los hallazgos en reglas de detección en producción
- **Migración de SIEM**: Al migrar de QRadar a Splunk, convierte y valida todos los casos de uso existentes en la nueva plataforma

## Formato de salida

```
USE CASE DEPLOYMENT REPORT
━━━━━━━━━━━━━━━━━━━━━━━━━
Quarter:      Q1 2024
Total Use Cases: 147 (Production: 128, Staging: 12, Development: 7)

New Deployments This Quarter:
  UC-2024-012  Kerberoasting Detection (T1558.003)     — Production
  UC-2024-013  DLL Side-Loading (T1574.002)            — Production
  UC-2024-014  Scheduled Task Persistence (T1053.005)  — Production
  UC-2024-015  LSASS Memory Access (T1003.001)         — Staging

ATT&CK Coverage:
  Overall: 67% of relevant techniques (up from 61%)
  Initial Access:      78%
  Execution:           82%
  Persistence:         71%
  Credential Access:   65%
  Lateral Movement:    58% (priority gap area)

Health Metrics:
  Avg True Positive Rate:    74% (target: >70%)
  Avg Detection Latency:     2.3 min (target: <5 min)
  Use Cases Deprecated:      3 (replaced by improved versions)
```