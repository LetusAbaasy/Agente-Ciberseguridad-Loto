---
name: implementacion-de-modelado-de-amenazas-con-mitre-attack
description: 'Implementa el modelado de amenazas utilizando el marco MITRE ATT&CK para mapear las TTPs de adversarios contra los activos organizacionales, evaluar brechas en la cobertura de detección y priorizar inversiones defensivas. Úsese cuando los equipos SOC necesiten alinear la ingeniería de detección con el panorama de amenazas, realizar evaluaciones de amenazas para nuevos entornos o justificar la adquisición de herramientas de seguridad.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- mitre-attack
- modelado-de-amenazas
- ttp
- cobertura-de-deteccion
- attack-navigator
- evaluacion-de-riesgos
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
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
---

# Implementación de Modelado de Amenazas con MITRE ATT&CK

## Cuándo utilizarlo

Utiliza esta habilidad cuando:
- Los equipos SOC necesiten evaluar la cobertura de detección frente a actores de amenazas relevantes y sus TTPs
- El liderazgo de seguridad requiera priorizar defensas informadas por amenazas
- Nuevos entornos (migración a la nube, integración OT) necesiten planificación de estrategia de detección
- Los ejercicios de purple team requieran emulación estructurada de adversarios basada en modelos de amenazas
- Las evaluaciones anuales de riesgo necesiten análisis del panorama de amenazas basado en ATT&CK

**No utilizar** como un ejercicio único — los modelos de amenazas deben actualizarse continuamente conforme evolucionan las TTPs de los adversarios y cambia la superficie de ataque organizacional.

## Requisitos previos

- Conocimiento del marco MITRE ATT&CK (matrices Enterprise, ICS, Mobile o Cloud)
- Herramienta ATT&CK Navigator (web o local) para visualización de capas
- Inventario actual de reglas de detección mapeadas a IDs de técnicas ATT&CK
- Inteligencia de amenazas sobre grupos adversarios dirigidos a tu sector
- Inventario de activos organizacionales con clasificaciones de criticidad

## Flujo de trabajo

### Paso 1: Identificar Actores de Amenazas Relevantes

Investiga los grupos adversarios dirigidos a tu sector mediante MITRE ATT&CK Groups:

```python
import requests
import json

# Download ATT&CK STIX data
response = requests.get(
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)
attack_data = response.json()

# Extract groups and their techniques
groups = {}
for obj in attack_data["objects"]:
    if obj["type"] == "intrusion-set":
        group_name = obj["name"]
        aliases = obj.get("aliases", [])
        description = obj.get("description", "")
        groups[group_name] = {
            "aliases": aliases,
            "description": description[:200],
            "techniques": []
        }

# Map techniques to groups via relationships
relationships = [obj for obj in attack_data["objects"] if obj["type"] == "relationship"]
techniques = {obj["id"]: obj for obj in attack_data["objects"]
              if obj["type"] == "attack-pattern"}

for rel in relationships:
    if rel["relationship_type"] == "uses":
        source = rel["source_ref"]
        target = rel["target_ref"]
        for group_name, group_data in groups.items():
            if source == group_data.get("id") and target in techniques:
                tech = techniques[target]
                ext_refs = tech.get("external_references", [])
                for ref in ext_refs:
                    if ref.get("source_name") == "mitre-attack":
                        group_data["techniques"].append(ref["external_id"])

# Example: Financial sector threat actors
financial_actors = ["FIN7", "FIN8", "Carbanak", "APT38", "Lazarus Group"]
for actor in financial_actors:
    if actor in groups:
        print(f"{actor}: {len(groups[actor]['techniques'])} techniques")
        print(f"  Top techniques: {groups[actor]['techniques'][:10]}")
```

### Paso 2: Construir el Perfil de TTPs del Actor de Amenazas

Crea capas de ATT&CK Navigator para los actores de amenazas prioritarios:

```python
import json

def create_attack_layer(actor_name, techniques, color="#ff6666"):
    """Generate ATT&CK Navigator JSON layer for a threat actor"""
    layer = {
        "name": f"{actor_name} TTP Profile",
        "versions": {
            "attack": "15",
            "navigator": "5.0",
            "layer": "4.5"
        },
        "domain": "enterprise-attack",
        "description": f"Techniques associated with {actor_name}",
        "techniques": [
            {
                "techniqueID": tech_id,
                "tactic": "",
                "color": color,
                "comment": f"Used by {actor_name}",
                "enabled": True,
                "score": 1
            }
            for tech_id in techniques
        ],
        "gradient": {
            "colors": ["#ffffff", color],
            "minValue": 0,
            "maxValue": 1
        }
    }
    return layer

# Create layers for top threat actors
fin7_techniques = ["T1566.001", "T1059.001", "T1053.005", "T1547.001",
                    "T1078", "T1021.001", "T1003", "T1071.001", "T1041"]
layer = create_attack_layer("FIN7", fin7_techniques, "#ff6666")

with open("fin7_layer.json", "w") as f:
    json.dump(layer, f, indent=2)
```

### Paso 3: Mapear la Cobertura de Detección Actual

Exporta las reglas de detección actuales mapeadas a ATT&CK:

```spl
--- Extract ATT&CK technique mappings from Splunk ES correlation searches
| rest /services/saved/searches
  splunk_server=local
| where match(title, "^(COR|ESCU|RBA):")
| eval techniques = if(isnotnull(action.correlationsearch.annotations),
                       spath(action.correlationsearch.annotations, "mitre_attack"),
                       "unmapped")
| stats count by techniques
| mvexpand techniques
| stats count by techniques
| rename techniques AS technique_id, count AS rule_count
```

Crea la capa de cobertura de detección:

```python
def create_coverage_layer(detection_rules):
    """Generate coverage layer from detection rule inventory"""
    technique_counts = {}
    for rule in detection_rules:
        for tech in rule.get("techniques", []):
            technique_counts[tech] = technique_counts.get(tech, 0) + 1

    layer = {
        "name": "SOC Detection Coverage",
        "versions": {"attack": "15", "navigator": "5.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "techniques": [
            {
                "techniqueID": tech_id,
                "color": "#31a354" if count >= 2 else "#a1d99b" if count == 1 else "",
                "score": count,
                "comment": f"{count} detection rule(s)"
            }
            for tech_id, count in technique_counts.items()
        ],
        "gradient": {
            "colors": ["#ffffff", "#a1d99b", "#31a354"],
            "minValue": 0,
            "maxValue": 3
        }
    }
    return layer
```

### Paso 4: Realizar el Análisis de Brechas

Superpón las TTPs de los actores de amenazas contra la cobertura de detección:

```python
def gap_analysis(threat_techniques, covered_techniques):
    """Identify detection gaps for specific threat actor"""
    gaps = set(threat_techniques) - set(covered_techniques)
    covered = set(threat_techniques) & set(covered_techniques)

    print(f"Threat Actor Techniques: {len(threat_techniques)}")
    print(f"Detected: {len(covered)} ({len(covered)/len(threat_techniques)*100:.0f}%)")
    print(f"Gaps: {len(gaps)} ({len(gaps)/len(threat_techniques)*100:.0f}%)")

    # Prioritize gaps by kill chain phase
    priority_order = {
        "TA0001": 1, "TA0002": 2, "TA0003": 3, "TA0004": 4,
        "TA0005": 5, "TA0006": 6, "TA0007": 7, "TA0008": 8,
        "TA0009": 9, "TA0010": 10, "TA0011": 11, "TA0040": 12
    }

    gap_details = []
    for tech_id in gaps:
        gap_details.append({
            "technique": tech_id,
            "priority": "HIGH" if tech_id.split(".")[0] in ["T1003", "T1021", "T1059"] else "MEDIUM",
            "recommendation": f"Build detection for {tech_id}"
        })

    return {
        "total_actor_techniques": len(threat_techniques),
        "covered": len(covered),
        "gaps": len(gaps),
        "coverage_pct": round(len(covered)/len(threat_techniques)*100, 1),
        "gap_details": sorted(gap_details, key=lambda x: x["priority"])
    }

# Run analysis
result = gap_analysis(fin7_techniques, current_coverage)
```

### Paso 5: Crear un Plan Priorizado de Remediación

Elabora una hoja de ruta de ingeniería de detección:

```yaml
threat_model_remediation_plan:
  assessed_date: 2024-03-15
  primary_threats:
    - FIN7 (Financial sector)
    - APT38 (DPRK financial)
    - Lazarus Group (Destructive)

  current_coverage: 64%
  target_coverage: 80%

  priority_1_gaps: # 30-day target
    - technique: T1021.002
      name: SMB/Windows Admin Shares
      data_source: Windows Security Event 5140
      effort: Low
      detection_approach: Monitor admin share access from non-admin workstations

    - technique: T1003.006
      name: DCSync
      data_source: Windows Security Event 4662
      effort: Medium
      detection_approach: Detect DS-Replication-Get-Changes from non-DC sources

  priority_2_gaps: # 60-day target
    - technique: T1055
      name: Process Injection
      data_source: Sysmon EventCode 8, 10
      effort: High
      detection_approach: Monitor cross-process memory access patterns

    - technique: T1071.001
      name: Web Protocols (C2)
      data_source: Proxy/Firewall logs
      effort: Medium
      detection_approach: Detect beaconing patterns in HTTP/S traffic

  priority_3_gaps: # 90-day target
    - technique: T1070.004
      name: File Deletion
      data_source: Sysmon EventCode 23
      effort: Low
      detection_approach: Monitor mass file deletion in sensitive directories
```

### Paso 6: Validar con Emulación de Adversarios

Prueba la cobertura mediante MITRE Caldera o Atomic Red Team:

```bash
# Using Atomic Red Team to validate coverage for FIN7 techniques
# T1566.001 — Spearphishing Attachment
Invoke-AtomicTest T1566.001

# T1059.001 — PowerShell
Invoke-AtomicTest T1059.001 -TestNumbers 1,2,3

# T1053.005 — Scheduled Task
Invoke-AtomicTest T1053.005

# T1547.001 — Registry Run Keys
Invoke-AtomicTest T1547.001

# T1003 — Credential Dumping
Invoke-AtomicTest T1003 -TestNumbers 1,2

# Verify detections
# Check SIEM for corresponding alerts within 15 minutes
```

Documenta los resultados de la emulación para validar la precisión del modelo de amenazas.

## Conceptos clave

| Término | Definición |
|------|-----------|
| **MITRE ATT&CK** | Base de conocimiento de tácticas, técnicas y procedimientos de adversarios basada en observaciones reales |
| **TTP** | Tácticas, Técnicas y Procedimientos — los patrones de comportamiento de los grupos adversarios |
| **ATT&CK Navigator** | Herramienta web para visualizar matrices ATT&CK como mapas de calor por capas que muestran cobertura o perfiles de amenaza |
| **Análisis de Brechas** | Proceso de comparar las TTPs de un actor de amenazas contra la cobertura de detección para identificar puntos ciegos |
| **Defensa Informada por Amenazas** | Estrategia de seguridad que prioriza defensas según comportamientos reales de adversarios en lugar de riesgos teóricos |
| **Emulación de Adversarios** | Simulación controlada de TTPs de actores de amenazas para validar las capacidades de detección y respuesta |

## Herramientas y Sistemas

- **MITRE ATT&CK Navigator**: Herramienta web de visualización para crear y superponer capas de técnicas ATT&CK
- **MITRE Caldera**: Plataforma automatizada de emulación de adversarios para probar la cobertura de detección a escala
- **Atomic Red Team**: Biblioteca de código abierto de pruebas de técnicas ATT&CK para validación de controles de seguridad
- **CTID ATT&CK Workbench**: Herramienta de MITRE para personalizar la base de conocimiento ATT&CK con contexto organizacional
- **Tidal Cyber**: Plataforma comercial para planificación de defensa informada por amenazas usando el marco ATT&CK

## Escenarios comunes

- **Evaluación Anual de Amenazas**: Mapea los 5 principales actores de amenazas a ATT&CK, superponlos contra la detección y genera un análisis de brechas
- **Planificación de Migración a la Nube**: Modela amenazas específicas de la nube (T1078.004, T1537) y planifica la cobertura de detección
- **Evaluación de Seguridad en M&A**: Modela las amenazas del entorno de la empresa adquirida frente a los actores relevantes
- **Justificación de Presupuesto**: Usa el análisis de brechas para demostrar puntos ciegos de detección que requieren inversión en herramientas
- **Planificación de Purple Team**: Selecciona escenarios de emulación de adversarios basados en las brechas de mayor prioridad del modelo de amenazas

## Formato de salida

```
THREAT MODEL ASSESSMENT — Financial Services Division
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Date:             2024-03-15
Threat Actors:    FIN7, APT38, Lazarus Group
Techniques Total: 87 unique techniques across all actors

DETECTION COVERAGE:
  Covered:     56/87 (64%)
  Gaps:        31/87 (36%)

  Tactic Coverage Breakdown:
    Initial Access:      78%  ████████░░
    Execution:           82%  █████████░
    Persistence:         71%  ████████░░
    Priv Escalation:     65%  ███████░░░
    Defense Evasion:     52%  ██████░░░░  <-- Priority gap
    Credential Access:   58%  ██████░░░░  <-- Priority gap
    Discovery:           45%  █████░░░░░
    Lateral Movement:    61%  ███████░░░
    Collection:          50%  ██████░░░░
    Exfiltration:        55%  ██████░░░░
    C2:                  67%  ███████░░░

TOP PRIORITY GAPS (30-day remediation):
  1. T1055 Process Injection — used by all 3 actors, 0 detections
  2. T1003.006 DCSync — used by FIN7 and Lazarus, 0 detections
  3. T1070.004 File Deletion — evidence destruction, 0 detections

INVESTMENT RECOMMENDATION:
  Closing top 10 gaps requires: 2 detection engineer FTEs, 60 days
  Expected coverage improvement: 64% -> 76%
```
