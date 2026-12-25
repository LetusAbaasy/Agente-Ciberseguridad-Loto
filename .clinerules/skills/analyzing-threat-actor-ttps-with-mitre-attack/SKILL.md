---
name: analyzing-threat-actor-ttps-with-mitre-attack
description: Mapear sistemáticamente el comportamiento de actores amenazantes y las IOCs observadas al marco MITRE ATT&CK, construir mapas de calor de cobertura técnica con el ATT&CK Navigator, identificar brechas en la detección, y generar informes de inteligencia de amenaza accionables a través de las matrices Enterprise, Mobile e ICS. Utilizar cuando se analicen TTPs de actores amenazantes, correlacionando IOCs con técnicas específicas de ATT&CK, o evaluando la cobertura de detección contra el comportamiento del adversario.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- threat-intelligence
- cti
- ioc
- mitre-attack
- stix
- ttp-analysis
- threat-actors
d3fend_techniques:
- Executable Denylisting
- ejecución Isolation
- archivo Metadata Consistency validación
- Content Format Conversion
- archivo Content Análisis
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1566.001
- T1059.001
- T1071.001
- T1547.001
- T1053.005
---
# Análisis de TTPs de Actores Amenazantes con MITRE ATT&CK

## Descripción general

MITRE ATT&CK es una base de conocimiento globalmente accesible de tácticas, técnicas y procedimientos (TTPs) de adversarios basada en observaciones del mundo real. Esta habilidad cubre el mapeo sistemático del comportamiento de actores amenazantes al marco ATT&CK, la construcción de mapas de calor de cobertura técnica mediante el ATT&CK Navigator, la identificación de brechas en detección y la generación de informes de inteligencia accionables que vinculan IOCs observadas a técnicas específicas del adversario en las matrices Enterprise, Mobile e ICS.

## Cuándo usarlo

- Cuando se investiguen incidentes de seguridad que requieran el análisis de TTPs de actores amenazantes con MITRE ATT&CK
- Cuando se construyan reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se valide la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Python 3.9+ con las bibliotecas `mitreattack-python`, `attackcti`, `stix2`
- MITRE ATT&CK Navigator (despliegue web o local)
- Conocimiento de la estructura de la matriz ATT&CK: tácticas, técnicas y sub-técnicas
- Acceso a informes de inteligencia de amenazas o MISP/OpenCTI para datos de actores amenazantes
- Familiaridad con los objetos STIX 2.1 Attack Pattern

## Conceptos clave

### Estructura de la Matriz ATT&CK

La matriz ATT&CK Enterprise organiza el comportamiento adversarial en 14 tácticas (el "por qué") que contienen técnicas (el "cómo") y sub-técnicas (implementaciones específicas). Cada técnica tiene asociados datos de fuentes, detecciones, mitigaciones y ejemplos de procedimientos observados de grupos de amenazas.

### Perfiles de Grupos Amenazantes

ATT&CK cataloga más de 140 grupos de amenaza (por ejemplo, APT28, APT29, Lazarus Group, FIN7) con uso documentado de técnicas. Cada perfil de grupo incluye alias, sectores objetivo, campañas asociadas, software utilizado y mapeos de técnicas con detalle a nivel de procedimiento.

### ATT&CK Navigator

El ATT&CK Navigator es una herramienta web para crear visualizaciones personalizadas de la matriz ATT&CK. Los analistas crean capas (archivos JSON) que anotan técnicas con puntuaciones, colores, comentarios y metadatos para visualizar la cobertura del actor amenazante, capacidades de detección o evaluaciones de riesgo.

## Flujo de trabajo

### Paso 1: Consultar datos ATT&CK programáticamente

```python
from attackcti import attack_client
import json

# Initialize ATT&CK client (queries MITRE TAXII server)
lift = attack_client()

# Get all Enterprise techniques
enterprise_techniques = lift.get_enterprise_techniques()
print(f"Total Enterprise techniques: {len(enterprise_techniques)}")

# Get all threat groups
groups = lift.get_groups()
print(f"Total threat groups: {len(groups)}")

# Get specific group by name
apt29 = [g for g in groups if 'APT29' in g.get('name', '')]
if apt29:
    group = apt29[0]
    print(f"Group: {group['name']}")
    print(f"Aliases: {group.get('aliases', [])}")
    print(f"Description: {group.get('description', '')[:200]}")
```

### Paso 2: Mapear al Actor Amenazante a Técnicas ATT&CK

```python
from attackcti import attack_client

lift = attack_client()

# Get techniques used by APT29
apt29_techniques = lift.get_techniques_used_by_group("G0016")  # APT29 group ID

technique_map = {}
for entry in apt29_techniques:
    tech_id = entry.get("external_references", [{}])[0].get("external_id", "")
    tech_name = entry.get("name", "")
    description = entry.get("description", "")
    tactic_refs = [
        phase.get("phase_name", "")
        for phase in entry.get("kill_chain_phases", [])
    ]

    technique_map[tech_id] = {
        "name": tech_name,
        "tactics": tactic_refs,
        "description": description[:300],
    }

print(f"\nAPT29 uses {len(technique_map)} techniques:")
for tid, info in sorted(technique_map.items()):
    print(f"  {tid}: {info['name']} [{', '.join(info['tactics'])}]")
```

### Paso 3: Generar capa del ATT&CK Navigator

```python
import json

def create_navigator_layer(group_name, technique_map, description=""):
    """Generate ATT&CK Navigator layer JSON for a threat group."""
    techniques_list = []
    for tech_id, info in technique_map.items():
        techniques_list.append({
            "techniqueID": tech_id,
            "tactic": info["tactics"][0] if info["tactics"] else "",
            "color": "#ff6666",  # Red for observed techniques
            "comment": info["description"][:200],
            "enabled": True,
            "score": 100,
            "metadata": [
                {"name": "group", "value": group_name},
            ],
        })

    layer = {
        "name": f"{group_name} TTP Coverage",
        "versions": {
            "attack": "16.1",
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": description or f"Techniques attributed to {group_name}",
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Cloud"]},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_list,
        "gradient": {
            "colors": ["#ffffff", "#ff6666"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Observed technique", "color": "#ff6666"},
            {"label": "Not observed", "color": "#ffffff"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }

    return layer


# Generate and save layer
layer = create_navigator_layer("APT29", technique_map, "APT29 (Cozy Bear) TTP analysis")
with open("apt29_navigator_layer.json", "w") as f:
    json.dump(layer, f, indent=2)
print("[+] Navigator layer saved to apt29_navigator_layer.json")
```

### Paso 4: Identificar brechas de detección

```python
from attackcti import attack_client

lift = attack_client()

# Get all techniques with data sources
all_techniques = lift.get_enterprise_techniques()

# Build data source coverage map
data_source_coverage = {}
for tech in all_techniques:
    tech_id = tech.get("external_references", [{}])[0].get("external_id", "")
    data_sources = tech.get("x_mitre_data_sources", [])

    for ds in data_sources:
        if ds not in data_source_coverage:
            data_source_coverage[ds] = []
        data_source_coverage[ds].append(tech_id)

# Compare threat actor techniques against available detections
detected_techniques = {"T1059", "T1071", "T1566"}  # Example: techniques you can detect
actor_techniques = set(technique_map.keys())

covered = actor_techniques.intersection(detected_techniques)
gaps = actor_techniques - detected_techniques

print(f"\n=== Detection Gap Analysis for APT29 ===")
print(f"Actor techniques: {len(actor_techniques)}")
print(f"Detected: {len(covered)} ({len(covered)/len(actor_techniques)*100:.0f}%)")
print(f"Gaps: {len(gaps)} ({len(gaps)/len(actor_techniques)*100:.0f}%)")
print(f"\nUndetected techniques:")
for tech_id in sorted(gaps):
    if tech_id in technique_map:
        print(f"  {tech_id}: {technique_map[tech_id]['name']}")
```

### Paso 5: Comparación cruzada entre grupos

```python
from attackcti import attack_client

lift = attack_client()

# Compare techniques across multiple groups
groups_to_compare = {
    "G0016": "APT29",
    "G0007": "APT28",
    "G0032": "Lazarus Group",
}

group_techniques = {}
for gid, gname in groups_to_compare.items():
    techs = lift.get_techniques_used_by_group(gid)
    tech_ids = set()
    for t in techs:
        tid = t.get("external_references", [{}])[0].get("external_id", "")
        if tid:
            tech_ids.add(tid)
    group_techniques[gname] = tech_ids

# Find common and unique techniques
all_groups = list(group_techniques.keys())
common_to_all = set.intersection(*group_techniques.values())
print(f"\nTechniques common to all {len(all_groups)} groups: {len(common_to_all)}")
for tid in sorted(common_to_all):
    print(f"  {tid}")

for gname, techs in group_techniques.items():
    unique = techs - set.union(*[t for n, t in group_techniques.items() if n != gname])
    print(f"\nUnique to {gname}: {len(unique)} techniques")
```

## Criterios de validación

- Los datos ATT&CK se consultan exitosamente mediante un servidor TAXII o copia local
- El actor amenazante se mapea a técnicas específicas con ejemplos de procedimientos
- La capa JSON del ATT&CK Navigator es válida y se renderiza correctamente
- El análisis de brechas de detección identifica técnicas no monitoreadas
- La comparación cruzada entre grupos revela TTPs compartidos y únicos
- La salida es accionable para la priorización en ingeniería de detección

## Referencias

- [MITRE ATT&CK](https://attack.mitre.org/)
- [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [attackcti Python Library](https://github.com/OTRF/ATTACK-Python-Client)
- [Datos STIX de ATT&CK](https://github.com/mitre/cti)
- [Grupos de ATT&CK](https://attack.mitre.org/groups/)