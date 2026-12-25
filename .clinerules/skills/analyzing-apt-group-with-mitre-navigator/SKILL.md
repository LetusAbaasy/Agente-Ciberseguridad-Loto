---
name: analizando-grupo-apt-con-mitre-navigator
description: Consulta datos de ATT&CK con attackcti, mitreattack-python y stix2, luego crea capas del MITRE ATT&CK Navigator y superposiciones multicapa que mapean los TTP de uno o más grupos APT para análisis de brechas de detección. Úsalo para comparar la cobertura de técnicas de actores de amenaza, identificar brechas en ingeniería de detección o generar visualizaciones del Navigator para informes de inteligencia de amenazas.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- mitre-attack
- navigator
- apt
- threat-actor
- ttp-analysis
- heatmap
- detection-gap
- threat-intelligence
d3fend_techniques:
- Denegación de ejecutables
- Aislamiento de ejecución
- Validación de consistencia de metadatos de archivos
- Conversión de formatos de contenido
- Análisis del contenido de archivos
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1059.001
- T1071.001
- T1003.001
- T1486
- T1547.001
---
# Analizando el grupo APT con MITRE ATT&CK Navigator

## Descripción general

MITRE ATT&CK Navigator es una herramienta basada en web para anotar y explorar matrices ATT&CK, lo que permite a los analistas visualizar la cobertura de las técnicas de los actores de amenazas, comparar múltiples grupos de APT, identificar brechas de detección y crear estrategias de defensa basadas en amenazas. Esta habilidad cubre la consulta de datos ATT&CK mediante programación, el mapeo de TTP del grupo APT a capas de Navigator, la creación de superposiciones de múltiples capas para el análisis de brechas y la generación de informes de inteligencia procesables para los equipos de ingeniería de detección.

## Cuándo utilizar

- Al investigar incidentes de seguridad que requieran analizar grupo apto con navegador mitre
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.9+ con bibliotecas ` attackcti `, ` mitreattack-python `, ` stix2 `, ` requests `
- Navegador ATT&CK (https://mitre-attack.github.io/attack-navigator/) o implementación local
- Comprensión de la matriz empresarial ATT&CK: 14 tácticas, más de 200 técnicas y subtécnicas
- Acceso a informes de inteligencia de amenazas o MISP/OpenCTI para datos de actores de amenazas
- Familiaridad con los objetos de patrón de ataque y conjunto de intrusión STIX 2.1

## Conceptos clave

### Capas del navegador ATT&CK

Las capas del navegador son archivos JSON que anotan técnicas ATT&CK con partituras, colores, comentarios y metadatos. Cada capa puede representar el uso de técnicas de un único grupo APT, un mapa de capacidad de detección o una superposición combinada. La versión 4.5 de Layer admite dominios de ataque empresarial, ataque móvil y ataque ics con filtrado por plataforma (Windows, Linux, macOS, nube, Azure AD, Office 365, SaaS).

### Perfiles de grupo APT en ATT&CK

ATT&CK cataloga más de 140 grupos de amenazas con el uso de técnicas documentadas. Cada perfil de grupo incluye alias, sectores objetivo, campañas asociadas, software utilizado y asignaciones de técnicas con detalles a nivel de procedimiento. Los grupos se identifican mediante códigos G (por ejemplo, G0016 para APT29, G0007 para APT28, G0032 para Lazarus Group).

### Análisis multicapa

Navigator admite la carga de múltiples capas simultáneamente, lo que permite a los analistas superponer los TTP de los actores de amenazas contra la cobertura de detección para identificar brechas, comparar múltiples grupos APT para encontrar técnicas comunes que valga la pena priorizar y realizar un seguimiento de los cambios en la cobertura de las técnicas a lo largo del tiempo.

## Flujo de trabajo

### Paso 1: Consultar datos de ATT&CK para el grupo APT

```python
from attackcti import attack_client
import json

lift = attack_client()

# Get all threat groups
groups = lift.get_groups()
print(f"Total ATT&CK groups: {len(groups)}")

# Find APT29 (Cozy Bear / Midnight Blizzard)
apt29 = next((g for g in groups if g.get('name') == 'APT29'), None)
if apt29:
    print(f"Group: {apt29['name']}")
    print(f"Aliases: {apt29.get('aliases', [])}")
    print(f"Description: {apt29.get('description', '')[:300]}")

# Get techniques used by APT29 (G0016)
techniques = lift.get_techniques_used_by_group("G0016")
print(f"APT29 uses {len(techniques)} techniques")

technique_map = {}
for tech in techniques:
    tech_id = ""
    for ref in tech.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            tech_id = ref.get("external_id", "")
            break
    if tech_id:
        tactics = [p.get("phase_name", "") for p in tech.get("kill_chain_phases", [])]
        technique_map[tech_id] = {
            "name": tech.get("name", ""),
            "tactics": tactics,
            "description": tech.get("description", "")[:500],
            "platforms": tech.get("x_mitre_platforms", []),
            "data_sources": tech.get("x_mitre_data_sources", []),
        }
```
### Paso 2: Generar capa de navegador JSON

```python
def create_navigator_layer(group_name, technique_map, color="#ff6666"):
    techniques_list = []
    for tech_id, info in technique_map.items():
        for tactic in info["tactics"]:
            techniques_list.append({
                "techniqueID": tech_id,
                "tactic": tactic,
                "color": color,
                "comment": info["name"],
                "enabled": True,
                "score": 100,
                "metadata": [
                    {"name": "group", "value": group_name},
                    {"name": "platforms", "value": ", ".join(info["platforms"])},
                ],
            })

    layer = {
        "name": f"{group_name} TTP Coverage",
        "versions": {"attack": "16.1", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Techniques attributed to {group_name}",
        "filters": {
            "platforms": ["Linux", "macOS", "Windows", "Cloud",
                          "Azure AD", "Office 365", "SaaS", "Google Workspace"]
        },
        "sorting": 0,
        "layout": {
            "layout": "side", "aggregateFunction": "average",
            "showID": True, "showName": True,
            "showAggregateScores": False, "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_list,
        "gradient": {"colors": ["#ffffff", color], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": f"Used by {group_name}", "color": color},
            {"label": "Not observed", "color": "#ffffff"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }
    return layer

layer = create_navigator_layer("APT29", technique_map)
with open("apt29_layer.json", "w") as f:
    json.dump(layer, f, indent=2)
print("[+] Layer saved: apt29_layer.json")
```
### Paso 3: Comparar varios grupos APT

```python
groups_to_compare = {"G0016": "APT29", "G0007": "APT28", "G0032": "Lazarus Group"}
group_techniques = {}

for gid, gname in groups_to_compare.items():
    techs = lift.get_techniques_used_by_group(gid)
    tech_ids = set()
    for t in techs:
        for ref in t.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tech_ids.add(ref.get("external_id", ""))
    group_techniques[gname] = tech_ids

common_to_all = set.intersection(*group_techniques.values())
print(f"Techniques common to all groups: {len(common_to_all)}")
for tid in sorted(common_to_all):
    print(f"  {tid}")

for gname, techs in group_techniques.items():
    others = set.union(*[t for n, t in group_techniques.items() if n != gname])
    unique = techs - others
    print(f"\nUnique to {gname}: {len(unique)} techniques")
```
### Paso 4: Análisis de brechas de detección con superposición de capas

```python
# Define your current detection capabilities
detected_techniques = {
    "T1059", "T1059.001", "T1071", "T1071.001", "T1566", "T1566.001",
    "T1547", "T1547.001", "T1053", "T1053.005", "T1078", "T1027",
}

actor_techniques = set(technique_map.keys())
covered = actor_techniques.intersection(detected_techniques)
gaps = actor_techniques - detected_techniques

print(f"=== Detection Gap Analysis for APT29 ===")
print(f"Actor techniques: {len(actor_techniques)}")
print(f"Detected: {len(covered)} ({len(covered)/len(actor_techniques)*100:.0f}%)")
print(f"Gaps: {len(gaps)} ({len(gaps)/len(actor_techniques)*100:.0f}%)")

# Create gap layer (red = undetected, green = detected)
gap_techniques = []
for tech_id in actor_techniques:
    info = technique_map.get(tech_id, {})
    for tactic in info.get("tactics", [""]):
        color = "#66ff66" if tech_id in detected_techniques else "#ff3333"
        gap_techniques.append({
            "techniqueID": tech_id,
            "tactic": tactic,
            "color": color,
            "comment": f"{'DETECTED' if tech_id in detected_techniques else 'GAP'}: {info.get('name', '')}",
            "enabled": True,
            "score": 100 if tech_id in detected_techniques else 0,
        })

gap_layer = {
    "name": "APT29 Detection Gap Analysis",
    "versions": {"attack": "16.1", "navigator": "5.1.0", "layer": "4.5"},
    "domain": "enterprise-attack",
    "description": "Green = detected, Red = gap",
    "techniques": gap_techniques,
    "gradient": {"colors": ["#ff3333", "#66ff66"], "minValue": 0, "maxValue": 100},
    "legendItems": [
        {"label": "Detected", "color": "#66ff66"},
        {"label": "Detection Gap", "color": "#ff3333"},
    ],
}
with open("apt29_gap_layer.json", "w") as f:
    json.dump(gap_layer, f, indent=2)
```
### Paso 5: Análisis de desglose táctico

```python
from collections import defaultdict

tactic_breakdown = defaultdict(list)
for tech_id, info in technique_map.items():
    for tactic in info["tactics"]:
        tactic_breakdown[tactic].append({"id": tech_id, "name": info["name"]})

tactic_order = [
    "reconnaissance", "resource-development", "initial-access",
    "execution", "persistence", "privilege-escalation",
    "defense-evasion", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]

print("\n=== APT29 Tactic Breakdown ===")
for tactic in tactic_order:
    techs = tactic_breakdown.get(tactic, [])
    if techs:
        print(f"\n{tactic.upper()} ({len(techs)} techniques):")
        for t in techs:
            print(f"  {t['id']}: {t['name']}")
```
## Criterios de validación

- Datos de ATT&CK consultados exitosamente a través del servidor TAXII
- Grupo APT asignado a todas las técnicas documentadas con ejemplos de procedimientos.
- La capa del navegador JSON valida y renderiza correctamente en ATT&CK Navigator.
- La superposición multicapa muestra el actor de amenazas frente a la cobertura de detección
- El análisis de brechas de detección identifica técnicas no monitoreadas con recomendaciones de fuentes de datos
- La comparación entre grupos revela TTP compartidos y únicos
- El resultado es procesable para la priorización de ingeniería de detección.

## Referencias

- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [ATT&CK Groups](https://attack.mitre.org/groups/)
- [attackcti Python Library](https://github.com/OTRF/ATTACK-Python-Client)
- [Navigator Layer Format v4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/LAYERFORMATv4_5.md)
- [CISA Best Practices for MITRE ATT&CK Mapping](https://www.cisa.gov/sites/default/files/2023-01/Best%20Practices%20for%20MITRE%20ATTCK%20Mapping.pdf)
- [Picus: Leverage MITRE ATT&CK for Threat Intelligence](https://www.picussecurity.com/how-to-leverage-the-mitre-attack-framework-for-threat-intelligence)