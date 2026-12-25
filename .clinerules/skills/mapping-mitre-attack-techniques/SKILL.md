---
name: mapear-tecnicas-mitre-attack
description: 'Mapea comportamientos adversarios observados, alertas de seguridad y
  reglas de detección a técnicas y subtécnicas de MITRE ATT&CK para cuantificar la
  cobertura de detección y guiar la priorización de controles. Úsalo al construir
  un mapa de calor de cobertura ATT&CK, etiquetar alertas del SIEM con ID de técnicas,
  alinear controles de seguridad a playbooks de adversarios o informar la exposición
  a amenazas a ejecutivos. Se activa para solicitudes relacionadas con ATT&CK Navigator,
  reglas Sigma, MITRE D3FEND o análisis de brechas de cobertura.'
domain: cybersecurity
subdomain: threat-intelligence
tags:
- MITRE-ATT&CK
- ATT&CK-Navigator
- Sigma
- D3FEND
- TTP
- ingenieria-de-deteccion
- NIST-CSF
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
- T1685.002
---

# Mapeo de técnicas MITRE ATT&CK

## Cuándo utilizarlo

Usa esta habilidad cuando:
- Generes un mapa de calor de cobertura ATT&CK para mostrar qué técnicas aborda tu pila de detección
- Etiquetes casos de uso existentes en el SIEM o reglas Sigma con ID de técnicas ATT&CK para informes estructurados
- Alinees la hoja de ruta de tu programa de seguridad con grupos adversarios específicos que atacan a tu sector

**No uses** esta habilidad para triaje de incidentes en tiempo real: el mapeo a ATT&CK es una actividad analítica que se realiza mejor después de la detección o durante la planificación de threat hunting.

## Requisitos previos

- Acceso a la base de conocimiento MITRE ATT&CK (https://attack.mitre.org) o al paquete local de datos STIX de ATT&CK
- Aplicación web ATT&CK Navigator o instalación local (https://mitre-attack.github.io/attack-navigator/)
- Inventario de reglas de detección existentes (Sigma, Splunk, Sentinel KQL) para evaluar la cobertura actual
- Librería Python de ATT&CK: `pip install mitreattack-python`

## Flujo de trabajo

### Paso 1: Obtener datos actualizados de ATT&CK

Descarga el paquete STIX más reciente de ATT&CK para la matriz relevante (Enterprise, Mobile, ICS):

```bash
curl -o enterprise-attack.json \
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
```

Usa la librería `mitreattack-python` para consultar técnicas de forma programática:

```python
from mitreattack.stix20 import MitreAttackData

mitre = MitreAttackData("enterprise-attack.json")
techniques = mitre.get_techniques(remove_revoked_deprecated=True)
for t in techniques[:5]:
    print(t["external_references"][0]["external_id"], t["name"])
```

### Paso 2: Mapear detecciones existentes a técnicas

Para cada regla del SIEM o archivo Sigma, asigna los ID de técnicas ATT&CK. Las reglas Sigma admiten etiquetado nativo de ATT&CK:

```yaml
tags:
  - attack.execution
  - attack.t1059.001  # PowerShell
  - attack.t1059.003  # Windows Command Shell
```

Crea una matriz de cobertura: enumera cada ID de técnica y márcala como: Detectada (se dispara una alerta), Registrada (existen datos pero sin alerta) o Ciega (sin fuente de datos).

### Paso 3: Priorizar brechas de cobertura usando inteligencia de amenazas

Cruza las brechas de cobertura con los grupos adversarios que atacan a tu sector. Utiliza los datos de Groups de ATT&CK:

```python
groups = mitre.get_groups()
apt29 = mitre.get_object_by_attack_id("G0016", "groups")
apt29_techniques = mitre.get_techniques_used_by_group(apt29)
for t in apt29_techniques:
    print(t["object"]["external_references"][0]["external_id"])
```

Prioriza agregar detección para las técnicas empleadas por grupos de alta prioridad donde tu cobertura sea ciega.

### Paso 4: Construir el mapa de calor en Navigator

Exporta las puntuaciones de cobertura como una capa JSON para ATT&CK Navigator:

```python
import json

layer = {
    "name": "SOC Detection Coverage Q1 2025",
    "versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},
    "domain": "enterprise-attack",
    "techniques": [
        {"techniqueID": "T1059.001", "score": 100, "comment": "Splunk rule: PS_Encoded_Command"},
        {"techniqueID": "T1071.001", "score": 50, "comment": "Logged only, no alert"},
        {"techniqueID": "T1055", "score": 0, "comment": "No coverage — blind spot"}
    ],
    "gradient": {"colors": ["#ff6666", "#ffe766", "#8ec843"], "minValue": 0, "maxValue": 100}
}
with open("coverage_layer.json", "w") as f:
    json.dump(layer, f)
```

Importa la capa en ATT&CK Navigator (https://mitre-attack.github.io/attack-navigator/) para visualizarla.

### Paso 5: Generar informe ejecutivo de cobertura

Resume la cobertura por categoría de táctica (Acceso inicial, Ejecución, Persistencia, etc.) con recuentos y porcentajes. Entrega una lista priorizada por riesgo de las 10 principales técnicas sin cobertura según la frecuencia de uso de los grupos adversarios. Recomienda fuentes de datos adicionales (por ejemplo, "Habilitar PowerShell Script Block Logging para cubrir 12 brechas de subtécnicas de Ejecución").

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Técnica ATT&CK** | Método específico del adversario identificado por un número T (p. ej., T1059 = Command and Scripting Interpreter) |
| **Subtécnica** | Variante más granular de una técnica (p. ej., T1059.001 = PowerShell, T1059.003 = Windows Command Shell) |
| **Táctica** | Categoría del objetivo adversario en ATT&CK: Acceso inicial, Ejecución, Persistencia, Escalada de privilegios, Evasión de defensas, Acceso a credenciales, Descubrimiento, Movimiento lateral, Recopilación, C&C, Exfiltración, Impacto |
| **Fuente de datos** | Componente de ATT&CK v10+ que identifica la telemetría requerida para detectar una técnica (p. ej., Process Creation, Network Traffic) |
| **Puntuación de cobertura** | Valor numérico (0–100) que representa la completitud de detección para una técnica: 0=ciega, 50=solo registrada, 100=con alerta |
| **MITRE D3FEND** | Ontología defensiva de contramedidas que complementa a ATT&CK mapeando técnicas defensivas con las de ataque que mitigan |

## Herramientas y sistemas

- **ATT&CK Navigator**: Herramienta web de visualización en mapas de calor para superponer puntuaciones de cobertura y anotaciones sobre la matriz ATT&CK
- **mitreattack-python**: Librería oficial de Python de MITRE para acceso programático a los datos STIX de ATT&CK (técnicas, grupos, software, mitigaciones)
- **Atomic Red Team**: Librería de pruebas alineada con MITRE que proporciona pruebas atómicas para validar la detección de cada técnica
- **Sigma**: Formato de reglas de detección compatible con etiquetado ATT&CK, traducible a Splunk, Sentinel, QRadar y Elastic
- **ATT&CK Workbench**: Base de conocimiento ATT&CK autohospedada para organizaciones que mantienen extensiones personalizadas

## Errores comunes

- **Sobreestimar la cobertura**: Registrar una fuente de datos (por ejemplo, eventos de creación de procesos) no significa que la técnica asociada esté detectada: una regla debe activarse realmente ante patrones maliciosos.
- **Mapear solo a nivel de táctica**: Etiquetar una regla únicamente como `attack.execution` sin un ID de técnica específico impide el análisis granular de brechas.
- **Ignorar las subtécnicas**: Muchos adversarios utilizan subtécnicas específicas. Cubrir T1059 (padre) no implica cubrir T1059.005 (Visual Basic).
- **Mapeo estático sin actualizaciones**: ATT&CK publica versiones importantes cada año. Los mapas quedan obsoletos a medida que se añaden, revisan o retiran técnicas.
- **No mapear a grupos adversarios**: Los mapas genéricos no distinguen entre técnicas empleadas por APT que apuntan a tu sector frente a malware genérico.
