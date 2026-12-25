---
name: perfilado-grupos-actores-amenazas
description: 'Desarrolla perfiles integrales de actores de amenazas para grupos APT,
  organizaciones criminales y colectivos hacktivistas agregando documentación de TTP,
  datos históricos de campañas, huellas de herramientas e indicadores de atribución desde
  múltiples fuentes de inteligencia. Úsese al informar a ejecutivos sobre amenazas
  específicas del sector, actualizar supuestos de modelado de amenazas o priorizar
  controles defensivos frente a adversarios concretos. Se activa para solicitudes que
  involucren grupos de MITRE ATT&CK, perfiles APT de Mandiant, nomenclatura de adversarios
  de CrowdStrike o informes sectoriales de amenazas.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- MITRE-ATT&CK
- actor-amenazas
- APT
- CrowdStrike
- Mandiant
- atribucion
- kill-chain
- NIST-CSF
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
- T1566
---
# Perfilado de grupos de actores de amenazas

## Cuándo usar

Use esta habilidad cuando:
- Actualice el modelo de amenazas de la organización con perfiles de grupos adversarios observados recientemente atacando su sector
- Prepare un informe ejecutivo sobre grupos APT alineados con eventos geopolíticos que afecten a su negocio
- Facilite a los analistas del SOC comprender los objetivos y TTP de los atacantes para mejorar el ajuste de detecciones

**No usar** esta habilidad para atribución de incidentes en tiempo real; la atribución durante incidentes activos debe posponerse en favor de la contención. El refinamiento del perfil se realiza tras el incidente.

## Prerrequisitos

- Acceso a la base de datos MITRE ATT&CK Groups (https://attack.mitre.org/groups/)
- Suscripción comercial de inteligencia de amenazas (Mandiant Advantage, CrowdStrike Falcon Intelligence o Recorded Future)
- Membresía en ISAC específica del sector para inteligencia dirigida (FS-ISAC, H-ISAC, E-ISAC)
- Plantilla de perfil estructurada (véase el flujo de trabajo a continuación)

## Flujo de trabajo

### Paso 1: Identificar actores de amenazas relevantes

Cruce el sector, la geografía y la pila tecnológica de su organización con patrones conocidos de selección de objetivos de adversarios. Fuentes:
- MITRE ATT&CK Groups: más de 130 grupos estatales y criminales documentados con mapeos de TTP
- CrowdStrike Annual Threat Report: nomenclatura de adversarios por estado-nación (BEAR=Rusia, PANDA=China, KITTEN=Irán, CHOLLIMA=Corea del Norte)
- Mandiant M-Trends: informe anual con estadísticas de objetivos específicas por sector
- Catálogo CISA Known Exploited Vulnerabilities (KEV): identifica vulnerabilidades explotadas activamente por actores de amenazas específicos

Preseleccione entre 5 y 10 grupos con mayor probabilidad de apuntar a su organización según la alineación sectorial y la actividad reciente.

### Paso 2: Recopilar datos del perfil

Para cada adversario, documente las siguientes dimensiones estándar:

**Identidad**: ID de grupo ATT&CK (p. ej., G0016 para APT29), alias (Cozy Bear, The Dukes, Midnight Blizzard), posible estado-nación patrocinador

**Motivaciones**: Espionaje, beneficio económico, disrupción, robo de propiedad intelectual

**Objetivos**: Sectores, geografías, tamaños de organización, objetivos tecnológicos (OT/IT, nube, cadena de suministro)

**Capacidades**: Malware personalizado (p. ej., SUNBURST, MiniDuke de APT29), explotación de 0-days frente a CVE conocidos, capacidad de ataque a la cadena de suministro

**Historial de campañas**: Operaciones notables con fechas (SolarWinds 2020, Exchange Server 2021, etc.)

**TTP por fase de ATT&CK**: Documente las 5 técnicas principales por fase táctica

### Paso 3: Mapear TTP a ATT&CK

Utilizando `mitreattack-python`:
```python
from mitreattack.stix20 import MitreAttackData

mitre = MitreAttackData("enterprise-attack.json")
apt29 = mitre.get_object_by_attack_id("G0016", "groups")
techniques = mitre.get_techniques_used_by_group(apt29)

profile = {}
for item in techniques:
    tech = item["object"]
    tid = tech["external_references"][0]["external_id"]
    tactic = [p["phase_name"] for p in tech.get("kill_chain_phases", [])]
    profile[tid] = {"name": tech["name"], "tactics": tactic}
```

### Paso 4: Evaluar la cobertura de detección frente al perfil

Compare la lista de técnicas del adversario con su matriz de cobertura de detección (a partir de la capa de ATT&CK Navigator). Identifique:
- Técnicas empleadas por este grupo en las que no existe detección (brechas críticas)
- Técnicas en las que existe cobertura parcial (registro pero sin alerta)
- Controles compensatorios cuando la detección no sea viable (segmentación de red como mitigación para movimiento lateral)

### Paso 5: Empaquetar el perfil para distribución

Estructure el perfil final según las diferentes audiencias:
- **Resumen ejecutivo** (1 página): Quién, motivación, campañas recientes, principal riesgo para la organización y acciones prioritarias recomendadas
- **Informe para analistas del SOC** (3–5 páginas): Lista completa de TTP con estado de detección, lista de IOC e hipótesis de caza
- **Apéndice técnico**: Reglas YARA, detecciones Sigma y objeto JSON STIX para importación en TIP

Clasifique como TLP:AMBER para distribución interna; solicite aprobación del ISAC antes de compartir externamente.

## Conceptos clave

| Término | Definición |
|---------|------------|
| **APT** | Amenaza Persistente Avanzada: adversario sofisticado y bien financiado (normalmente un estado-nación o grupo criminal avanzado) que lleva a cabo operaciones dirigidas a largo plazo |
| **TTP** | Tácticas, Técnicas y Procedimientos: huella de comportamiento de un grupo adversario, más duradera que los IOC que cambian con frecuencia |
| **Alias** | Los actores de amenazas reciben diferentes nombres según el proveedor (APT29 = Cozy Bear = The Dukes = Midnight Blizzard = YTTRIUM) |
| **Atribución** | Proceso de asociar un ataque con un actor de amenazas específico; requiere múltiples puntos de datos independientes que lo corroboren y conlleva incertidumbre inherente |
| **Clúster** | Grupo de actividad de intrusión relacionada que puede o no ser atribuible a un solo actor; usado cuando la atribución es incierta |
| **Intrusion Set** | Tipo SDO de STIX que representa un conjunto agrupado de comportamientos adversarios con objetivos comunes, incluso si se desconoce la identidad del actor |

## Herramientas y sistemas

- **MITRE ATT&CK Groups**: Base de datos gratuita y mantenida por la comunidad de más de 130 grupos adversarios documentados con informes de campañas referenciados
- **Mandiant Advantage Threat Intelligence**: Plataforma comercial con perfiles APT detallados, familias de malware y análisis de campañas
- **CrowdStrike Falcon Intelligence**: Fuente comercial con perfiles centrados en adversarios y actualizaciones de atribución en tiempo real
- **Recorded Future Threat Intelligence**: Combina OSINT, *dark web* e inteligencia técnica para el perfilado de adversarios
- **OpenCTI**: Visualización basada en grafos de las relaciones entre actores de amenazas, herramientas y vínculos entre campañas

## Errores frecuentes

- **Perfiles centrados en IOC**: Construir perfiles en torno a direcciones IP y dominios en lugar de TTP hace que el perfil quede obsoleto en semanas a medida que la infraestructura rota.
- **Confusión de alias entre proveedores**: Mezclar dos grupos de amenazas distintos debido a malware o infraestructura compartida lleva a supuestos erróneos en el modelado de amenazas.
- **Atribución binaria**: Tratar la atribución como una certeza cuando es probabilística. Califique siempre el nivel de confianza de la atribución (Bajo/Medio/Alto).
- **Descuidar grupos criminales e internos**: Dar demasiado énfasis a los APT estatales ignorando grupos de ransomware (Cl0p, LockBit, ALPHV), que representan amenazas de mayor probabilidad para la mayoría de las organizaciones.
- **Obsolescencia del perfil**: Las TTP de los adversarios evolucionan. Los perfiles que no se actualizan trimestralmente pueden omitir cambios de técnicas, nuevo malware o cambios en los objetivos.