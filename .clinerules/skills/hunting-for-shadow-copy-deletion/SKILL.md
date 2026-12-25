---
name: hunting-for-shadow-copy-deletion
description: Ejecuta una caza de amenazas basada en hipótesis para la eliminación de copias instantáneas de volumen (T1490) consultando la telemetría de SIEM/EDR en busca de vssadmin, wmic shadowcopy y comandos de PowerShell para eliminar shadow copies. Úsese al buscar preparación de ransomware o actividad antiforense, tras alertas de inteligencia de amenazas sobre campañas activas o cuando se disparen alertas por comandos de eliminación de copias instantáneas.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- shadow-copy
- ransomware
- anti-forensics
- t1490
- proactive-detection
d3fend_techniques:
- Platform Hardening
- Restore Object
- Restore Configuration
- Restore Software
- Software Update
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1486
---

# Caza de Eliminación de Copias Instantáneas (Shadow Copies)

## Cuándo Usar

- Al buscar proactivamente indicadores de eliminación de copias instantáneas en el entorno
- Después de que la inteligencia de amenazas indique campañas activas que utilizan estas técnicas
- Durante la respuesta a incidentes para delimitar el compromiso relacionado con estas técnicas
- Cuando las alertas de EDR o SIEM se activen ante indicadores relacionados
- Durante evaluaciones periódicas de seguridad y ejercicios de purple team

## Prerrequisitos

- Plataforma EDR con telemetría de procesos y red (CrowdStrike, MDE, SentinelOne)
- SIEM con datos de registro relevantes ingeridos (Splunk, Elastic, Sentinel)
- Sysmon desplegado con una configuración exhaustiva
- Reenvío de Windows Security Event Log habilitado
- Fuentes de inteligencia de amenazas para correlación de IOC

## Flujo de Trabajo

1. **Formular Hipótesis**: Defina una hipótesis comprobable basada en inteligencia de amenazas o análisis de brechas de ATT&CK.
2. **Identificar Fuentes de Datos**: Determine qué registros y telemetría se necesitan para validar o refutar la hipótesis.
3. **Ejecutar Consultas**: Ejecute consultas de detección en las plataformas SIEM y EDR para recopilar eventos relevantes.
4. **Analizar Resultados**: Examine los resultados en busca de anomalías, correlacionando múltiples fuentes de datos.
5. **Validar Hallazgos**: Distinga los verdaderos positivos de los falsos positivos mediante análisis contextual.
6. **Correlacionar Actividad**: Vincule los hallazgos a cadenas de ataque más amplias y TTP de actores de amenazas.
7. **Documentar e Informar**: Registre los hallazgos, actualice las reglas de detección y recomiende acciones de respuesta.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1490 | Inhibit System Recovery |
| T1486 | Data Encrypted for Impact |
| T1485 | Data Destruction |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| CrowdStrike Falcon | Telemetría EDR y detección de amenazas |
| Microsoft Defender for Endpoint | Caza avanzada con KQL |
| Splunk Enterprise | Análisis de registros SIEM con consultas SPL |
| Elastic Security | Reglas de detección y línea de tiempo de investigación |
| Sysmon | Monitoreo detallado de eventos de Windows |
| Velociraptor | Recolección de artefactos en endpoints y caza |
| Sigma Rules | Formato de reglas de detección multiplataforma |

## Escenarios Comunes

1. **Escenario 1**: Ransomware eliminando copias instantáneas antes del cifrado
2. **Escenario 2**: `vssadmin delete shadows /all /quiet` previo al cifrado
3. **Escenario 3**: Eliminación de shadow copies con WMIC mediante PowerShell
4. **Escenario 4**: `bcdedit` deshabilitando el modo de recuperación antes del impacto

## Formato de Salida

```
Hunt ID: TH-HUNTIN-[DATE]-[SEQ]
Technique: T1490
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
