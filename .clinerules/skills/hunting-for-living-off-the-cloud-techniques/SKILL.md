---
name: hunting-for-living-off-the-cloud-techniques
description: 'Busca el abuso por parte de adversarios de servicios legítimos en la nube (Azure, AWS, GCP y plataformas SaaS) para comando y control, preparación de datos y exfiltración, es decir, técnicas de "living off the cloud" que se confunden con la actividad normal de APIs y servicios en la nube. Usar al realizar threat hunting de canales C2 nativos de la nube, uso anómalo de servicios de almacenamiento/SaaS para preparación de datos o exfiltración oculta en tráfico legítimo en la nube.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- cloud-abuse
- c2
- lotc
- saas
- proactive-detection
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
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
- T1048
---

# Búsqueda de Técnicas Living Off The Cloud

## Cuándo Usar

- Al realizar búsqueda proactiva de indicadores de técnicas *living off the cloud* en el entorno
- Después de que la inteligencia de amenazas indique campañas activas que utilizan estas técnicas
- Durante la respuesta a incidentes para determinar el alcance del compromiso relacionado con estas técnicas
- Cuando las alertas de EDR o SIEM se activen por indicadores relacionados
- Durante evaluaciones periódicas de seguridad y ejercicios de purple team

## Requisitos Previos

- Plataforma EDR con telemetría de procesos y de red (CrowdStrike, MDE, SentinelOne)
- SIEM con datos de registros relevantes ingeridos (Splunk, Elastic, Sentinel)
- Sysmon desplegado con una configuración integral
- Reenvío de registros de eventos de seguridad de Windows habilitado
- Fuentes de inteligencia de amenazas para correlación de IOCs

## Flujo de Trabajo

1. **Formular la Hipótesis**: Definir una hipótesis comprobable basada en inteligencia de amenazas o análisis de brechas de ATT&CK.
2. **Identificar Fuentes de Datos**: Determinar qué registros y telemetría se necesitan para validar o refutar la hipótesis.
3. **Ejecutar Consultas**: Ejecutar consultas de detección en plataformas SIEM y EDR para recopilar los eventos relevantes.
4. **Analizar Resultados**: Examinar los resultados de las consultas en busca de anomalías, correlacionando múltiples fuentes de datos.
5. **Validar Hallazgos**: Distinguir falsos positivos de verdaderos positivos mediante análisis contextual.
6. **Correlacionar Actividad**: Vincular los hallazgos con cadenas de ataque más amplias y TTPs de actores de amenazas.
7. **Documentar e Informar**: Registrar hallazgos, actualizar reglas de detección y recomendar acciones de respuesta.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1102 | Servicio web |
| T1567 | Exfiltración a través de servicio web |
| T1537 | Transferencia de datos a cuenta en la nube |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| CrowdStrike Falcon | Telemetría EDR y detección de amenazas |
| Microsoft Defender for Endpoint | Búsqueda avanzada con KQL |
| Splunk Enterprise | Análisis de registros SIEM con consultas SPL |
| Elastic Security | Reglas de detección y línea de tiempo de investigación |
| Sysmon | Monitoreo detallado de eventos de Windows |
| Velociraptor | Recolección de artefactos de endpoints y hunting |
| Sigma Rules | Formato de reglas de detección multiplataforma |

## Escenarios Comunes

1. **Escenario 1**: C2 a través de webhooks de Discord para entrega de comandos
2. **Escenario 2**: Exfiltración de datos hacia la API de bots de Telegram
3. **Escenario 3**: Malware que utiliza Azure Functions para C2 dinámico
4. **Escenario 4**: Preparación (*staging*) de datos robados en Google Docs o páginas de Notion

## Formato de Salida

```
Hunt ID: TH-HUNTIN-[DATE]-[SEQ]
Technique: T1102
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
