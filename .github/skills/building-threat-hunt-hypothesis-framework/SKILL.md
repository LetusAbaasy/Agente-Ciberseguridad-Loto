---`r`n---
name: building-threat-hunt-hypothesis-framework
description: Construye un flujo de trabajo sistemático de búsqueda de amenazas que convierte la inteligencia de amenazas y el análisis de brechas en ATT&CK en hipótesis testables, luego las ejecuta y valida mediante consultas a EDR/SIEM (CrowdStrike, Defender, Splunk, Elastic, Sysmon, Velociraptor, Sigma) y documenta los hallazgos en un informe estandarizado de búsqueda. Utiliza cuando se planea o ejecuta una búsqueda proactiva de amenazas o al delimitar una compromiso a partir de una pista basada en inteligencia o anomalía.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- methodology
- hypothesis
- threat-intelligence
- hunting-framework
- proactive-detection
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1071
- T1059.001
- T1055
- T1547
---`r`n# Building Threat Hunt Hypothesis Framework

## When to Use

- Cuando se busca proactivamente por indicadores de la construcción del marco de hipótesis para búsqueda de amenazas en el entorno
- Después de que la inteligencia de amenazas indique campañas activas utilizando estas técnicas
- Durante respuesta a incidentes para delimitar compromiso relacionado con estas técnicas
- Cuando alertas de EDR o SIEM se disparan sobre indicadores relacionados
- Durante evaluaciones periódicas de seguridad y ejercicios de equipo púrpura

## Prerequisites

- Plataforma EDR con telemetría de procesos y redes (CrowdStrike, MDE, SentinelOne)
- SIEM con datos de registro relevantes ingreados (Splunk, Elastic, Sentinel)
- Sysmon desplegado con configuración completa
- Activado el envío de registros del Event Log de Windows Security
- Flujos de inteligencia de amenazas para correlación de IOC

## Workflow

1. **Formular Hipótesis**: Define una hipótesis testable basada en la inteligencia de amenazas o análisis de brechas en ATT&CK.
2. **Identificar Fuentes de Datos**: Determinar qué registros y telemetría se necesitan para validar o refutar la hipótesis.
3. **Ejecutar Consultas**: Ejecuta consultas de detección contra plataformas SIEM y EDR para recopilar eventos relevantes.
4. **Analizar Resultados**: Examina los resultados de las consultas en busca de anomalías, correlacionando entre múltiples fuentes de datos.
5. **Validar Hallazgos**: Distingue verdaderos positivos de falsos positivos mediante análisis contextual.
6. **Correlacionar Actividad**: Relaciona hallazgos con cadenas de ataques más amplias y TTPs del actor de amenaza.
7. **Documentar y Reportar**: Registra hallazgos, actualiza reglas de detección y recomienda acciones de respuesta.

## Key Concepts

| Concept | Description |
|---------|-------------|
| TA0001 | Acceso Inicial |
| TA0003 | Persistencia |
| TA0008 | Movimiento Lateral |
| TA0010 | Exfiltración |

## Tools & Systems

| Tool | Purpose |
|------|---------|
| CrowdStrike Falcon | Telemetría EDR y detección de amenazas |
| Microsoft Defender for Endpoint | Búsqueda avanzada con KQL |
| Splunk Enterprise | Análisis de registros SIEM con consultas SPL |
| Elastic Security | Reglas de detección e investigación en línea temporal |
| Sysmon | Monitoreo detallado de eventos de Windows |
| Velociraptor | Recolección de artefactos en endpoint y búsqueda |
| Sigma Rules | Formato de regla de detección multiplataforma |

## Common Scenarios

1. **Scenario 1**: Búsqueda impulsada por inteligencia basada en informe de campaña APT
2. **Scenario 2**: Análisis de brechas en ATT&CK que impulsa la creación de hipótesis
3. **Scenario 3**: Hipótesis impulsada por anomalía desde investigación de alerta UEBA
4. **Scenario 4**: Búsqueda de conciencia situacional basada en amenazas del sector industrial

## Output Format

```
Hunt ID: TH-BUILDI-[DATE]-[SEQ]
Technique: TA0001
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```