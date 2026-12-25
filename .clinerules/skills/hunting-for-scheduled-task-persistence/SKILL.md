---
name: hunting-for-scheduled-task-persistence
description: Ejecuta una caza de amenazas basada en hipótesis para la persistencia mediante tareas programadas de Windows (T1053), guiando consultas SIEM/EDR sobre eventos de creación de tareas (p. ej., Event ID 4698), acciones sospechosas y patrones de programación inusuales. Úsese al buscar persistencia mediante tareas programadas, después de que la inteligencia de amenazas marque campañas relacionadas, durante la respuesta a incidentes o cuando se disparen alertas por actividad de schtasks/at.exe.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- scheduled-tasks
- persistence
- t1053
- proactive-detection
d3fend_techniques:
- Execution Isolation
- Process Termination
- Hardware-based Process Isolation
- Platform Monitoring
- Process Suspension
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
- T1547
---

# Caza de Persistencia Mediante Tareas Programadas

## Cuándo Usar

- Al buscar proactivamente indicadores de persistencia mediante tareas programadas en el entorno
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
| T1053.005 | Scheduled Task |
| T1053.003 | Cron |
| T1053.002 | At |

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

1. **Escenario 1**: Persistencia de Cobalt Strike mediante `schtasks` creando un beacon periódico
2. **Escenario 2**: Tarea programada de ransomware para reejecución tras reinicio
3. **Escenario 3**: Tarea APT con PowerShell codificado ejecutándose cada 30 minutos
4. **Escenario 4**: Tarea de usuario interno para copiar periódicamente archivos confidenciales

## Formato de Salida

```
Hunt ID: TH-HUNTIN-[DATE]-[SEQ]
Technique: T1053.005
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
