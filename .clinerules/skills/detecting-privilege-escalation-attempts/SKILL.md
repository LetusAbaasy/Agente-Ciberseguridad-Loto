---
name: detección-de-intentos-de-escalada-de-privilegios
description: Detecta intentos de escalada de privilegios en Windows y Linux, incluyendo manipulación de tokens de acceso, evasión de UAC, abuso de rutas de servicio sin comillas, exploits de kernel y abuso de sudo/doas. Úsalo al cazar escalada de privilegios estilo T1068, clasificar alertas de EDR/SIEM por cambios sospechosos de privilegios, acotar el compromiso durante respuesta a incidentes o validar cobertura de detección en un ejercicio de purple team.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- escalada-de-privilegios
- manipulación-de-tokens
- evasión-uac
- detección-proactiva
d3fend_techniques:
- Token Binding
- Executable Denylisting
- Execution Isolation
- Restore Access
- Reissue Credential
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
- T1068
---

# Detección de Intentos de Escalada de Privilegios

## Cuándo Usar

- Al cazar de forma proactiva indicadores de intentos de escalada de privilegios en el entorno
- Cuando la inteligencia de amenazas indica campañas activas que utilizan estas técnicas
- Durante la respuesta a incidentes para acotar el alcance del compromiso relacionado con estas técnicas
- Cuando se activan alertas de EDR o SIEM por indicadores relacionados
- Durante evaluaciones periódicas de seguridad y ejercicios de purple team

## Requisitos Previos

- Plataforma EDR con telemetría de procesos y red (CrowdStrike, MDE, SentinelOne)
- SIEM con datos de registro relevantes ingeridos (Splunk, Elastic, Sentinel)
- Sysmon desplegado con una configuración integral
- Reenvío de registros de eventos de seguridad de Windows habilitado
- Fuentes de inteligencia de amenazas para correlación de IOCs

## Flujo de Trabajo

1. **Formular Hipótesis**: Definir una hipótesis comprobable basada en inteligencia de amenazas o análisis de brechas de ATT&CK.
2. **Identificar Fuentes de Datos**: Determinar qué registros y telemetría se necesitan para validar o refutar la hipótesis.
3. **Ejecutar Consultas**: Ejecutar consultas de detección en plataformas SIEM y EDR para recopilar eventos relevantes.
4. **Analizar Resultados**: Examinar los resultados de las consultas en busca de anomalías, correlacionando múltiples fuentes de datos.
5. **Validar Hallazgos**: Distinguir verdaderos positivos de falsos positivos mediante análisis contextual.
6. **Correlacionar Actividad**: Vincular los hallazgos con cadenas de ataque más amplias y TTPs de actores de amenazas.
7. **Documentar y Reportar**: Registrar hallazgos, actualizar reglas de detección y recomendar acciones de respuesta.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1134 | Manipulación de Tokens de Acceso |
| T1548.002 | Evasión de UAC |
| T1068 | Explotación para Escalada de Privilegios |
| T1574.009 | Ruta de Servicio sin Comillas |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| CrowdStrike Falcon | Telemetría EDR y detección de amenazas |
| Microsoft Defender for Endpoint | Caza avanzada con KQL |
| Splunk Enterprise | Análisis de registros SIEM con consultas SPL |
| Elastic Security | Reglas de detección y línea de tiempo de investigación |
| Sysmon | Monitoreo detallado de eventos de Windows |
| Velociraptor | Recolección de artefactos y caza en endpoints |
| Sigma Rules | Formato de reglas de detección multiplataforma |

## Escenarios Comunes

1. **Escenario 1**: Exploit Potato para suplantación de token SYSTEM
2. **Escenario 2**: Técnica de evasión de UAC con Fodhelper.exe
3. **Escenario 3**: Escalada de privilegios con PrintSpoofer de servicio a SYSTEM
4. **Escenario 4**: Exploit de kernel por CVE para escalada local de privilegios

## Formato de Salida

```
Hunt ID: TH-DETECT-[DATE]-[SEQ]
Technique: T1134
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
