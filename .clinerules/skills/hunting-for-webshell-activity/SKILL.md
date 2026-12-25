---
name: hunting-for-webshell-activity
description: Ejecuta una caza de amenazas basada en hipótesis para el despliegue de web shells (T1505.003) en servidores expuestos a Internet, analizando la creación de archivos en directorios web, la generación sospechosa de procesos hijos desde procesos del servidor web y patrones de solicitudes HTTP anómalos. Úsese al buscar web shells tras el compromiso de una aplicación pública, cuando las alertas de EDR/SIEM se disparen por anomalías en procesos del servidor web o durante la respuesta a incidentes en infraestructura expuesta a Internet.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- webshell
- persistence
- web-server
- t1505
- proactive-detection
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Restore Access
- Process Termination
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

# Caza de Actividad de Webshells

## Cuándo Usar

- Al buscar proactivamente indicadores de actividad de webshells en el entorno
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
| T1505.003 | Web Shell |
| T1190 | Exploit Public-Facing Application |
| T1059.001 | PowerShell |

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

1. **Escenario 1**: Web shell China Chopper mediante vulnerabilidad en IIS
2. **Escenario 2**: ASPXSpy a través de una carga de archivos vulnerable
3. **Escenario 3**: Shell PHP oculta en un archivo de imagen
4. **Escenario 4**: Shell JSP a través de la consola de administración de Tomcat

## Formato de Salida

```
Hunt ID: TH-HUNTIN-[DATE]-[SEQ]
Technique: T1505.003
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
