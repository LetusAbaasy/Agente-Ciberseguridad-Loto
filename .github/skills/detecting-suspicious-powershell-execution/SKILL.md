---
name: deteccion-de-ejecucion-sospechosa-de-powershell
description: Caza ejecuciones sospechosas de PowerShell (T1059.001) como comandos codificados, download cradles, evasión de AMSI y evasión del modo de lenguaje restringido usando telemetría EDR (CrowdStrike, Microsoft Defender for Endpoint), Sysmon y consultas SIEM (Splunk, Elastic). Úsalo en caza proactiva de amenazas, triaje de alertas EDR/SIEM o delimitación de un incidente que involucre actividad maliciosa de PowerShell.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- powershell
- ejecucion
- t1059
- amsi
- deteccion-proactiva
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1059.001
- T1027.010
- T1620
- T1105
---

# Detección de Ejecución Sospechosa de PowerShell

## Cuándo Usar

- Al cazar proactivamente indicadores de ejecución sospechosa de PowerShell en el entorno
- Después de que la inteligencia de amenazas indique campañas activas que utilizan estas técnicas
- Durante la respuesta a incidentes para delimitar compromisos relacionados con estas técnicas
- Cuando se activan alertas EDR o SIEM sobre indicadores relacionados
- Durante evaluaciones de seguridad periódicas y ejercicios de purple team

## Requisitos Previos

- Plataforma EDR con telemetría de procesos y red (CrowdStrike, MDE, SentinelOne)
- SIEM con datos de registro relevantes ingeridos (Splunk, Elastic, Sentinel)
- Sysmon desplegado con configuración integral
- Reenvío de registros de eventos de seguridad de Windows habilitado
- Feeds de inteligencia de amenazas para correlación de IOC

## Flujo de Trabajo

1. **Formular Hipótesis**: Define una hipótesis comprobable basada en inteligencia de amenazas o análisis de brechas ATT&CK.
2. **Identificar Fuentes de Datos**: Determina qué registros y telemetría se necesitan para validar o refutar la hipótesis.
3. **Ejecutar Consultas**: Ejecuta consultas de detección contra plataformas SIEM y EDR para recopilar eventos relevantes.
4. **Analizar Resultados**: Examina los resultados en busca de anomalías, correlacionando entre múltiples fuentes de datos.
5. **Validar Hallazgos**: Distingue verdaderos positivos de falsos positivos mediante análisis contextual.
6. **Correlacionar Actividad**: Vincula los hallazgos con cadenas de ataque más amplias y TTP de actores de amenazas.
7. **Documentar y Reportar**: Registra hallazgos, actualiza reglas de detección y recomienda acciones de respuesta.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1059.001 | PowerShell |
| T1059.003 | Windows Command Shell |
| T1562.001 | Deshabilitar o Modificar Herramientas |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| CrowdStrike Falcon | Telemetría EDR y detección de amenazas |
| Microsoft Defender for Endpoint | Caza avanzada con KQL |
| Splunk Enterprise | Análisis de registros SIEM con consultas SPL |
| Elastic Security | Reglas de detección y línea de tiempo de investigación |
| Sysmon | Monitoreo detallado de eventos de Windows |
| Velociraptor | Recolección de artefactos y caza en endpoints |
| Reglas Sigma | Formato de reglas de detección multiplataforma |

## Escenarios Comunes

1. **Escenario 1**: Comando de PowerShell codificado en Base64 lanzado por un documento con macros
2. **Escenario 2**: Download cradle con `IEX` descargando payload desde un servidor C2
3. **Escenario 3**: Evasión de AMSI mediante parcheo por reflexión antes de la ejecución del payload
4. **Escenario 4**: Agente de PowerShell Empire comunicándose con C2

## Formato de Salida

```
Hunt ID: TH-DETECT-[DATE]-[SEQ]
Technique: T1059.001
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
