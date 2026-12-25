---
name: detección-de-ataques-pass-the-hash
description: Detecta ataques Pass-the-Hash (T1550.002) analizando patrones de autenticación NTLM, marcando inicios de sesión de tipo 3 que usan NTLM donde se esperaría Kerberos y correlacionando con indicadores de volcado de credenciales. Úsalo al cazar movimiento lateral mediante hashes NTLM robados, clasificar alertas de EDR/SIEM sobre inicios de sesión NTLM sospechosos, acotar el compromiso durante respuesta a incidentes o validar cobertura de detección en un ejercicio de purple team.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- pass-the-hash
- acceso-a-credenciales
- t1550
- detección-proactiva
d3fend_techniques:
- Token Binding
- Execution Isolation
- Restore Access
- Application Protocol Command Analysis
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
- T1003
---

# Detección de Ataques Pass-the-Hash

## Cuándo Usar

- Al cazar de forma proactiva indicadores de ataques pass-the-hash en el entorno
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
| T1550.002 | Pass the Hash |
| T1550.003 | Pass the Ticket |
| T1078 | Cuentas Válidas |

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

1. **Escenario 1**: Mimikatz `sekurlsa::pth` con hash NTLM robado
2. **Escenario 2**: Impacket `psexec.py` para ejecución remota con hash
3. **Escenario 3**: CrackMapExec rociando hashes entre hosts
4. **Escenario 4**: Movimiento lateral por WMI mediante pass-the-hash

## Formato de Salida

```
Hunt ID: TH-DETECT-[DATE]-[SEQ]
Technique: T1550.002
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
