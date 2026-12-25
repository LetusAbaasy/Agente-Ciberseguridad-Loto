---
name: deteccion-de-ataques-de-reglas-de-reenvio-de-correo
description: Detecta reglas maliciosas de reenvío en la bandeja de entrada o flujo de correo
  que los adversarios crean para mantener acceso persistente a las comunicaciones por correo
  electrónico con fines de recolección de inteligencia y compromiso de correo empresarial (BEC).
  Úsese al buscar reenvío automático sospechoso, reglas de buzón ocultas o persistencia de
  recolección de correo estilo T1114 tras una cuenta comprometida o incidente de BEC.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- reenvio-de-correo
- persistencia
- bec
- t1114
- deteccion-proactiva
d3fend_techniques:
- Restore Object
- Restore Configuration
- Application Configuration Hardening
- Application Hardening
- Disable Remote Access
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

# Detección de ataques de reglas de reenvío de correo

## Cuándo usarlo

- Al buscar proactivamente indicadores de ataques de reglas de reenvío de correo en el entorno
- Después de que la inteligencia de amenazas indique campañas activas que utilizan estas técnicas
- Durante la respuesta a incidentes para determinar el alcance del compromiso relacionado con estas técnicas
- Cuando se activen alertas de EDR o SIEM por indicadores relacionados
- Durante evaluaciones de seguridad periódicas y ejercicios de purple team

## Requisitos previos

- Plataforma EDR con telemetría de procesos y red (CrowdStrike, MDE, SentinelOne)
- SIEM con datos de registro relevantes ingeridos (Splunk, Elastic, Sentinel)
- Sysmon implementado con configuración exhaustiva
- Reenvío del Registro de eventos de seguridad de Windows habilitado
- Fuentes de inteligencia de amenazas para correlación de IOCs

## Flujo de trabajo

1. **Formular hipótesis**: Defina una hipótesis comprobable basada en inteligencia de amenazas o análisis de brechas de ATT&CK.
2. **Identificar fuentes de datos**: Determine qué registros y telemetría se necesitan para validar o refutar la hipótesis.
3. **Ejecutar consultas**: Ejecute consultas de detección en plataformas SIEM y EDR para recopilar eventos relevantes.
4. **Analizar resultados**: Examine los resultados de las consultas en busca de anomalías, correlacionando múltiples fuentes de datos.
5. **Validar hallazgos**: Distinga verdaderos positivos de falsos positivos mediante análisis contextual.
6. **Correlacionar actividad**: Vincule los hallazgos con cadenas de ataque más amplias y TTPs de actores de amenazas.
7. **Documentar e informar**: Registre los hallazgos, actualice las reglas de detección y recomiende acciones de respuesta.

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| T1114.003 | Email Forwarding Rule |
| T1114.002 | Remote Email Collection |
| T1098.002 | Additional Email Delegate Permissions |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| CrowdStrike Falcon | Telemetría EDR y detección de amenazas |
| Microsoft Defender for Endpoint | Búsqueda avanzada con KQL |
| Splunk Enterprise | Análisis de registros SIEM con consultas SPL |
| Elastic Security | Reglas de detección y línea de tiempo de investigación |
| Sysmon | Monitoreo detallado de eventos de Windows |
| Velociraptor | Recolección de artefactos y búsqueda en endpoints |
| Sigma Rules | Formato de reglas de detección multiplataforma |

## Escenarios comunes

1. **Escenario 1**: Actor de BEC que crea una regla de reenvío hacia un correo electrónico externo
2. **Escenario 2**: Cuenta comprometida con una regla que elimina alertas de seguridad
3. **Escenario 3**: Regla de bandeja de entrada que reenvía correos del CEO al buzón del atacante
4. **Escenario 4**: Abuso de aplicación OAuth que crea reglas de transporte para recolección de datos

## Formato de salida

```
Hunt ID: TH-DETECT-[DATE]-[SEQ]
Technique: T1114.003
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
