---
name: deteccion-de-abuso-de-cuentas-de-servicio
description: Detecta el abuso de cuentas de servicio buscando inicios de sesión interactivos
  anómalos, escalada de privilegios y movimiento lateral mediante telemetría EDR/SIEM
  (CrowdStrike Falcon, Microsoft Defender, Splunk, Elastic Security, Sysmon, Velociraptor)
  y reglas de detección Sigma. Úsalo al buscar uso indebido de cuentas de servicio
  o al investigar una cuenta de servicio que realiza inicios de sesión interactivos inesperados.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- cuentas-de-servicio
- escalada-de-privilegios
- t1078
- deteccion-proactiva
d3fend_techniques:
- Restore Access
- Password Authentication
- Biometric Authentication
- Strong Password Policy
- Restore User Account Access
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1078.002
- T1021.001
- T1098.001
- T1550.002
---

# Detección de abuso de cuentas de servicio

## Cuándo usar

- Al buscar de forma proactiva indicadores de abuso de cuentas de servicio en el entorno
- Después de que la inteligencia de amenazas indique campañas activas que utilizan estas técnicas
- Durante la respuesta a incidentes para dimensionar el alcance del compromiso relacionado con estas técnicas
- Cuando las alertas de EDR o SIEM se disparen por indicadores relacionados
- Durante evaluaciones periódicas de seguridad y ejercicios de equipo púrpura (purple team)

## Prerrequisitos

- Plataforma EDR con telemetría de procesos y red (CrowdStrike, MDE, SentinelOne)
- SIEM con datos de registro relevantes ingeridos (Splunk, Elastic, Sentinel)
- Sysmon desplegado con una configuración exhaustiva
- Reenvío de registros de eventos de seguridad de Windows habilitado
- Fuentes de inteligencia de amenazas para correlación de IOC

## Flujo de trabajo

1. **Formular hipótesis**: Definir una hipótesis comprobable basada en inteligencia de amenazas o análisis de brechas de ATT&CK.
2. **Identificar fuentes de datos**: Determinar qué registros y telemetría se necesitan para validar o refutar la hipótesis.
3. **Ejecutar consultas**: Ejecutar consultas de detección en plataformas SIEM y EDR para recopilar eventos relevantes.
4. **Analizar resultados**: Examinar los resultados de las consultas en busca de anomalías, correlacionando entre múltiples fuentes de datos.
5. **Validar hallazgos**: Distinguir los verdaderos positivos de los falsos positivos mediante análisis contextual.
6. **Correlacionar actividad**: Vincular los hallazgos con cadenas de ataque más amplias y TTP de actores de amenazas.
7. **Documentar e informar**: Registrar los hallazgos, actualizar las reglas de detección y recomendar acciones de respuesta.

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| T1078.002 | Cuentas de dominio |
| T1078.001 | Cuentas predeterminadas |
| T1021 | Servicios remotos |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| CrowdStrike Falcon | Telemetría EDR y detección de amenazas |
| Microsoft Defender for Endpoint | Búsqueda avanzada con KQL |
| Splunk Enterprise | Análisis de registros SIEM con consultas SPL |
| Elastic Security | Reglas de detección y línea de tiempo de investigación |
| Sysmon | Monitoreo detallado de eventos de Windows |
| Velociraptor | Recolección de artefactos de endpoint y caza de amenazas |
| Sigma Rules | Formato multiplataforma de reglas de detección |

## Escenarios comunes

1. **Escenario 1**: Inicio de sesión RDP de una cuenta de servicio en un controlador de dominio
2. **Escenario 2**: Servicio SQL accediendo a recursos compartidos de archivos fuera de su alcance
3. **Escenario 3**: Movimiento lateral de una cuenta de servicio de respaldo fuera del horario laboral
4. **Escenario 4**: Cuenta de servicio comprometida con privilegios de DA utilizada para DCSync

## Formato de salida

```
Hunt ID: TH-DETECT-[DATE]-[SEQ]
Technique: T1078.002
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```