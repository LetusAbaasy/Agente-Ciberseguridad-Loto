---
name: detección-de-comportamientos-de-amenaza-interna
description: Detecta indicadores de comportamiento de amenazas internas, incluyendo
  acceso inusual a datos, actividad fuera de horario, descargas masivas de archivos,
  abuso de privilegios y robo de datos correlacionado con renuncias. Úsalo al cazar
  proactivamente actividad interna maliciosa o negligente, o al investigar a un empleado
  saliente o inconforme por posible robo de datos.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- mitre-attack
- amenaza-interna
- robo-de-datos
- ueba
- detección-proactiva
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
- T1046
- T1057
- T1082
- T1083
---

# Detección de Comportamientos de Amenaza Interna

## Cuándo Usar

- Al cazar de forma proactiva indicadores de comportamientos de amenaza interna en el entorno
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
| T1078 | Cuentas Válidas |
| T1530 | Datos desde Objeto de Almacenamiento en la Nube |
| T1567 | Exfiltración a través de Servicio Web |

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

1. **Escenario 1**: Empleado que descarga archivos de forma masiva antes de renunciar
2. **Escenario 2**: Administrador de TI que accede a datos de RR. HH. fuera de sus funciones
3. **Escenario 3**: Cuenta de servicio utilizada para consultas de datos no autorizadas
4. **Escenario 4**: Contratista que copia código fuente a almacenamiento en la nube personal

## Formato de Salida

```
Hunt ID: TH-DETECT-[DATE]-[SEQ]
Technique: T1078
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
