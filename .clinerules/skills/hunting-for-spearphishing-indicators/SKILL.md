---
name: hunting-for-spearphishing-indicators
description: Caza indicadores de campañas de spearphishing en registros de correo electrónico,
  telemetría de endpoints y datos de red para detectar ataques dirigidos por correo electrónico.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- spearphishing
- initial-access
- email-security
- t1566
- proactive-detection
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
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
- T1566
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  - resource-development
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1593
    name: Search Open Websites/Domains
    tactic: reconnaissance
    source: attack
  - id: F1031
    name: Impersonate Account Holder
    tactic: initial-access
    source: f3
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
---

# Caza de Indicadores de Spearphishing

## Cuándo Usar

- Al buscar proactivamente indicadores de spearphishing en el entorno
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
| T1566.001 | Spearphishing Attachment |
| T1566.002 | Spearphishing Link |
| T1566.003 | Spearphishing via Service |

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

1. **Escenario 1**: Archivo de Excel con macros que ejecuta un descargador de PowerShell
2. **Escenario 2**: Contrabando HTML que entrega un ISO con carga útil LNK
3. **Escenario 3**: Enlace de robo de credenciales disfrazado de notificación de SharePoint
4. **Escenario 4**: Phishing con código QR en un adjunto PDF

## Formato de Salida

```
Hunt ID: TH-HUNTIN-[DATE]-[SEQ]
Technique: T1566.001
Host: [Hostname]
User: [Account context]
Evidence: [Log entries, process trees, network data]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
Recommended Action: [Containment, investigation, monitoring]
```
