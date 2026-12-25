---`r`n---
name: building-soc-escalation-matrix
description: Crear una matriz estructurada de escalamiento del SOC que defina niveles de
  gravedad, SLA de respuesta, rutas de escalamiento por niveles y procedimientos de
  notificaci?n para incidentes de seguridad, usando criterios basados en contexto
  que combinen riesgo empresarial, criticidad de activos y sensibilidad de datos.
  Usar al dise?ar o revisar c?mo un SOC clasifica y escala incidentes entre niveles
  de analistas.
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- escalamiento
- incident-management
- gravedad
- sla
- triage
- tiered-soc
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1071
- T1041
---`r`n# Construcci?n de una matriz de escalamiento del SOC

## Descripci?n general

Una matriz de escalamiento del SOC define c?mo los incidentes de seguridad se mueven a trav?s de la organizaci?n seg?n su gravedad, impacto y requisitos de respuesta. Los SOCs modernos utilizan un modelo de escalamiento basado en contexto que combina riesgo empresarial, criticidad de activos y sensibilidad de datos en lugar de modelos puramente basados en severidad. Las organizaciones que usan IA y automatizaci?n en su SOC reducen el ciclo de detecci?n y contenci?n aproximadamente un 161 d?as, una mejora del 80% sobre el promedio industrial de 241 d?as.


## Cu?ndo usarlo

- Al desplegar o configurar capabilities de escalamiento del SOC en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementaci?n

## Requisitos previos

- Familiaridad con los conceptos y herramientas de operaciones del SOC
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorizaci?n adecuada para cualquier actividad de testing

## Estructura de niveles del SOC

### Tier 1 - Analista de Triage de Alertas
- Monitorea paneles y colas de alertas del SIEM
- Realiza clasificaci?n inicial de alertas (verdaderos/falsos positivos)
- Maneja incidentes P3 y P4 en resoluci?n
- Escalada de incidentes P1 y P2 a Tier 2 dentro del SLA
- Documenta hallazgos iniciales en el sistema de tickets

### Tier 2 - Analista de Incidentes
- Realiza investigaci?n profunda en incidentes escalados
- Realiza an?lisis de ra?z causa y alcance
- Ejecuta procedimientos de contenci?n
- Maneja incidentes P2 en resoluci?n
- Escalada de incidentes P1 a Tier 3 o direcci?n

### Tier 3 - Analista Senior / Cazador de Amenazas
- Maneja incidentes cr?ticos P1 y investigaciones de APT
- Realiza caza proactiva de amenazas
- Desarrolla reglas de detecci?n y playbooks
- Realiza ingenier?a inversa de malware
- Lidera la respuesta a incidentes para brechas mayores

### Escalamiento de Gesti?n
- SOC Manager: Decisiones operativas, asignaci?n de recursos
- CISO: Decisiones sobre impacto empresarial, comunicaci?n ejecutiva
- Legal/PR: Notificaci?n por breach de datos, respuesta medi?tica
- External IR: Enganche con terceros para respuesta a incidentes

## Clasificaci?n de gravedad

### P1 - Cr?tico

| Atributo | Valor |
|---|---|
| Impacto | Brecha activa de datos, ransomware propagando, sistemas cr?ticos comprometidos |
| Impacto Empresarial | P?rdida de ingresos, exposici?n regulatoria, datos del cliente en riesgo |
| Respuesta Inicial | 15 minutos |
| Escalada a Tier 2 | Inmediata |
| Escalada a Gesti?n | 30 minutos |
| Objetivo de Resoluci?n | 4 horas |
| Comunicaci?n | Cada 30 minutos a partes interesadas |
| Ejemplos | Ransomware activo, exfiltraci?n confirmada de datos, compromiso de cuenta de dominio admin |

### P2 - Alto

| Atributo | Valor |
|---|---|
| Impacto | Compromiso confirmado, alcance limitado, sin exfiltraci?n activa |
| Impacto Empresarial | Impacto potencial en ingresos, riesgo contenido |
| Respuesta Inicial | 30 minutos |
| Escalada a Tier 2 | 30 minutos si no resuelto |
| Escalada a Gesti?n | 2 horas |
| Objetivo de Resoluci?n | 8 horas |
| Comunicaci?n | Cada 2 horas al director del SOC |
| Ejemplos | Cuenta de usuario comprometida, malware en un endpoint individual, indicador de amenaza interna |

### P3 - Medio

| Atributo | Valor |
|---|---|
| Impacto | Actividad sospechosa que requiere investigaci?n |
| Impacto Empresarial | Bajo riesgo inmediato |
| Respuesta Inicial | 4 horas |
| Escalada a Tier 2 | 8 horas si no resuelto |
| Objetivo de Resoluci?n | 24 horas |
| Comunicaci?n | Actualizaci?n diaria de estado |
| Ejemplos | Violaci?n de pol?tica, fallo en fuerza bruta, correo electr?nico sospechoso reportado |

### P4 - Bajo

| Atributo | Valor |
|---|---|
| Impacto | Alertas informativas, eventos rutinarios de seguridad |
| Impacto Empresarial | M?nimo |
| Respuesta Inicial | 8 horas |
| Escalada | Solo si se detecta un patr?n |
| Objetivo de Resoluci?n | 72 horas |
| Comunicaci?n | Resumen semanal |
| Ejemplos | Hallazgos de escaneo de vulnerabilidades, certificados expirados, excepciones de pol?tica |

## Matriz de decisi?n de escalamiento

```
                    Asset Criticality
                    Low        Medium      High        Critical
Severity  Low      P4         P4          P3          P3
          Medium   P4         P3          P2          P2
          High     P3         P2          P2          P1
          Critical P2         P1          P1          P1
```

## Desencadenadores de escalamiento basados en contexto

### Escalamiento Autom?tico (sin necesidad de decisi?n del analista)

| Desencadenador | Acci?n |
|---|---|
| Ransomware detectado en cualquier endpoint | P1 - Inmediato Tier 3 + Gesti?n |
| Compromiso de cuenta de dominio admin | P1 - Inmediato Tier 3 + Gesti?n |
| Exfiltraci?n activa de datos a IP externo | P1 - Inmediato Tier 3 + Gesti?n |
| Alerta en infraestructura cr?tica (DC, SCADA) | P1 - M?nimo Tier 2 inmediato |
| Anomal?a en cuenta ejecutiva | P2 - Inmediato Tier 2 |
| M?ltiples hosts con mismo malware | P1 - Inmediato Tier 2 |

### Escalamiento basado en tiempo

| Condici?n | Acci?n |
|---|---|
| Incidente P2 no resuelto despu?s de 4 horas | Escalar a Tier 3 |
| Incidente P3 no resuelto despu?s de 12 horas | Escalar a Tier 2 |
| Cualquier incidente sin resolver pasado el SLA | Escalar al SOC Manager |
| Incidente P1 no resuelto despu?s de 2 horas | Escalar al CISO |

## Plantillas de comunicaci?n

### Notificaci?n Inicial P1

```
SUBJECT: [P1 CRITICAL] Security Incident - {Incident_ID}

Incident Summary:
- Type: {incident_type}
- Affected Systems: {systems}
- Affected Users: {users}
- Current Status: {status}
- Assigned To: {analyst}

Impact Assessment:
- Business Impact: {impact}
- Data at Risk: {data_risk}
- Containment Status: {containment}

Next Actions:
- {action_1}
- {action_2}

Next Update: {time} (30-minute intervals)
Bridge Line: {conference_details}
```

## Implementaci?n de la matriz de escalamiento

### Integraci?n con SOAR

```yaml
# XSOAR escalation playbook trigger
trigger:
  condition: incident.severity == "critical" AND incident.asset_criticality == "high"
  action:
    - assign_tier: 3
    - notify: [soc_manager, ciso]
    - create_war_room: true
    - start_bridge: true
    - set_sla: 4h

auto_escalation_rules:
  - name: P2 Time-Based Escalation
    condition: incident.severity == "high" AND incident.age > 4h AND incident.status != "resolved"
    action:
      - escalate_tier: 3
      - notify: soc_manager
      - add_comment: "Auto-escalated due to SLA breach"
```

## Referencias

- [Torq - Matriz de Escalamiento de Amenazas para Desafíos Modernos de Seguridad](https://torq.io/blog/escalation-matrix/)
- [ClearFeed - Matriz de Escalamiento de Incidentes](https://clearfeed.ai/blogs/incident-escalation-matrix)
- [Vectra - Gu?a de Operaciones del SOC](https://www.vectra.ai/topics/soc-operations)
- [Runframe - Niveles de Prioridad de Incidentes Explicados](https://runframe.io/learn/incident-priority)