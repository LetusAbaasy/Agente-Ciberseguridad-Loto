---
name: building-soc-escalation-matrix
description: Crear una matriz estructurada de escalamiento del SOC que defina niveles de
  gravedad, SLA de respuesta, rutas de escalamiento por niveles y procedimientos de
  notificación para incidentes de seguridad, usando criterios basados en contexto
  que combinen riesgo empresarial, criticidad de activos y sensibilidad de datos.
  Usar al diseñar o revisar cómo un SOC clasifica y escala incidentes entre niveles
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
---`r`n# Construcción de una matriz de escalamiento del SOC

## Descripción general

Una matriz de escalamiento del SOC define cómo los incidentes de seguridad se mueven a través de la organización según su gravedad, impacto y requisitos de respuesta. Los SOCs modernos utilizan un modelo de escalamiento basado en contexto que combina riesgo empresarial, criticidad de activos y sensibilidad de datos en lugar de modelos puramente basados en severidad. Las organizaciones que usan IA y automatización en su SOC reducen el ciclo de detección y contención aproximadamente un 161 días, una mejora del 80% sobre el promedio industrial de 241 d?as.


## Cuándo usarlo

- Al desplegar o configurar capabilities de escalamiento del SOC en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con los conceptos y herramientas de operaciones del SOC
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de testing

## Estructura de niveles del SOC

### Tier 1 - Analista de Triage de Alertas
- Monitorea paneles y colas de alertas del SIEM
- Realiza clasificación inicial de alertas (verdaderos/falsos positivos)
- Maneja incidentes P3 y P4 en resolución
- Escalada de incidentes P1 y P2 a Tier 2 dentro del SLA
- Documenta hallazgos iniciales en el sistema de tickets

### Tier 2 - Analista de Incidentes
- Realiza investigación profunda en incidentes escalados
- Realiza análisis de raíz causa y alcance
- Ejecuta procedimientos de contención
- Maneja incidentes P2 en resolución
- Escalada de incidentes P1 a Tier 3 o dirección

### Tier 3 - Analista Senior / Cazador de Amenazas
- Maneja incidentes críticos P1 y investigaciones de APT
- Realiza caza proactiva de amenazas
- Desarrolla reglas de detección y playbooks
- Realiza ingeniería inversa de malware
- Lidera la respuesta a incidentes para brechas mayores

### Escalamiento de Gestión
- SOC Manager: Decisiones operativas, asignación de recursos
- CISO: Decisiones sobre impacto empresarial, comunicación ejecutiva
- Legal/PR: Notificación por breach de datos, respuesta mediática
- External IR: Enganche con terceros para respuesta a incidentes

## Clasificación de gravedad

### P1 - Crítico

| Atributo | Valor |
|---|---|
| Impacto | Brecha activa de datos, ransomware propagando, sistemas críticos comprometidos |
| Impacto Empresarial | Pérdida de ingresos, exposición regulatoria, datos del cliente en riesgo |
| Respuesta Inicial | 15 minutos |
| Escalada a Tier 2 | Inmediata |
| Escalada a Gestión | 30 minutos |
| Objetivo de Resolución | 4 horas |
| Comunicación | Cada 30 minutos a partes interesadas |
| Ejemplos | Ransomware activo, exfiltración confirmada de datos, compromiso de cuenta de dominio admin |

### P2 - Alto

| Atributo | Valor |
|---|---|
| Impacto | Compromiso confirmado, alcance limitado, sin exfiltración activa |
| Impacto Empresarial | Impacto potencial en ingresos, riesgo contenido |
| Respuesta Inicial | 30 minutos |
| Escalada a Tier 2 | 30 minutos si no resuelto |
| Escalada a Gestión | 2 horas |
| Objetivo de Resolución | 8 horas |
| Comunicación | Cada 2 horas al director del SOC |
| Ejemplos | Cuenta de usuario comprometida, malware en un endpoint individual, indicador de amenaza interna |

### P3 - Medio

| Atributo | Valor |
|---|---|
| Impacto | Actividad sospechosa que requiere investigación |
| Impacto Empresarial | Bajo riesgo inmediato |
| Respuesta Inicial | 4 horas |
| Escalada a Tier 2 | 8 horas si no resuelto |
| Objetivo de Resolución | 24 horas |
| Comunicación | Actualización diaria de estado |
| Ejemplos | Violación de política, fallo en fuerza bruta, correo electrónico sospechoso reportado |

### P4 - Bajo

| Atributo | Valor |
|---|---|
| Impacto | Alertas informativas, eventos rutinarios de seguridad |
| Impacto Empresarial | Mínimo |
| Respuesta Inicial | 8 horas |
| Escalada | Solo si se detecta un patr?n |
| Objetivo de Resolución | 72 horas |
| Comunicación | Resumen semanal |
| Ejemplos | Hallazgos de escaneo de vulnerabilidades, certificados expirados, excepciones de política |

## Matriz de decisión de escalamiento

```
                    Asset Criticality
                    Low        Medium      High        Critical
Severity  Low      P4         P4          P3          P3
          Medium   P4         P3          P2          P2
          High     P3         P2          P2          P1
          Critical P2         P1          P1          P1
```

## Desencadenadores de escalamiento basados en contexto

### Escalamiento Autom?tico (sin necesidad de decisión del analista)

| Desencadenador | Acción |
|---|---|
| Ransomware detectado en cualquier endpoint | P1 - Inmediato Tier 3 + Gestión |
| Compromiso de cuenta de dominio admin | P1 - Inmediato Tier 3 + Gestión |
| Exfiltración activa de datos a IP externo | P1 - Inmediato Tier 3 + Gestión |
| Alerta en infraestructura crítica (DC, SCADA) | P1 - Mínimo Tier 2 inmediato |
| Anomal?a en cuenta ejecutiva | P2 - Inmediato Tier 2 |
| M?ltiples hosts con mismo malware | P1 - Inmediato Tier 2 |

### Escalamiento basado en tiempo

| Condici?n | Acción |
|---|---|
| Incidente P2 no resuelto después de 4 horas | Escalar a Tier 3 |
| Incidente P3 no resuelto después de 12 horas | Escalar a Tier 2 |
| Cualquier incidente sin resolver pasado el SLA | Escalar al SOC Manager |
| Incidente P1 no resuelto después de 2 horas | Escalar al CISO |

## Plantillas de comunicación

### Notificación Inicial P1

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

## Implementación de la matriz de escalamiento

### Integración con SOAR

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
- [Vectra - Guía de Operaciones del SOC](https://www.vectra.ai/topics/soc-operations)
- [Runframe - Niveles de Prioridad de Incidentes Explicados](https://runframe.io/learn/incident-priority)