---
name: realizar-triaje-de-alertas-con-elastic-siem
description: Realiza el triaje sistemático de alertas en Elastic Security SIEM—clasificando,
  priorizando e investigando alertas mediante Kibana, consultas ES|QL y datos normalizados
  con ECS—para impulsar los flujos de trabajo de los analistas del SOC. Úsalo al clasificar
  detecciones entrantes de Elastic Security, priorizar la cola de alertas de un analista
  o investigar alertas durante las operaciones del SOC.
domain: cybersecurity
subdomain: soc-operations
tags:
- elastic
- siem
- triaje-de-alertas
- soc
- elastic-security
- deteccion
- esql
- kibana
d3fend_techniques:
- Token Binding
- Restore Access
- Application Protocol Command Analysis
- Password Authentication
- Reissue Credential
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
---

# Triaje de alertas con Elastic SIEM

## Descripción general

El triaje de alertas en Elastic Security es el proceso sistemático de revisar, clasificar y priorizar las alertas de seguridad para determinar cuáles representan amenazas genuinas. La función Attack Discovery impulsada por IA de Elastic puede reducir cientos de alertas a cadenas de ataque concretas, pero el criterio de un analista experimentado sigue siendo esencial. Un flujo de trabajo de triaje estructurado suele tomar entre 5 y 10 minutos por grupo de alertas utilizando las herramientas integradas de Elastic.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren triaje de alertas con Elastic SIEM
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Elastic Security desplegado (versión 8.x o posterior)
- Elastic Agent o Beats configurados para la recopilación de datos de endpoints y de red
- Reglas de detección habilitadas y generando alertas
- Cumplimiento de Elastic Common Schema (ECS) en todas las fuentes de datos
- Acceso de analista a la aplicación Kibana Security con los privilegios adecuados

## Flujo de trabajo de triaje de alertas

### Paso 1: Evaluación inicial de la alerta (2 minutos)

Al visualizar una alerta en Elastic Security, revisa el panel de detalles de la alerta:

```
Alert Details Panel:
- Rule Name and Description
- Severity and Risk Score
- MITRE ATT&CK Mapping
- Host and User Context
- Process Tree (for endpoint alerts)
- Timeline of related events
```

#### Campos clave a examinar primero

| Campo | Propósito | Campo ECS |
|---|---|---|
| Severidad de la regla | Evaluación inicial de prioridad | `kibana.alert.severity` |
| Puntuación de riesgo | Nivel de amenaza cuantificado | `kibana.alert.risk_score` |
| Nombre del host | Sistema afectado | `host.name` |
| Nombre de usuario | Identidad afectada | `user.name` |
| Nombre del proceso | Proceso en ejecución | `process.name` |
| IP de origen | Origen de la actividad | `source.ip` |
| IP de destino | Objetivo de la actividad | `destination.ip` |
| Táctica MITRE | Etapa del ataque | `threat.tactic.name` |

### Paso 2: Recopilación de contexto (3 minutos)

#### Consultar eventos relacionados con ES|QL

```esql
FROM logs-endpoint.events.*
| WHERE host.name == "affected-host" AND @timestamp > NOW() - 1 HOUR
| STATS count = COUNT(*) BY event.category, event.action
| SORT count DESC
```

#### Buscar toda la actividad del usuario sospechoso

```esql
FROM logs-*
| WHERE user.name == "suspicious-user" AND @timestamp > NOW() - 24 HOURS
| STATS count = COUNT(*), unique_hosts = COUNT_DISTINCT(host.name) BY event.category
| SORT count DESC
```

#### Verificar alertas relacionadas desde el mismo origen

```esql
FROM .alerts-security.alerts-default
| WHERE source.ip == "10.0.0.50" AND @timestamp > NOW() - 24 HOURS
| STATS alert_count = COUNT(*) BY kibana.alert.rule.name, kibana.alert.severity
| SORT alert_count DESC
```

#### Investigar movimiento lateral desde la misma IP

```esql
FROM logs-system.auth-*
| WHERE source.ip == "10.0.0.50" AND event.outcome == "success"
| STATS login_count = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY user.name
| WHERE hosts > 3
```

### Paso 3: Enriquecimiento con inteligencia de amenazas (2 minutos)

Verifica los indicadores contra la inteligencia de amenazas:

```esql
FROM logs-ti_*
| WHERE threat.indicator.ip == "203.0.113.50"
| KEEP threat.indicator.type, threat.indicator.provider, threat.indicator.confidence, threat.feed.name
```

#### Comprobar el hash del archivo contra amenazas conocidas

```esql
FROM logs-endpoint.events.file-*
| WHERE file.hash.sha256 == "abc123..."
| STATS occurrences = COUNT(*) BY host.name, file.path, user.name
```

### Paso 4: Decisión de clasificación (2 minutos)

| Clasificación | Criterios | Acción |
|---|---|---|
| Verdadero positivo | Actividad maliciosa confirmada | Escalar a incidente e iniciar la contención |
| Verdadero positivo benigno | Comportamiento esperado que coincide con la regla | Documentar en las notas de la alerta y confirmar |
| Falso positivo | La regla se activó por actividad benigna | Marcar como falso positivo y crear tarea de ajuste |
| Requiere investigación | Datos insuficientes para una determinación | Asignar para una investigación más profunda |

### Paso 5: Documentación y escalamiento (1 minuto)

Para cada alerta clasificada, documenta:
- Decisión de clasificación con su justificación
- Artefactos de evidencia examinados
- Alertas o investigaciones relacionadas
- Próximos pasos recomendados

## Reglas de detección para triaje

### Reglas de detección preconfiguradas

Elastic Security incluye más de 1000 reglas de detección preconfiguradas organizadas por:
- **Táctica MITRE ATT&CK**: Acceso inicial, Ejecución, Persistencia, etc.
- **Plataforma**: Windows, Linux, macOS, Nube
- **Fuente de datos**: Endpoint, Red, Nube, Identidad

### Regla personalizada de correlación de alertas

```json
{
  "name": "Multiple Failed Logins Followed by Success",
  "type": "threshold",
  "query": "event.category:authentication AND event.outcome:failure",
  "threshold": {
    "field": ["source.ip", "user.name"],
    "value": 5,
    "cardinality": [
      {
        "field": "user.name",
        "value": 3
      }
    ]
  },
  "severity": "high",
  "risk_score": 73,
  "threat": [
    {
      "framework": "MITRE ATT&CK",
      "tactic": {
        "id": "TA0006",
        "name": "Credential Access"
      },
      "technique": [
        {
          "id": "T1110",
          "name": "Brute Force"
        }
      ]
    }
  ]
}
```

## Triaje asistido por IA

### Integración de Elastic AI Assistant

1. Abre la alerta en Elastic Security
2. Haz clic en el panel de AI Assistant
3. Usa indicaciones rápidas:
   - "Summarize this alert" - Obtener una evaluación inicial
   - "Generate ES|QL query to find related activity" - Ampliar la investigación
   - "What are the recommended response actions?" - Obtener orientación sobre playbooks
   - "Is this likely a false positive?" - Obtener una evaluación de confianza de la IA

### Attack Discovery

Attack Discovery de Elastic realiza automáticamente:
- Agrupación de alertas relacionadas en cadenas de ataque
- Mapeo de alertas a las etapas de la kill chain de MITRE ATT&CK
- Filtrado de falsos positivos mediante modelos de aprendizaje automático
- Priorización basada en el impacto al negocio
- Resumen narrativo del ataque

## Matriz de priorización de triaje

| Puntuación de riesgo | Severidad | Criticidad del activo | SLA de respuesta |
|---|---|---|---|
| 90-100 | Crítica | Alta | 15 minutos |
| 70-89 | Alta | Alta | 30 minutos |
| 70-89 | Alta | Media | 1 hora |
| 50-69 | Media | Cualquiera | 4 horas |
| 21-49 | Baja | Cualquiera | 8 horas |
| 1-20 | Informativa | Cualquiera | 24 horas |

## Métricas y KPI de triaje

| Métrica | Objetivo | Medición |
|---|---|---|
| Tiempo medio de triaje (MTTT) | < 10 minutos | Tiempo desde la creación de la alerta hasta su clasificación |
| Tasa de falsos positivos | < 30% | Falsos positivos / total de alertas |
| Tasa de escalamiento | 10-20% | Alertas escaladas / total de alertas |
| Cobertura de alertas | > 80% | Alertas clasificadas / alertas generadas por turno |
| Tasa de reclasificación | < 5% | Clasificaciones modificadas / total clasificadas |

## Referencias

- [Elastic Security - Documentación de triaje de alertas](https://www.elastic.co/docs/solutions/security/ai/triage-alerts)
- [Guía del analista de SOC para triaje con Elastic](https://systemweakness.com/from-alert-to-action-a-soc-analysts-guide-to-triage-with-elastic-%EF%B8%8F-4e5354ab5da9)
- [Blog de Elastic - La IA y el panorama SIEM 2025](https://www.elastic.co/blog/ai-siem-landscape)
- [Reducción de falsos positivos con Elastic y Tines](https://www.elastic.co/blog/false-positives-automated-siem-investigations-elastic-tines)
