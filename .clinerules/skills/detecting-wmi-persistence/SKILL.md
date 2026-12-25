---
name: deteccion-de-persistencia-wmi
description: Detecta persistencia mediante suscripciones de eventos WMI (MITRE T1546.003) analizando los IDs de evento de Sysmon 19, 20 y 21 para la creación maliciosa de EventFilter, EventConsumer y FilterToConsumerBinding, cruzados contra el contenido del espacio de nombres root\subscription y Sysinternals Autoruns. Úsalo al cazar persistencia basada en WMI, realizar triaje de alertas Sysmon en estos IDs de evento, o durante respuesta a incidentes y validación purple team de defensas WMI.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- wmi
- persistencia
- sysmon
- t1546.003
- mitre-attack
- windows
- dfir
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Platform Monitoring
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1546.003
- T1047
- T1059.001
---

# Detección de Persistencia WMI

## Cuándo Usar

- Al cazar persistencia por suscripción de eventos WMI (MITRE ATT&CK T1546.003)
- Después de detectar actividad WMI sospechosa en la telemetría del endpoint
- Durante la respuesta a incidentes para identificar mecanismos de persistencia del atacante
- Cuando se activan alertas de Sysmon en los IDs de evento 19, 20 o 21
- Durante ejercicios de purple team que prueben persistencia basada en WMI

## Requisitos Previos

- Sysmon v6.1+ desplegado con registro de eventos WMI habilitado (IDs de evento 19, 20 y 21)
- Reenvío de registros de eventos de seguridad de Windows configurado
- SIEM con datos de Sysmon ingeridos (Splunk, Elastic, Sentinel)
- Acceso a PowerShell para enumeración WMI en endpoints
- Sysinternals Autoruns para revisión manual de suscripciones WMI

## Flujo de Trabajo

1. **Recopilar Telemetría**: Analiza los IDs de evento de Sysmon 19 (`WmiEventFilter`), 20 (`WmiEventConsumer`) y 21 (`WmiEventConsumerToFilter`).
2. **Identificar Consumidores Sospechosos**: Marca los tipos `CommandLineEventConsumer` y `ActiveScriptEventConsumer` que ejecutan código.
3. **Analizar Filtros de Eventos**: Examina las consultas WQL en `EventFilters` en busca de disparadores de inicio de proceso o ejecución basada en temporizadores.
4. **Correlacionar Enlaces**: Empareja `FilterToConsumerBindings` que vinculan filtros sospechosos con consumidores.
5. **Verificar Ubicaciones de Persistencia**: Consulta los espacios de nombres WMI `root\subscription` y `root\default` en busca de suscripciones activas.
6. **Validar Hallazgos**: Cruza con suscripciones WMI legítimas conocidas (SCCM, productos AV).
7. **Documentar y Remediar**: Elimina suscripciones maliciosas y actualiza las reglas de detección.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| Evento Sysmon 19 | Creación de `WmiEventFilter` detectada |
| Evento Sysmon 20 | Creación de `WmiEventConsumer` detectada |
| Evento Sysmon 21 | Enlace `WmiEventConsumerToFilter` detectado |
| T1546.003 | Ejecución Disparada por Eventos: Suscripción de Eventos WMI |
| `CommandLineEventConsumer` | Ejecuta comandos del sistema cuando se dispara el filtro |
| `ActiveScriptEventConsumer` | Ejecuta VBScript/JScript cuando se dispara el filtro |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Sysmon | Monitoreo de eventos de Windows para actividad WMI |
| WMI Explorer | Herramienta GUI para explorar espacios de nombres WMI |
| Autoruns | Herramienta Sysinternals que lista mecanismos de persistencia |
| PowerShell `Get-WMIObject` | Enumerar suscripciones de eventos WMI |
| Splunk | Análisis SIEM de eventos WMI de Sysmon |
| Velociraptor | Recolección de artefactos WMI en endpoints |

## Formato de Salida

```
Hunt ID: TH-WMI-[DATE]-[SEQ]
Technique: T1546.003
Host: [Hostname]
Event Type: [EventFilter|EventConsumer|Binding]
Consumer Type: [CommandLine|ActiveScript]
WQL Query: [Filter query text]
Command: [Executed command or script]
Risk Level: [Critical/High/Medium/Low]
Recommended Action: [Remove subscription, investigate lateral movement]
```
