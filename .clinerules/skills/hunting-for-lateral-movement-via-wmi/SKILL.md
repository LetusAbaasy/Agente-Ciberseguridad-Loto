---
name: hunting-for-lateral-movement-via-wmi
description: 'Detecta movimiento lateral basado en WMI (p. ej., wmic process call create, Win32_Process.Create()) analizando el Event ID 4688 de Windows y el Event ID 1 de Sysmon para identificar cuando WmiPrvSE.exe genera procesos secundarios sospechosos como cmd.exe o powershell.exe, además de eventos WMI-Activity/Operational 5857/5860/5861 para persistencia basada en suscripciones. Usar al realizar threat hunting de ejecución remota de código vía WMI o al investigar movimiento lateral entre hosts Windows.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- lateral-movement
- wmi
- sysmon
- mitre-attack
- process-creation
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
- T1021
---
# Búsqueda de Movimiento Lateral vía WMI

## Descripción General

Windows Management Instrumentation (WMI) suele ser abusado para movimiento lateral mediante `wmic process call create` o `Win32_Process.Create()` para ejecutar comandos en hosts remotos. La detección se centra en identificar cuando `WmiPrvSE.exe` genera procesos secundarios (`cmd.exe`, `powershell.exe`) en los registros del Event ID 4688 de seguridad de Windows y del Event ID 1 de Sysmon, junto con los eventos WMI-Activity/Operational (5857, 5860, 5861) para persistencia por suscripción a eventos.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran búsqueda de movimiento lateral vía WMI
- Al construir reglas de detección o consultas de threat hunting para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Registros de eventos de seguridad de Windows con auditoría de creación de procesos habilitada (Evento 4688 con línea de comandos)
- Sysmon instalado con el Event ID 1 (Creación de procesos) configurado
- Python 3.9+ con las bibliotecas `python-evtx` y `lxml`
- Comprensión de la arquitectura WMI y del comportamiento de `WmiPrvSE.exe`

## Pasos

### Paso 1: Analizar Eventos de Creación de Procesos
Extraer entradas del Event ID 4688 y del Evento 1 de Sysmon desde archivos EVTX.

### Paso 2: Detectar Procesos Secundarios de WmiPrvSE
Marcar procesos donde `ParentImage`/`ParentProcessName` sea `WmiPrvSE.exe`, lo que indica ejecución remota mediante WMI.

### Paso 3: Analizar Patrones de Línea de Comandos
Identificar líneas de comandos sospechosas que coincidan con patrones de movimiento lateral por WMI (`cmd.exe /q /c`, redirección de salida al recurso compartido `admin$`).

### Paso 4: Verificar Suscripciones de Eventos WMI
Analizar el registro `WMI-Activity/Operational` en busca de creación de consumidores de eventos que indiquen persistencia.

## Salida Esperada

Informe JSON con procesos iniciados por WMI, líneas de comandos sospechosas, alertas de suscripciones de eventos WMI y una línea de tiempo de la actividad de movimiento lateral.
