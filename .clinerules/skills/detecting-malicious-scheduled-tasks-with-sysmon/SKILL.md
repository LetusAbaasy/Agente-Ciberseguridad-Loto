---
name: detección-de-tareas-programadas-maliciosas-con-sysmon
description: 'Detecta la creación y modificación maliciosa de tareas programadas usando
  los Event IDs 1 (Process Create para schtasks.exe) y 11 (File Create para XML de tarea)
  de Sysmon, junto con los Eventos de Seguridad de Windows 4698/4702. El analista correlaciona
  la creación de tareas con procesos padre sospechosos, rutas en directorios públicos y
  argumentos de comandos codificados para identificar persistencia y movimiento lateral
  mediante tareas programadas. Se activa para solicitudes que involucren detección de tareas
  programadas, caza de persistencia con Sysmon o análisis de T1053.005 Scheduled Task/Job.

  '
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- sysmon
- tareas-programadas
- persistencia
- detección
- caza-de-amenazas
- seguridad-windows
d3fend_techniques:
- Execution Isolation
- Process Termination
- Hardware-based Process Isolation
- Platform Monitoring
- Process Suspension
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
# Detección de Tareas Programadas Maliciosas con Sysmon

## Visión General

Los adversarios abusan del Programador de tareas de Windows (`schtasks.exe`, `at.exe`) para persistencia (T1053.005) y movimiento lateral. El Event ID 1 de Sysmon captura la creación del proceso `schtasks.exe` con los argumentos completos de la línea de comandos, mientras que el Event ID 11 captura los archivos XML de tarea escritos en `C:\Windows\System32\Tasks\`. El Evento de Seguridad de Windows 4698 registra los detalles del registro de la tarea. Esta habilidad cubre la creación de reglas de detección que correlacionan estos eventos para identificar tareas programadas maliciosas creadas desde rutas sospechosas, con cargas útiles codificadas o dirigidas a sistemas remotos.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar tareas programadas maliciosas con Sysmon
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Sysmon instalado con una configuración enfocada en detección (por ejemplo, SwiftOnSecurity u Olaf Hartong)
- Reenvío de registros de eventos de Windows hacia el SIEM (Splunk, Elastic o Sentinel)
- Registro de bloques de script de PowerShell habilitado (Event 4104)

## Pasos

1. Configurar Sysmon para registrar los Event IDs 1, 11, 12 y 13 con filtros relacionados con tareas
2. Construir reglas de detección para `schtasks.exe /create` con argumentos sospechosos
3. Correlacionar el Evento 4698 (tarea registrada) con el Event ID 1 de Sysmon (creación de proceso)
4. Cazar tareas que se ejecuten desde directorios públicos o con comandos codificados
5. Alertar sobre la creación remota de tareas (`schtasks /s`) para detectar movimiento lateral

## Salida Esperada

```
[CRITICAL] Suspicious Scheduled Task Detected
  Task: \Microsoft\Windows\UpdateCheck
  Command: powershell.exe -enc SQBuAHYAbwBrAGUALQBXAGUAYgBSAGU...
  Created By: DOMAIN\compromised_user
  Parent Process: cmd.exe (PID 4532)
  Source: \\192.168.1.50 (remote creation)
  MITRE: T1053.005 - Scheduled Task/Job
```
