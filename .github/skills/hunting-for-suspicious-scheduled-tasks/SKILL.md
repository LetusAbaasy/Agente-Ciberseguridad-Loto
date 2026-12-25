---
name: hunting-for-suspicious-scheduled-tasks
description: Caza la persistencia y ejecución del adversario mediante tareas programadas de Windows (T1053.005) analizando eventos de creación de tareas con Event ID 4698 de seguridad, propiedades sospechosas de tareas y patrones de ejecución inusuales desde schtasks.exe/at.exe. Úsese tras detectar schtasks o at.exe en los registros de creación de procesos, durante la respuesta a incidentes para enumerar la persistencia en hosts comprometidos o cuando se active el Event ID 4698 para una tarea inusual.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- scheduled-tasks
- persistence
- mitre-t1053-005
- windows
- endpoint-detection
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

# Caza de Tareas Programadas Sospechosas

## Cuándo Usar

- Al buscar proactivamente mecanismos de persistencia en entornos Windows
- Tras detectar el uso de `schtasks.exe` o `at.exe` en registros de creación de procesos
- Al investigar malware que sobrevive a reinicios y cierres de sesión de usuario
- Durante la respuesta a incidentes para enumerar toda la persistencia en sistemas comprometidos
- Cuando el Event ID 4698 de seguridad de Windows (tarea programada creada) se active para tareas inusuales

## Prerrequisitos

- Event ID 4698/4699/4702 de seguridad de Windows (tarea creada/eliminada/actualizada)
- Sysmon Event ID 1 para creación de procesos `schtasks.exe` con líneas de comandos
- Registro operativo del Programador de tareas de Windows (`Microsoft-Windows-TaskScheduler/Operational`)
- Registro de PowerShell para uso del cmdlet `Register-ScheduledTask`
- Acceso a las definiciones XML del Programador de tareas en endpoints

## Flujo de Trabajo

1. **Enumerar Todas las Tareas Programadas**: Recopile el inventario completo de tareas de los sistemas objetivo mediante `schtasks /query /fo CSV /v` o el cmdlet de PowerShell `Get-ScheduledTask`.
2. **Monitorear Eventos de Creación de Tareas**: Rastree el Event ID 4698 para la creación de nuevas tareas, correlacionando con el proceso creador y el contexto de la cuenta de usuario.
3. **Analizar Acciones de las Tareas**: Examine qué ejecuta cada tarea. Marque tareas que ejecuten scripts (PowerShell, cmd, wscript), binarios desde rutas escribibles por el usuario (TEMP, AppData, Downloads) o comandos codificados u ofuscados.
4. **Verificar Disparadores de Tareas**: Revise las condiciones de activación. Las tareas activadas al inicio del sistema, inicio de sesión de usuario o intervalos cortos (1-5 minutos) ameritan investigación.
5. **Identificar Tareas Ocultas o Camufladas**: Busque tareas con nombres que imiten tareas legítimas de Windows, tareas con modificaciones del descriptor de seguridad que las oculten de la enumeración estándar o tareas almacenadas en ubicaciones de registro no estándar.
6. **Correlacionar con la Ejecución de Procesos**: Haga coincidir los eventos de ejecución de tareas programadas con los registros de creación de procesos para confirmar qué se ejecuta realmente.
7. **Línea Base y Diferencias**: Compare el inventario actual de tareas contra líneas base conocidas como buenas para identificar tareas nuevas, modificadas o inesperadas.

## Consultas de Detección

### Splunk -- Creación de Tareas Programadas
```spl
index=wineventlog EventCode=4698
| spath output=TaskName path=EventData.TaskName
| spath output=TaskContent path=EventData.TaskContent
| where NOT match(TaskName, "(?i)(\\\\Microsoft\\\\|\\\\Windows\\\\)")
| table _time Computer SubjectUserName TaskName TaskContent
```

### Splunk -- Uso Sospechoso de Schtasks.exe
```spl
index=sysmon EventCode=1 Image="*\\schtasks.exe"
| where match(CommandLine, "(?i)/create")
| where match(CommandLine, "(?i)(powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32|http|https|\\\\temp\\\\|\\\\appdata\\\\)")
| table _time Computer User CommandLine ParentImage
```

### KQL -- Microsoft Sentinel
```kql
SecurityEvent
| where EventID == 4698
| extend TaskName = tostring(EventData.TaskName)
| extend TaskContent = tostring(EventData.TaskContent)
| where TaskContent has_any ("powershell", "cmd.exe", "wscript", "http://", "https://", "\\Temp\\", "\\AppData\\")
| project TimeGenerated, Computer, Account, TaskName, TaskContent
```

## Escenarios Comunes

1. **Persistencia con Cobalt Strike**: Crea tareas programadas mediante `schtasks.exe` para ejecutar cargadores de descarga de PowerShell en intervalos de inicio de sesión.
2. **Preparación de Ransomware**: Tarea creada para ejecutar la carga útil de cifrado en un momento futuro, a menudo fuera del horario laboral para máximo impacto.
3. **Tarea Oculta mediante Modificación de SD**: El atacante modifica el descriptor de seguridad de la tarea programada para ocultarla de la enumeración normal manteniendo su ejecución.
4. **Abuso de Controlador COM**: La tarea usa un controlador COM en lugar de una ruta ejecutable directa, dificultando la inspección de la acción.
5. **Movimiento Lateral mediante Tareas**: Creación remota de tareas programadas usando `schtasks /create /s REMOTE_HOST` para ejecución en otros sistemas.

## Formato de Salida

```
Hunt ID: TH-SCHTASK-[DATE]-[SEQ]
Host: [Hostname]
Task Name: [Full task path]
Action: [Command/Script executed]
Trigger: [Startup/Logon/Timer/Event]
Created By: [User account]
Created From: [Local/Remote]
Creation Time: [Timestamp]
Run As: [Execution account]
Risk Level: [Critical/High/Medium/Low]
```
