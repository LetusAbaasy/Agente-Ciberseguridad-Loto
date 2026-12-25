---
name: hunting-for-persistence-mechanisms-in-windows
description: Caza sistemáticamente mecanismos de persistencia del adversario en endpoints
  Windows, cubriendo claves Run/RunOnce del registro, servicios, carpetas de inicio, tareas
  programadas y suscripciones a eventos WMI. Úsese al realizar un barrido amplio de persistencia
  durante la respuesta a incidentes o al construir detecciones SIEM que cubran todo el espectro de
  técnicas de persistencia en Windows (MITRE T1547).
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- persistence
- windows
- registry
- siem
- proactive-detection
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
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

# Caza de Mecanismos de Persistencia en Windows

## Cuándo Usar

- Durante cazas proactivas periódicas de amenazas en busca de puertas traseras inactivas
- Después de un incidente para identificar todos los mecanismos de persistencia que plantó un atacante
- Al investigar servicios inusuales, tareas programadas o entradas de inicio
- Cuando los informes de inteligencia de amenazas describen nuevas técnicas de persistencia activas
- Durante evaluaciones de postura de seguridad para identificar software persistente no autorizado

## Prerrequisitos

- Sysmon desplegado con Event IDs 12/13/14 (Registro), 19/20/21 (WMI), 1 (Creación de Procesos)
- Reenvío de eventos de seguridad de Windows para 4697 (Instalación de Servicio), 4698 (Tarea Programada)
- EDR con capacidades de monitoreo de registro y archivos
- Registro de bloques de script de PowerShell habilitado (Event ID 4104)
- Autoruns o línea base equivalente de entradas persistentes legítimas

## Flujo de Trabajo

1. **Enumerar Ubicaciones de Persistencia Conocidas**: Elabore una lista exhaustiva de puntos de persistencia de Windows (claves Run, servicios, tareas programadas, WMI, carpeta de inicio, orden de búsqueda de DLL, secuestros COM, AppInit DLLs, Image File Execution Options).
2. **Recopilar Datos de Endpoints**: Use EDR, Sysmon o Velociraptor para recopilar artefactos actuales de persistencia en todo el entorno.
3. **Establecer Línea Base Legítima**: Compare los datos recopilados con líneas base conocidas como buenas (instantáneas de Autoruns, entradas desplegadas por GPO, configuraciones SCCM).
4. **Identificar Anomalías**: Marque entradas nuevas, sin firmar o desconocidas en ubicaciones de persistencia que se desvíen de la línea base.
5. **Investigar Entradas Sospechosas**: Para cada anomalía, examine el binario al que apunta, su firma digital, hash de archivo y marca de tiempo de creación.
6. **Correlacionar con Actividad de Procesos**: Vincule las entradas de persistencia con la ejecución de procesos, actividad de red y eventos de inicio de sesión de usuario.
7. **Documentar y Remediar**: Registre los hallazgos, elimine la persistencia maliciosa y actualice las reglas de detección.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1547.001 | Registry Run Keys / Startup Folder |
| T1543.003 | Windows Service (Create or Modify) |
| T1053.005 | Scheduled Task |
| T1546.003 | WMI Event Subscription |
| T1546.015 | Component Object Model (COM) Hijacking |
| T1546.012 | Image File Execution Options Injection |
| T1546.010 | AppInit DLLs |
| T1547.004 | Winlogon Helper DLL |
| T1547.005 | Security Support Provider |
| T1574.001 | DLL Search Order Hijacking |
| TA0003 | Persistence Tactic |
| Autoruns | Herramienta Sysinternals que muestra entradas persistentes |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Sysinternals Autoruns | Enumeración exhaustiva de persistencia |
| Velociraptor | Recolección de artefactos de persistencia en endpoints |
| CrowdStrike Falcon | Monitoreo de persistencia en tiempo real |
| Sysmon | Monitoreo de eventos de registro y WMI |
| OSQuery | Consultas de persistencia basadas en SQL |
| RECmd | Registry Explorer para análisis forense |
| Splunk | Correlación SIEM de eventos de persistencia |

## Escenarios Comunes

1. **Puerta Trasera en Clave Run del Registro**: El malware añade una entrada en `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` que apunta a una carga útil en `%APPDATA%`.
2. **Suscripción a Eventos WMI**: El adversario crea un par consumidor/filtro WMI que ejecuta PowerShell al arrancar el sistema.
3. **Servicio Malicioso**: El atacante crea un servicio de Windows con `sc create` que apunta a un binario de puerta trasera.
4. **Secuestro de Objeto COM**: Ruta legítima de `InprocServer32` en un CLSID COM reemplazada por una DLL maliciosa.
5. **Inyección de Depurador IFEO**: Clave Image File Execution Options configurada con un depurador que apunta a un implante para utilidades comunes.

## Formato de Salida

```
Hunt ID: TH-PERSIST-[DATE]-[SEQ]
Persistence Type: [Registry/Service/Task/WMI/COM/Other]
MITRE Technique: T1547.xxx / T1543.xxx / T1053.xxx
Location: [Full registry key / service name / task path]
Value: [Binary path / command line]
Host(s): [Affected endpoints]
Signed: [Yes/No]
Hash: [SHA256]
Creation Time: [Timestamp]
Risk Level: [Critical/High/Medium/Low]
Verdict: [Malicious/Suspicious/Benign]
```
