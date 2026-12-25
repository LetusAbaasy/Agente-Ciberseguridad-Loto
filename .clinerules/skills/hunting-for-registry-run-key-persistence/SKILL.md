---
name: hunting-for-registry-run-key-persistence
description: Detecta la persistencia en claves Run del registro MITRE ATT&CK T1547.001 analizando
  registros de Sysmon Event ID 13 y consultas del registro para identificar entradas maliciosas de inicio automático.
domain: cybersecurity
subdomain: threat-hunting
tags:
- persistence
- registry-run-keys
- t1547-001
- sysmon
- threat-hunting
- windows-forensics
- mitre-attack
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
# Caza de Persistencia en Claves Run del Registro

## Descripción General

Las claves Run del registro (T1547.001) son uno de los mecanismos de persistencia más utilizados por los adversarios. Cuando se añade un programa a una clave Run en el registro de Windows, se ejecuta automáticamente cuando un usuario inicia sesión. Los atacantes abusan de claves bajo `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` y sus equivalentes RunOnce para mantener persistencia. Sysmon Event ID 13 (RegistryEvent - Value Set) captura modificaciones de valores del registro, incluyendo la ruta del objeto destino, el proceso que realizó el cambio y el nuevo valor. La detección consiste en monitorear estos eventos en busca de ejecutables sospechosos en directorios temporales, comandos codificados de PowerShell, rutas de LOLBin y procesos que normalmente no crean entradas en claves Run. Encadenar el Event 13 con el Event 1 (Process Creation) y el Event 11 (FileCreate) refuerza la detección al confirmar la creación y ejecución de la carga útil.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran buscar persistencia en claves Run del registro
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Sistemas Windows con Sysmon instalado y configurado para registrar Event ID 13
- Configuración de Sysmon con reglas RegistryEvent para claves Run/RunOnce
- Python 3.9+ con módulos `json`, `xml.etree.ElementTree`, `re`
- SIEM o agregador de registros que recopile registros de Sysmon (Splunk, Elastic, Sentinel)
- Conocimiento de programas legítimos de inicio automático para comparación con línea base

## Pasos

1. Recopilar registros de Sysmon Event ID 13 filtrados por rutas de claves Run/RunOnce
2. Analizar el XML/JSON del evento para `TargetObject`, `Details` (valor escrito), `Image` (proceso modificador)
3. Marcar entradas donde el valor apunte a directorios temporales, `AppData` o `ProgramData`
4. Detectar comandos codificados de PowerShell o intérpretes de scripts en valores del registro
5. Identificar abuso de LOLBin (`mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `wscript.exe`)
6. Comparar contra una línea base conocida de entradas legítimas de inicio automático
7. Comprobar si el proceso modificador (`Image`) es inusual (`cmd.exe`, `powershell.exe`, `python.exe`)
8. Encadenar con Event ID 1 para verificar si el binario registrado fue creado recientemente
9. Generar informe de detección con mapeo a MITRE ATT&CK y puntuaciones de severidad
10. Producir reglas de detección Sigma/Splunk a partir de los hallazgos

## Salida Esperada

Un informe JSON que enumere entradas sospechosas en claves Run con la ruta del registro, valor escrito, proceso modificador, marca de tiempo, mapeo a técnica MITRE, calificación de severidad y reglas de detección Sigma recomendadas.
