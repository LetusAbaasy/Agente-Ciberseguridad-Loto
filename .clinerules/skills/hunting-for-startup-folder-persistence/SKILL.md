---
name: hunting-for-startup-folder-persistence
description: Detecta la persistencia en carpetas de inicio T1547.001 monitoreando los directorios de inicio de Windows en busca de creación de archivos sospechosos, contrastando entradas de Autoruns y ejecutando un script watchdog en Python para el monitoreo del sistema de archivos en tiempo real. Úsese al buscar malware o implantes que sobreviven a reinicios mediante su ubicación en la carpeta de inicio, o al validar hallazgos de Autoruns/EDR frente a líneas base legítimas.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- T1547.001
- startup-folder
- persistence
- autoruns
- watchdog
- filesystem-monitoring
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

# Caza de Persistencia en la Carpeta de Inicio

## Descripción General

Los atacantes utilizan las carpetas de inicio de Windows para persistencia (MITRE ATT&CK T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder). Los archivos ubicados en `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` o `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup` se ejecutan automáticamente al iniciar sesión el usuario. Esta habilidad escanea los directorios de inicio en busca de archivos sospechosos, monitorea cambios en tiempo real usando Python `watchdog` y analiza los metadatos de los archivos para detectar implantes de persistencia.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran buscar persistencia en carpetas de inicio
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Python 3.9+ con `watchdog`, `pefile` (opcional para análisis PE)
- Acceso a las carpetas de inicio de Windows (usuario y todos los usuarios)
- Registros de eventos de Windows para correlación con Event ID 4663 (opcional)

## Pasos

1. Enumerar todos los archivos en los directorios de inicio del usuario y del sistema
2. Analizar tipos de archivo, marcas de tiempo de creación y firmas digitales
3. Marcar extensiones de archivo sospechosas (`.bat`, `.vbs`, `.ps1`, `.lnk`, `.exe`)
4. Verificar archivos creados recientemente (< 7 días) como posibles implantes
5. Monitorear las carpetas de inicio en tiempo real usando `watchdog` `FileSystemEventHandler`
6. Contrastar con entradas de inicio legítimas conocidas
7. Generar informe de caza de amenazas con mapeo a MITRE T1547.001

## Salida Esperada

- Informe JSON que enumere todo el contenido de las carpetas de inicio con puntuaciones de riesgo, metadatos de archivo e indicadores sospechosos
- Alertas de monitoreo en tiempo real para la creación de nuevos archivos en los directorios de inicio
