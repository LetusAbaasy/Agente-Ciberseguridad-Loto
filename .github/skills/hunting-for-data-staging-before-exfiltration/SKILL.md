---
name: hunting-for-data-staging-before-exfiltration
description: 'Detecta actividad de preparación de datos (MITRE ATT&CK T1074) analizando telemetría de creación de procesos y sistema de archivos de EDR/Sysmon (Event ID 4688, Sysmon 1/11) para identificar creación de archivos comprimidos con 7-Zip/RAR/tar, acceso inusual a carpetas temporales u ocultas y consolidación anómala de archivos desde múltiples directorios. Usar al buscar comportamiento de staging previo a exfiltración, construir reglas de detección para abuso de compresores o validar cobertura de monitoreo para T1074.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- data-staging
- exfiltration
- t1074
- archive-detection
- edr
- threat-hunting
- dlp
d3fend_techniques:
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
- Platform Hardening
- File Format Verification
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
- T1048
---

# Búsqueda de Preparación de Datos Antes de la Exfiltración

## Descripción General

Antes de exfiltrar datos, los adversarios suelen preparar (*stage*) los archivos recopilados en una ubicación central (MITRE ATT&CK T1074). Esto implica crear archivos comprimidos con herramientas como 7-Zip, RAR o tar, consolidar archivos desde múltiples directorios y utilizar directorios de preparación temporales u ocultos. Esta habilidad detecta dicho comportamiento analizando registros de creación de procesos para detectar actividad de compresores, monitoreando eventos del sistema de archivos en rutas de preparación comunes e identificando patrones anómalos de consolidación de archivos.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran búsqueda de preparación de datos antes de la exfiltración
- Al construir reglas de detección o consultas de threat hunting para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Telemetría de EDR o Sysmon con eventos de creación de procesos y del sistema de archivos
- Registros de eventos de Windows (Event ID 4688) o Sysmon Event ID 1 y 11
- Python 3.8+ con biblioteca estándar
- Acceso a registros de creación de procesos en formato JSON/CSV

## Pasos

1. **Detectar Ejecución de Herramientas de Compresión** — Monitorear la creación de procesos `7z.exe`, `rar.exe`, `tar`, `zip` y WinRAR con argumentos de compresión
2. **Identificar Directorios de Preparación** — Marcar escrituras de archivos en ubicaciones comunes de *staging* (Papelera de reciclaje, `%TEMP%`, `ProgramData`, directorios ocultos)
3. **Detectar Consolidación Masiva de Archivos** — Identificar patrones de múltiples lecturas de archivos seguidas de escrituras en un único directorio
4. **Monitorear Acceso a Rutas Sensibles** — Rastrear lecturas masivas en directorios de documentos, rutas de bases de datos y recursos compartidos de red
5. **Analizar Metadatos de Archivos Comprimidos** — Extraer y analizar tamaños de archivo, marcas de tiempo de creación y rutas de origen
6. **Puntuar Riesgo de Preparación** — Aplicar puntuación heurística basada en el tamaño del archivo, diversidad de orígenes, sospecha de la ruta de preparación y temporización
7. **Generar Informe de Búsqueda** — Producir un informe estructurado con la línea de tiempo de eventos de preparación y el mapeo a MITRE ATT&CK

## Salida Esperada

- Informe JSON de eventos de preparación detectados con puntuaciones de riesgo
- Línea de tiempo de creación de archivos comprimidos con análisis de archivos de origen
- Mapeo a MITRE ATT&CK (T1074.001, T1074.002, T1560)
- Mapa de calor de directorios de preparación que muestre actividad sospechosa de escritura
