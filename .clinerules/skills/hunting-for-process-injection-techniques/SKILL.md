---
name: hunting-for-process-injection-techniques
description: Detecta técnicas de inyección de procesos (MITRE T1055), incluyendo
  inyección CreateRemoteThread, process hollowing e inyección de DLL, analizando los
  Event IDs 8 (CreateRemoteThread) y 10 (ProcessAccess) de Sysmon junto con telemetría
  de procesos EDR. Úsese al buscar inyección de código en memoria o evasión de defensas
  mediante abuso de procesos legítimos en endpoints Windows.
domain: cybersecurity
subdomain: threat-hunting
tags:
- process-injection
- t1055
- sysmon
- createremotethread
- dll-injection
- edr
- threat-hunting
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
- T1055
---

# Caza de Técnicas de Inyección de Procesos

## Descripción General

La inyección de procesos (MITRE ATT&CK T1055) permite a los adversarios ejecutar código en el espacio de direcciones de otro proceso, facilitando la evasión de defensas y la escalación de privilegios. Esta habilidad detecta técnicas de inyección mediante Sysmon Event ID 8 (`CreateRemoteThread`), Event ID 10 (`ProcessAccess` con derechos de acceso sospechosos) y el análisis de las relaciones entre proceso origen y destino para distinguir la inyección legítima de la maliciosa.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran buscar técnicas de inyección de procesos
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Sysmon instalado con Event IDs 8 y 10 habilitados
- Registros de creación de procesos (Sysmon Event ID 1 o Windows 4688)
- Python 3.8+ con biblioteca estándar
- Registros de eventos Sysmon en formato JSON

## Pasos

1. **Analizar Eventos Sysmon** — Ingerir Event IDs 1, 8 y 10 desde archivos de registro JSON
2. **Detectar CreateRemoteThread** — Marcar Event ID 8 con pares sospechosos de proceso origen-destino
3. **Analizar Derechos ProcessAccess** — Identificar Event ID 10 con máscaras de acceso peligrosas (`PROCESS_VM_WRITE`, `PROCESS_CREATE_THREAD`)
4. **Construir Grafo de Relaciones de Procesos** — Mapear relaciones de inyección origen-destino
5. **Filtrar Pares Legítimos Conocidos** — Excluir patrones benignos conocidos (AV, depuradores, procesos del sistema)
6. **Puntuar Severidad de Inyección** — Aplicar puntuación de riesgo basada en proceso origen, destino y derechos de acceso
7. **Generar Informe de Caza** — Producir un informe estructurado con mapeo a subtécnicas de MITRE

## Salida Esperada

- Informe JSON de eventos de inyección detectados con puntuaciones de severidad
- Grafo de relaciones de inyección de procesos
- Mapeo a subtécnicas de MITRE ATT&CK (`T1055.001`-`T1055.012`)
- Recomendaciones de exclusión de falsos positivos
