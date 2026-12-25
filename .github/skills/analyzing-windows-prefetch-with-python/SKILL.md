---
name: analyzing-windows-prefetch-with-python
description: Parse los archivos de Windows Prefetch (.pf) con la biblioteca windowsprefetch de Python para reconstruir el historial de ejecución de aplicaciones, contar ejecuciones y listar archivos/volumenes accedidos. Úsalo cuando investigues binarios renombrados o disfrazados, verifiques cronologías de ejecución de programas o busques patrones sospechosos de ejecución en respuesta a incidentes.
domain: cybersecurity
subdomain: digital-forensics
tags:
- digital-forensics
- windows
- prefetch
- execution-history
- incident-response
- malware-analysis
mitre_attack:
- T1036.005
- T1070.004
- T1070
- T1003.001
- T1057
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
---
# Análisis de Windows Prefetch con Python

## Descripción general

Los archivos de Windows Prefetch (.pf) registran datos sobre la ejecución de aplicaciones, incluyendo nombres de ejecutables, conteos de ejecuciones, timestamps, DLLs cargados y directorios accedidos. Esta habilidad cubre el análisis de estos archivos mediante la biblioteca windowsprefetch de Python para reconstruir cronologías de ejecución, detectar binarios renombrados o disfrazados al comparar nombres de ejecutables con recursos cargados, e identificar programas sospechosos que podrían indicar ejecuciones maliciosas o movimiento lateral.

## Cuándo usarlo

- Cuando investigues incidentes de seguridad que requieran análisis de Windows Prefetch con Python
- Cuando construyas reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando valides la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Python 3.9+ con la biblioteca `windowsprefetch` (instalar mediante pip: `pip install windowsprefetch`)
- Archivos de Prefetch del sistema objetivo en el directorio C:\Windows\Prefetch\ (versiones 17-30 compatibles)
- Conocimiento de las convenciones de nomenclatura de archivos de Windows Prefetch (EXECUTABLE-HASH.pf)

## Pasos

### Paso 1: Recopila archivos de Prefetch
Recoge los archivos .pf del directorio C:\Windows\Prefetch\ del sistema objetivo.

### Paso 2: Analiza el historial de ejecución
Extrae nombres de ejecutables, conteos de ejecuciones, timestamps de última ejecución y información de volúmenes.

### Paso 3: Detecta ejecuciones sospechosas
Marca herramientas conocidas de ataque (mimikatz, psexec, etc.), binarios renombrados e patrones inusuales de ejecución.

### Paso 4: Construye cronología de ejecución
Reconstruye una cronología cronológica de todas las ejecuciones registradas en los archivos Prefetch.

## Salida esperada

Informe JSON con historial de ejecución, ejecutables sospechosos, indicadores de binarios renombrados y reconstrucción de cronología.

## Ejemplo de salida

```text
$ python3 prefetch_analyzer.py --dir /evidence/Windows/Prefetch --output /analysis/prefetch_report

Windows Prefetch Analyzer v2.1
================================
Source: /evidence/Windows/Prefetch/
Prefetch Format: Windows 10 (MAM compressed, version 30)
Files Found: 234

--- Execution Timeline (Incident Window: 2024-01-15 to 2024-01-18) ---
Last Executed (UTC)     | Run Count | Filename                    | Hash     | Path
------------------------|-----------|-----------------------------|----------|------------------------------------------
2024-01-15 14:33:15     | 1         | Q4_REPORT.XLSM-2A1B3C4D.pf | 2A1B3C4D | C:\Users\jsmith\Downloads\Q4_Report.xlsm
2024-01-15 14:35:44     | 1         | POWERSHELL.EXE-A2B3C4D5.pf  | A2B3C4D5 | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
2024-01-15 14:36:30     | 3         | UPDATE_CLIENT.EXE-B3C4D5E6.pf| B3C4D5E6| C:\ProgramData\Updates\update_client.exe
2024-01-15 15:10:22     | 1         | NETSCAN.EXE-C4D5E6F7.pf     | C4D5E6F7 | C:\Users\jsmith\Downloads\netscan.exe
2024-01-16 02:28:00     | 1         | PROCDUMP64.EXE-D5E6F7A8.pf  | D5E6F7A8 | C:\Windows\Temp\procdump64.exe
2024-01-16 02:30:15     | 2         | MIMIKATZ.EXE-E6F7A8B9.pf    | E6F7A8B9 | C:\Windows\Temp\mimikatz.exe
2024-01-16 02:40:00     | 4         | PSEXEC.EXE-F7A8B9C0.pf      | F7A8B9C0 | C:\Users\jsmith\AppData\Local\Temp\psexec.exe
2024-01-17 02:45:00     | 1         | SDELETE64.EXE-A8B9C0D1.pf   | A8B9C0D1 | C:\Windows\Temp\sdelete64.exe
2024-01-18 03:00:45     | 1         | WEVTUTIL.EXE-B9C0D1E2.pf    | B9C0D1E2 | C:\Windows\System32\wevtutil.exe

--- Renamed Binary Detection ---
ALERT: UPDATE_CLIENT.EXE loaded DLLs consistent with Cobalt Strike beacon:
  Referenced DLLs: wininet.dll, ws2_32.dll, advapi32.dll, dnsapi.dll, netapi32.dll
  Volume: \VOLUME{01d94f2a3b5c7d8e-A4E73F21} (C:)
  Directories referenced:
    C:\ProgramData\Updates\
    C:\Windows\System32\

--- Execution Frequency Analysis ---
Most Executed (Top 5):
  1. SVCHOST.EXE          (267 runs)
  2. CHROME.EXE           (189 runs)
  3. EXPLORER.EXE         (156 runs)
  4. RUNTIMEBROKER.EXE    (134 runs)
  5. OUTLOOK.EXE          (98 runs)

First-Time Executions (Never seen before incident window):
  6 executables first run between 2024-01-15 and 2024-01-18

Summary:
  Total prefetch files:         234
  Suspicious executables:       6
  Renamed binary indicators:    1 (update_client.exe)
  Anti-forensics tools:         2 (sdelete64.exe, wevtutil.exe)
  JSON report: /analysis/prefetch_report/prefetch_timeline.json
```