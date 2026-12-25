---
name: analizar-artefactos-con-eric-zimmerman-tools
description: Analiza artefactos forenses de Windows—$MFT/$J (MFTECmd), Prefetch (PECmd),
  subárboles del registro (RECmd), ShellBags y Amcache—y los convierte en CSV/JSON
  normalizados con EZ Tools de Eric Zimmerman para luego cargarlos en Timeline Explorer.
  Úsalo durante investigaciones DFIR o de respuesta a incidentes tras la recopilación
  de triaje (por ejemplo, con KAPE) para establecer evidencia de ejecución de programas,
  acceso a archivos/carpetas y persistencia a partir de imágenes forenses adquiridas.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense-digital
- eric-zimmerman
- forense-de-registro
- prefetch
- shellbags
- mft
- dfir
- analisis-de-artefactos
nist_csf:
- RS.AN-03
mitre_attack:
- T1112
---

# Análisis de artefactos con Eric Zimmerman Tools

> **Solo uso autorizado:** Estas herramientas analizan evidencia adquirida de sistemas. Analiza únicamente datos que estés autorizado a manejar, mantén la cadena de custodia y trabaja siempre sobre copias forenses en lugar de los originales.

## Descripción general

Las herramientas de Eric Zimmerman (EZ Tools) son un conjunto gratuito y de código abierto de analizadores forenses de Windows de alta fidelidad, cada uno enfocado en una clase específica de artefactos y capaz de generar salidas CSV/JSON listas para análisis. Son el estándar de facto para el análisis de artefactos en Windows y son las que invoca internamente el módulo `!EZParser` de KAPE. Entre las herramientas principales destacan:

- **MFTECmd** — analiza `$MFT`, `$J` ($UsnJrnl), `$Boot`, `$SDS` y `$LogFile` de volúmenes NTFS.
- **PECmd** — analiza Windows Prefetch (`.pf`) para obtener evidencia de ejecución de programas.
- **RECmd** — analizador y buscador de subárboles del registro guiado por complementos por lotes (archivos RECmd Batch).
- **SBECmd** — analiza ShellBags (historial de acceso a carpetas) desde `UsrClass.dat`/`NTUSER.DAT`.
- **AmcacheParser** — analiza `Amcache.hve` para ejecución y metadatos de aplicaciones.
- **AppCompatCacheParser** — analiza ShimCache (AppCompatCache) desde el subárbol `SYSTEM`.
- **LECmd** — analiza accesos directos LNK. **JLECmd** — analiza Jump Lists. **EvtxECmd** — analiza registros de eventos EVTX en un esquema normalizado.

La salida está diseñada para cargarse en **Timeline Explorer** (también de Eric Zimmerman), un visor rápido de CSV/Excel creado específicamente para filtrar, etiquetar y pivotar entre archivos CSV forenses. Las versiones 2025+ se ejecutan sobre .NET y también funcionan de forma nativa en Linux.

## Cuándo utilizarlo

- Después de la recopilación de triaje (por ejemplo, con KAPE) cuando necesites analizar artefactos sin procesar para convertirlos en evidencia estructurada y buscable.
- Para establecer evidencia de ejecución de programas, acceso a archivos/carpetas y persistencia durante la respuesta a incidentes.
- Para construir archivos CSV específicos por artefacto que alimenten líneas de tiempo, Timesketch o la ingesta en un SIEM.

## Requisitos previos

- Descarga EZ Tools mediante el descargador oficial (mantiene las herramientas actualizadas):
  ```powershell
  # Download/update all .NET 6 tools into C:\Tools\EZ
  .\Get-ZimmermanTools.ps1 -Dest C:\Tools\EZ
  ```
  Origen: https://ericzimmerman.github.io/ y https://github.com/EricZimmerman/Get-ZimmermanTools
- Entorno de ejecución .NET (incluido en las versiones actuales).
- Copias forenses de los artefactos (imagen montada, recopilación KAPE o subárboles extraídos).

## Objetivos

- Analizar MFT, Prefetch, ShellBags, registro y Amcache a partir de una recopilación.
- Generar archivos CSV/JSON normalizados por artefacto.
- Cargar los resultados en Timeline Explorer para su análisis.
- Establecer evidencia de ejecución y acceso que respalde la investigación.

## Mapeo a MITRE ATT&CK

| ID | Nombre oficial de la técnica | Relevancia para esta habilidad |
|----|------------------------|--------------------------|
| T1112 | Modify Registry | RECmd, AmcacheParser y AppCompatCacheParser analizan artefactos residentes en el registro; los analistas los usan para detectar modificaciones maliciosas (persistencia, evasión de defensas) registradas en los subárboles. |

Son analizadores defensivos; el mapeo refleja el artefacto (registro) más relevante para el comportamiento del adversario que ayudan a descubrir.

## Flujo de trabajo

### 1. Descargar o actualizar las herramientas

Mantén los analizadores actualizados para que admitan los formatos de artefactos más recientes.

```powershell
.\Get-ZimmermanTools.ps1 -Dest C:\Tools\EZ
```

### 2. Analizar el MFT para actividad del sistema de archivos

`-f` apunta a un archivo `$MFT` individual; `--csv` establece el directorio de salida y `--csvf` el nombre del archivo. Usa `--csvf` para `$J`/UsnJrnl con `-f $J`.

```cmd
MFTECmd.exe -f "E:\collection\C\$MFT" --csv "E:\out\mft" --csvf MFT.csv

REM Parse the USN Journal change log
MFTECmd.exe -f "E:\collection\C\$Extend\$J" --csv "E:\out\mft" --csvf UsnJrnl.csv
```

### 3. Analizar Prefetch para evidencia de ejecución

`-d` recorre recursivamente un directorio de archivos `.pf`. Salida en CSV + JSON.

```cmd
PECmd.exe -d "E:\collection\C\Windows\Prefetch" --csv "E:\out\prefetch" --csvf Prefetch.csv --json "E:\out\prefetch\json"
```

### 4. Analizar ShellBags para historial de acceso a carpetas

`-d` apunta al directorio que contiene `UsrClass.dat`/`NTUSER.DAT` del usuario (o `-f` a un único subárbol).

```cmd
SBECmd.exe -d "E:\collection\C\Users\jsmith" --csv "E:\out\shellbags"
```

### 5. Analizar el registro con complementos por lotes de RECmd

RECmd funciona mediante archivos por lotes (`--bn`) que agrupan complementos; el archivo `Kroll_Batch` es exhaustivo. `-d` recorre recursivamente un directorio de subárboles.

```cmd
RECmd.exe -d "E:\collection\C\Windows\System32\config" --bn "C:\Tools\EZ\RECmd\BatchExamples\Kroll_Batch.reb" --csv "E:\out\registry" --csvf Registry.csv

REM Search a single hive for a value/key
RECmd.exe -f "E:\collection\C\Users\jsmith\NTUSER.DAT" --sk "Run" --csv "E:\out\registry"
```

### 6. Analizar Amcache y ShimCache

```cmd
AmcacheParser.exe -f "E:\collection\C\Windows\AppCompat\Programs\Amcache.hve" --csv "E:\out\amcache" -i

AppCompatCacheParser.exe -f "E:\collection\C\Windows\System32\config\SYSTEM" --csv "E:\out\shimcache"
```

### 7. Analizar LNK, Jump Lists y EVTX

```cmd
LECmd.exe -d "E:\collection\C\Users\jsmith\AppData\Roaming\Microsoft\Windows\Recent" --csv "E:\out\lnk"

JLECmd.exe -d "E:\collection\C\Users\jsmith\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations" --csv "E:\out\jumplists"

EvtxECmd.exe -d "E:\collection\C\Windows\System32\winevt\Logs" --csv "E:\out\evtx" --csvf EventLogs.csv
```

### 8. Analizar en Timeline Explorer

Abre los archivos CSV resultantes en Timeline Explorer (`TimelineExplorer.exe`). Usa filtros de columna, formato condicional y etiquetas para pivotar por hora, ruta de archivo y usuario. Los CSV de todas las herramientas EZ comparten columnas de marca de tiempo coherentes para la correlación entre artefactos.

### 9. Correlacionar entre artefactos

Construye una hipótesis de trabajo correlacionando PECmd (hora de ejecución) con MFTECmd (creación de archivo), Amcache/ShimCache (presencia del programa) y ShellBags/LNK (acceso), todo anclado en marcas de tiempo UTC.

## Herramientas y recursos

| Herramienta | Artefacto analizado | Enlace |
|------|-----------------|------|
| MFTECmd | $MFT, $J, $Boot, $SDS, $LogFile | https://github.com/EricZimmerman/MFTECmd |
| PECmd | Prefetch | https://github.com/EricZimmerman/PECmd |
| RECmd | Subárboles del registro | https://github.com/EricZimmerman/RECmd |
| SBECmd | ShellBags | https://github.com/EricZimmerman/Shellbags |
| AmcacheParser | Amcache.hve | https://github.com/EricZimmerman/AmcacheParser |
| AppCompatCacheParser | ShimCache | https://github.com/EricZimmerman/AppCompatCacheParser |
| LECmd / JLECmd | LNK / Jump Lists | https://ericzimmerman.github.io/ |
| EvtxECmd | Registros de eventos EVTX | https://github.com/EricZimmerman/evtx |
| Timeline Explorer | Visor de análisis CSV | https://ericzimmerman.github.io/ |
| Get-ZimmermanTools | Descargador/actualizador | https://github.com/EricZimmerman/Get-ZimmermanTools |

## Opciones comunes

| Opción | Significado |
|------|---------|
| `-f <file>` | Analizar un solo archivo |
| `-d <dir>` | Recorrer recursivamente un directorio |
| `--csv <dir>` | Directorio de salida CSV |
| `--csvf <name>` | Nombre del archivo CSV de salida |
| `--json <dir>` | Directorio de salida JSON |
| `--bn <file>` | Archivo por lotes RECmd (`.reb`) |
| `-i` | AmcacheParser: incluir entradas de archivo (no asociadas) |

## Criterios de validación

- [ ] EZ Tools descargadas/actualizadas mediante Get-ZimmermanTools
- [ ] $MFT (y $J) analizados a CSV
- [ ] Prefetch analizado para evidencia de ejecución
- [ ] ShellBags analizados para historial de acceso a carpetas
- [ ] Registro analizado con Kroll_Batch (RECmd)
- [ ] Amcache y ShimCache analizados
- [ ] LNK/Jump Lists/EVTX analizados según sea necesario
- [ ] Salida cargada y revisada en Timeline Explorer
- [ ] Correlación entre artefactos realizada sobre marcas de tiempo UTC
