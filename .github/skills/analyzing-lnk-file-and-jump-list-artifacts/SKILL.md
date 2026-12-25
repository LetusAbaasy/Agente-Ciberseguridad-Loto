---
name: analizando-archivos-lnk-y-artefactos-de-jump-list
description: Analizar archivos de atajo Windows LNK y artefactos de Jump List con LECmd,
  JLECmd, y análisis manual del formato binario de enlace de shell para establecer evidencia
  de acceso a archivos, ejecución de programas y actividad de usuario que persiste incluso
  después de que el archivo objetivo haya sido eliminado. Úsese cuando se investigue la
  actividad de usuarios Windows, se reconstruya cronologías de acceso a archivos o
  ejecución de programas, o se examine evidencia de archivos recientes/frecuentemente usados
  en una investigación forense.
domain: ciberseguridad
subdomain: informática-forense
tags:
- archivos-lnk
- jump-lists
- lecmd
- jlecmd
- informática-forense-windows
- shell-link
- actividad-de-usuario
- acceso-a-archivos
- ejecución-de-programas
- archivos-recientes
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1547.009
- T1204.002
- T1059.001
---
# Análisis de archivos LNK y artefactos de Jump List

## Descripción general

Los archivos LNK (atajo) de Windows y los Jump Lists son artefactos forenses críticos que proporcionan evidencia del acceso a archivos, ejecución de programas y comportamiento del usuario. Los archivos LNK se generan automáticamente cuando un usuario abre un archivo mediante Windows Explorer o el cuadro de diálogo Abrir/Guardar, almacenando metadatos sobre el archivo objetivo incluyendo su ruta original, marcas temporales, número serial del volumen, nombre NetBIOS y dirección MAC del sistema host. Los Jump Lists, introducidos en Windows 7, amplían este concepto al mantener listas por aplicación de archivos recientes y frecuentemente accedidos. Estos artefactos persisten incluso después de que los archivos objetivo sean eliminados, haciéndolos invaluables para establecer que un usuario accedió a archivos específicos en momentos específicos.

## Cuándo usarlo

- Cuando se investiguen incidentes de seguridad que requieran el análisis de artefactos LNK y Jump List
- Cuando se construyan reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se valide la cobertura de supervisión de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- LECmd (Eric Zimmerman) para el análisis de archivos LNK
- JLECmd (Eric Zimmerman) para el análisis de Jump Lists
- Python 3.8+ con bibliotecas pylnk3 o LnkParse3
- Imagen forense o colección de triaje del sistema Windows
- Timeline Explorer para análisis de CSV

## Ubicaciones de archivos LNK

| Ubicación | Descripción |
|----------|-------------|
| `%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent\` | Archivos recientes accedidos |
| `%USERPROFILE%\Desktop\` | Atajos creados por el usuario |
| `%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\` | Atajos del menú de inicio |
| `%USERPROFILE%\AppData\Roaming\Microsoft\Office\Recent\` | Documentos recientes de Office |

## Estructura de archivos LNK

### Encabezado de shell Link (76 bytes)

| Desplazamiento | Tamaño | Campo |
|----------------|--------|-------|
| 0x00           | 4      | HeaderSize (siempre 0x0000004C) |
| 0x04           | 16     | LinkCLSID (siempre 00021401-0000-0000-C000-000000000046) |
| 0x14           | 4      | LinkFlags |
| 0x18           | 4      | FileAttributes |
| 0x1C           | 8      | CreationTime (FILETIME) |
| 0x24           | 8      | AccessTime (FILETIME) |
| 0x2C           | 8      | WriteTime (FILETIME) |
| 0x34           | 4      | Tamaño del archivo objetivo |
| 0x38           | 4      | IconIndex |
| 0x3C           | 4      | ShowCommand |
| 0x40           | 2      | HotKey |

### Campos forenses clave en archivos LNK

- **Marcas temporales del archivo objetivo**: Tiempos de creación, acceso y modificación del archivo referenciado
- **Información del volumen**: Número serial, tipo de unidad, etiqueta del volumen
- **Información de red compartida**: Ruta UNC, nombre de la carpeta compartida
- **Identificadores de máquina**: Nombre NetBIOS, dirección MAC (del bloque TrackerData)
- **Distributed Link Tracking**: ID de máquina y GUID del objeto

## Análisis con herramientas EZ

### LECmd - Analizador de archivos LNK

```powershell
# Parse all LNK files in Recent folder
LECmd.exe -d "C:\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent" --csv C:\Output --csvf lnk_analysis.csv

# Parse a single LNK file with full details
LECmd.exe -f "C:\Evidence\Users\suspect\Desktop\Confidential.docx.lnk" --json C:\Output

# Parse LNK files with additional detail levels
LECmd.exe -d "C:\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent" --csv C:\Output --csvf lnk_all.csv --all
```

### JLECmd - Analizador de Jump Lists

```powershell
# Parse Automatic Jump Lists
JLECmd.exe -d "C:\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations" --csv C:\Output --csvf jumplists_auto.csv

# Parse Custom Jump Lists
JLECmd.exe -d "C:\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations" --csv C:\Output --csvf jumplists_custom.csv

# Parse all jump lists with detailed output
JLECmd.exe -d "C:\Evidence\Users\suspect\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations" --csv C:\Output --csvf jumplists_auto.csv --ld
```

## Estructura de Jump List

### Destinos automáticos (automaticDestinations-ms)

Estos son archivos OLE Compound (Almacenamiento Estructurado) identificados por el hash del AppID en el nombre del archivo:

| Hash de AppID | Aplicación |
|---------------|------------|
| 5f7b5f1e01b83767 | Windows Explorer Pinned/Frequent |
| 1b4dd67f29cb1962 | Windows Explorer Recent |
| 9b9cdc69c1c24e2b | Bloc de notas |
| a7bd71699cd38d1c | Notepad++ |
| 12dc1ea8e34b5a6 | Microsoft Paint |
| 7e4dca80246863e3 | Panel de control |
| 1cf97c38a5881255 | Microsoft Edge |
| f01b4d95cf55d32a | Windows Explorer |
| 9d1f905ce5044aee | Microsoft Excel |
| a4a5324453625195 | Microsoft Word |
| d00655d2aa12ff6d | Microsoft PowerPoint |
| bc03160ee1a59fc1 | Outlook |

### Destinos personalizados (customDestinations-ms)

Creados cuando los usuarios pinchan elementos en listas de saltos de aplicaciones. Estos archivos contienen entradas LNK secuenciales.

## Script de análisis con Python

```python
import struct
import os
from datetime import datetime, timedelta

FILETIME_EPOCH = datetime(1601, 1, 1)

def filetime_to_datetime(filetime_bytes: bytes) -> datetime:
    """Convert Windows FILETIME (100-ns intervals since 1601) to datetime."""
    ft = struct.unpack("<Q", filetime_bytes)[0]
    if ft == 0:
        return None
    return FILETIME_EPOCH + timedelta(microseconds=ft // 10)

def parse_lnk_header(lnk_path: str) -> dict:
    """Parse the Shell Link header from an LNK file."""
    with open(lnk_path, "rb") as f:
        header = f.read(76)

    header_size = struct.unpack("<I", header[0:4])[0]
    if header_size != 0x4C:
        return {"error": "Invalid LNK header"}

    link_flags = struct.unpack("<I", header[0x14:0x18])[0]
    file_attrs = struct.unpack("<I", header[0x18:0x1C])[0]

    result = {
        "header_size": header_size,
        "link_flags": hex(link_flags),
        "file_attributes": hex(file_attrs),
        "creation_time": filetime_to_datetime(header[0x1C:0x24]),
        "access_time": filetime_to_datetime(header[0x24:0x2C]),
        "write_time": filetime_to_datetime(header[0x2C:0x34]),
        "file_size": struct.unpack("<I", header[0x34:0x38])[0],
        "has_target_id_list": bool(link_flags & 0x01),
        "has_link_info": bool(link_flags & 0x02),
        "has_name": bool(link_flags & 0x04),
        "has_relative_path": bool(link_flags & 0x08),
        "has_working_dir": bool(link_flags & 0x10),
        "has_arguments": bool(link_flags & 0x20),
        "has_icon_location": bool(link_flags & 0x40),
    }
    return result
```

## Casos de uso para la investigación

### Evidencia de acceso a archivos
1. Analizar archivos LNK de la carpeta Recent para identificar documentos accedidos
2. Cruzar referencias con entradas del MFT y del diario USN
3. Notar que los archivos LNK persisten incluso después de que los archivos objetivo sean eliminados

### Acceso a medios removibles
1. Archivos LNK que refieren letras de unidad E:, F:, G: indican uso de medios removibles
2. Número serial del volumen en el LNK identifica el dispositivo específico
3. Dirección MAC en TrackerDataBlock identifica la máquina fuente

### Actividad de red compartida
1. Archivos LNK con rutas UNC (\\servidor\share) indican acceso a archivos por red
2. Nombre NetBIOS identifica el servidor remoto
3. Marcas temporales establecen cuándo ocurrió el acceso

## Diferencias entre Windows 10 y Windows 11

Investigaciones recientes (IEEE 2025) muestran que Windows 11 genera artefactos LNK y Jump List diferentes:
- Menos archivos LNK generados para ciertos tipos de archivo
- Comportamiento modificado de las listas de saltos para aplicaciones modernas
- Aplicaciones UWP/MSIX pueden no generar listas de saltos tradicionales
- Windows 11 Quick Access reemplaza algunas funcionalidades de Recent

## Referencias

- Formato binario del archivo shell Link: https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/
- Análisis forense de LNK por Magnet Forensics: https://www.magnetforensics.com/blog/forensic-analysis-of-lnk-files/
- Jump Lists informática forense 2025: https://www.cybertriage.com/blog/jump-list-forensics-2025/
- Herramientas LECmd/JLECmd de Eric Zimmerman: https://ericzimmerman.github.io/

## Ejemplo de salida

```text
$ LECmd.exe -d "C:\Evidence\Users\jsmith\AppData\Roaming\Microsoft\Windows\Recent" --csv /analysis/lnk_output

LECmd v1.11.0 - LNK File Parser
================================

Processing 47 LNK files...

--- LNK File: Q4_Report.xlsx.lnk ---
  Source:           C:\Evidence\Users\jsmith\Recent\Q4_Report.xlsx.lnk
  Target Path:      C:\Users\jsmith\Downloads\Q4_Report.xlsm
  Target Created:   2024-01-15 14:33:45 UTC
  Target Modified:  2024-01-15 14:33:45 UTC
  Target Accessed:  2024-01-15 14:35:12 UTC
  File Size:        251,904 bytes
  Drive Type:       Fixed (C:)
  Volume Serial:    A4E7-3F21
  Machine ID:       DESKTOP-J5M1TH
  MAC Address:      48:2A:E3:5C:9B:01

--- LNK File: update_client.exe.lnk ---
  Source:           C:\Evidence\Users\jsmith\Recent\update_client.exe.lnk
  Target Path:      C:\ProgramData\Updates\update_client.exe
  Target Created:   2024-01-15 14:34:02 UTC
  Target Modified:  2024-01-15 14:34:02 UTC
  Target Accessed:  2024-01-15 14:36:30 UTC
  File Size:        1,258,496 bytes
  Drive Type:       Fixed (C:)
  Volume Serial:    A4E7-3F21
  Machine ID:       DESKTOP-J5M1TH
  Working Dir:      C:\ProgramData\Updates
  Arguments:        --silent --no-update-check
  Run Window:       Hidden

======================================================================

$ JLECmd.exe -d "C:\Evidence\Users\jsmith\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations" --csv /analysis/jumplist_output

JLECmd v1.5.0 - Jump List Parser
==================================

Processing 23 AutomaticDestinations files...

--- Application: Microsoft Excel (AppID: 12dc1ea8e34b5a6) ---
  Entries: 15
  Most Recent:
    Entry 0:  C:\Users\jsmith\Downloads\Q4_Report.xlsm         (2024-01-15 14:35:12 UTC)
    Entry 1:  \\FILESERV01\Finance\Budget_2024.xlsx             (2024-01-14 09:22:30 UTC)
    Entry 2:  C:\Users\jsmith\Documents\Expenses\Dec2023.xlsx   (2024-01-10 16:45:00 UTC)

--- Application: Windows Explorer (AppID: f01b4d95cf55d32a) ---
  Entries: 28
  Most Recent:
    Entry 0:  C:\ProgramData\Updates\                           (2024-01-15 14:36:25 UTC)
    Entry 1:  E:\Backup\                                        (2024-01-15 15:30:00 UTC)
    Entry 2:  \\FILESERV01\HR\Employees\                        (2024-01-15 16:12:45 UTC)

--- Application: cmd.exe (AppID: 9b9cdc69c1c24e2b) ---
  Entries: 5
  Most Recent:
    Entry 0:  C:\Windows\System32\cmd.exe                       (2024-01-15 14:36:00 UTC)

Summary:
  Total LNK files processed:    47
  Total Jump List entries:       156
  Suspicious artifacts:          3 (hidden window execution, USB drive access, network shares)
  CSV exported to:               /analysis/lnk_output/ and /analysis/jumplist_output/
```