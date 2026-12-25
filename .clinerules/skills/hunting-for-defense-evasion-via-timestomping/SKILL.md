---
name: hunting-for-defense-evasion-via-timestomping
description: 'Detecta la manipulación de marcas de tiempo NTFS (MITRE T1070.006) comparando las marcas de tiempo $STANDARD_INFORMATION frente a $FILE_NAME en la MFT. Utiliza analyzeMFT y Python para identificar archivos con patrones temporales anómalos que indican actividad antiforense de timestomping.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- timestomping
- ntfs-forensics
- mft-analysis
- defense-evasion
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
- T1027
---

# Búsqueda de Evasión de Defensa mediante Timestomping

Detecta la manipulación de marcas de tiempo analizando las entradas de la MFT de NTFS en busca de discrepancias entre los atributos `$STANDARD_INFORMATION` y `$FILE_NAME`.

## Cuándo Usar

- Al investigar presunta actividad antiforense en la que un adversario pueda haber alterado las marcas de tiempo de archivos para ocultar malware en directorios legítimos
- Al realizar threat hunting de evasión de defensa (MITRE ATT&CK T1070.006) en sistemas Windows comprometidos
- Al validar la integridad de la línea de tiempo durante exámenes forenses de imágenes de disco o adquisiciones en vivo
- Al clasificar archivos sospechosos que aparentan tener fechas de creación anteriores a la instalación del sistema operativo o inconsistentes con los tiempos de despliegue conocidos
- Al detectar herramientas como Timestomp (Metasploit), NTimeStomp, SetMACE o `Set-ItemProperty` de PowerShell utilizadas para alterar marcas de tiempo
- Al construir pipelines automatizados de detección que marquen anomalías temporales en datos de la MFT para analistas del SOC

**No usar** como único método de detección; los adversarios avanzados pueden manipular tanto las marcas de tiempo `$STANDARD_INFORMATION` como `$FILE_NAME` (aunque esto último requiere acceso directo al disco y es mucho más difícil). Combinar con análisis de USN Journal, `$LogFile` y ShimCache/Amcache para corroboración.

## Requisitos Previos

- Archivo `$MFT` sin procesar extraído de un sistema Windows (mediante FTK Imager, KAPE o extracción en vivo)
- `MFTECmd` (herramienta de Eric Zimmerman) o `analyzeMFT` para analizar la MFT
- Python 3.8+ con `pandas` para el análisis
- Opcional: biblioteca Python `mft` (`pip install mft`) para análisis programático de la MFT
- Opcional: KAPE (Kroll Artifact Parser and Extractor) para recolección automatizada de artefactos
- Timeline Explorer o Excel para análisis visual de la salida analizada de la MFT

## Flujo de Trabajo

### Paso 1: Extraer el `$MFT` de un Sistema en Vivo o Imagen de Disco

```powershell
# Method 1: Using KAPE to collect MFT and related artifacts
.\kape.exe --tsource C: --tdest D:\Evidence\MFT_Collection --target !SANS_Triage

# Method 2: Using FTK Imager CLI to extract $MFT
ftkimager.exe \\.\C: D:\Evidence\mft_raw.bin --e01 --include $MFT

# Method 3: Raw copy using RawCopy (handles locked NTFS system files)
RawCopy.exe /FileNamePath:C:0 /OutputPath:D:\Evidence\ /OutputName:$MFT
```

```bash
# Method 4: On a mounted forensic image in Linux
sudo mount -o ro,norecovery /dev/sdb1 /mnt/evidence
sudo icat -o 2048 /dev/sdb 0 > /mnt/output/$MFT

# Method 5: Using sleuthkit to extract MFT from disk image
icat -o 2048 evidence.E01 0 > extracted_MFT
```

### Paso 2: Analizar la MFT con MFTECmd

Utilizar MFTECmd de Eric Zimmerman para generar un CSV con las marcas de tiempo tanto de `$STANDARD_INFORMATION` como de `$FILE_NAME`:

```powershell
# Parse MFT to CSV with all timestamp columns
MFTECmd.exe -f "D:\Evidence\$MFT" --csv D:\Evidence\Parsed\ --csvf mft_parsed.csv

# The output CSV contains these critical columns:
# Created0x10         - $STANDARD_INFORMATION Created timestamp
# LastModified0x10    - $STANDARD_INFORMATION Modified timestamp
# LastAccess0x10      - $STANDARD_INFORMATION Accessed timestamp
# LastRecordChange0x10 - $STANDARD_INFORMATION Entry Modified timestamp
# Created0x30         - $FILE_NAME Created timestamp
# LastModified0x30    - $FILE_NAME Modified timestamp
# LastAccess0x30      - $FILE_NAME Accessed timestamp
# LastRecordChange0x30 - $FILE_NAME Entry Modified timestamp
```

### Paso 3: Detectar Timestomping mediante Comparación SI frente a FN

La detección principal: las marcas de tiempo `$STANDARD_INFORMATION` se modifican fácilmente mediante herramientas en modo usuario, pero las marcas de tiempo `$FILE_NAME` solo son actualizadas por el controlador NTFS (modo kernel). Cuando las marcas SI son ANTERIORES a las marcas FN, es probable que haya timestomping:

```python
import pandas as pd
from datetime import datetime, timedelta

def load_mft_data(csv_path):
    """Load MFTECmd parsed CSV output."""
    df = pd.read_csv(csv_path, low_memory=False)

    # Parse timestamp columns
    timestamp_cols = [
        "Created0x10", "LastModified0x10", "LastAccess0x10", "LastRecordChange0x10",
        "Created0x30", "LastModified0x30", "LastAccess0x30", "LastRecordChange0x30"
    ]

    for col in timestamp_cols:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], errors="coerce")

    return df

def detect_timestomping(df):
    """Detect timestamp manipulation by comparing SI and FN attributes.

    Key indicators:
    1. SI Created < FN Created (SI timestamp pushed back in time)
    2. SI timestamps have nanoseconds = 0000000 (tool artifact)
    3. SI Created < FN Entry Modified (impossible under normal NTFS behavior)
    4. Large gap between SI and FN timestamps
    """
    results = []

    for idx, row in df.iterrows():
        si_created = row.get("Created0x10")
        fn_created = row.get("Created0x30")
        si_modified = row.get("LastModified0x10")
        fn_modified = row.get("LastModified0x30")
        si_entry = row.get("LastRecordChange0x10")
        fn_entry = row.get("LastRecordChange0x30")

        if pd.isna(si_created) or pd.isna(fn_created):
            continue

        filepath = row.get("FileName", "unknown")
        parent_path = row.get("ParentPath", "")
        full_path = f"{parent_path}\\{filepath}" if parent_path else filepath
        indicators = []

        # Detection 1: SI Created is BEFORE FN Created
        # Under normal NTFS operations, SI Created >= FN Created
        if si_created < fn_created:
            delta = fn_created - si_created
            indicators.append({
                "check": "SI_Created < FN_Created",
                "si_value": str(si_created),
                "fn_value": str(fn_created),
                "delta": str(delta),
                "confidence": "high"
            })

        # Detection 2: SI Modified is BEFORE FN Created
        # A file cannot be modified before it was created
        if pd.notna(si_modified) and si_modified < fn_created:
            indicators.append({
                "check": "SI_Modified < FN_Created",
                "si_value": str(si_modified),
                "fn_value": str(fn_created),
                "confidence": "high"
            })

        # Detection 3: Nanosecond precision check
        # Many timestomping tools set timestamps with zero nanoseconds
        if pd.notna(si_created):
            si_created_str = str(si_created)
            if ".000000" in si_created_str or si_created_str.endswith("00:00:00"):
                # Check if FN has normal nanosecond precision
                fn_str = str(fn_created)
                if ".000000" not in fn_str:
                    indicators.append({
                        "check": "SI_nanoseconds_zeroed",
                        "si_value": si_created_str,
                        "fn_value": fn_str,
                        "confidence": "medium"
                    })

        # Detection 4: Large time gap between SI and FN
        # Normal gap is seconds to minutes, not years
        if abs((si_created - fn_created).days) > 365:
            indicators.append({
                "check": "SI_FN_gap_exceeds_1_year",
                "si_value": str(si_created),
                "fn_value": str(fn_created),
                "delta_days": abs((si_created - fn_created).days),
                "confidence": "high"
            })

        # Detection 5: SI Entry Modified much later than SI Created
        # Indicates the SI attribute was rewritten
        if pd.notna(si_entry) and pd.notna(si_created):
            entry_delta = si_entry - si_created
            if entry_delta.days > 365 * 5:  # Entry modified years after creation
                indicators.append({
                    "check": "SI_entry_modified_years_after_creation",
                    "si_created": str(si_created),
                    "si_entry_modified": str(si_entry),
                    "confidence": "medium"
                })

        if indicators:
            results.append({
                "file_path": full_path,
                "entry_number": row.get("EntryNumber", ""),
                "in_use": row.get("InUse", True),
                "si_created": str(si_created),
                "fn_created": str(fn_created),
                "indicators": indicators,
                "highest_confidence": max(i["confidence"] for i in indicators),
            })

    return results

# Run detection
df = load_mft_data("D:\\Evidence\\Parsed\\mft_parsed.csv")
stomped_files = detect_timestomping(df)

print(f"\nTimestomping Detection Results")
print(f"{'='*60}")
print(f"Total MFT entries analyzed: {len(df)}")
print(f"Suspicious entries found: {len(stomped_files)}")
print()

for entry in sorted(stomped_files, key=lambda x: x["highest_confidence"], reverse=True):
    print(f"[{entry['highest_confidence'].upper()}] {entry['file_path']}")
    print(f"  SI Created: {entry['si_created']}")
    print(f"  FN Created: {entry['fn_created']}")
    for ind in entry["indicators"]:
        print(f"  Check: {ind['check']} (confidence: {ind['confidence']})")
    print()
```

### Paso 4: Corroborar con Análisis de USN Journal

El USN Journal registra eventos de cambio de metadatos que persisten incluso después del timestomping:

```python
def correlate_with_usn_journal(stomped_files, usn_csv_path):
    """Cross-reference timestomped files with USN Journal entries.

    The USN Journal records a BASIC_INFO_CHANGE reason when timestamps
    are modified, providing corroborating evidence of timestomping.
    """
    usn_df = pd.read_csv(usn_csv_path, low_memory=False)
    usn_df["UpdateTimestamp"] = pd.to_datetime(usn_df["UpdateTimestamp"], errors="coerce")

    corroborated = []
    for entry in stomped_files:
        filename = entry["file_path"].split("\\")[-1]

        # Find USN entries for this file with BASIC_INFO_CHANGE
        usn_matches = usn_df[
            (usn_df["Name"] == filename) &
            (usn_df["UpdateReasons"].str.contains("BASIC_INFO_CHANGE", na=False))
        ]

        if not usn_matches.empty:
            entry["usn_corroboration"] = True
            entry["usn_change_times"] = usn_matches["UpdateTimestamp"].tolist()
            entry["highest_confidence"] = "critical"
            corroborated.append(entry)
            print(f"[CORROBORATED] {filename} - USN Journal confirms "
                  f"BASIC_INFO_CHANGE at {usn_matches['UpdateTimestamp'].iloc[0]}")

    return corroborated

# Parse USN Journal (use MFTECmd or ANJP)
# MFTECmd.exe -f "$J" --csv D:\Evidence\Parsed\ --csvf usn_parsed.csv
```

### Paso 5: Verificar ShimCache y Amcache para Validación de Línea de Tiempo

```python
def check_shimcache_timeline(stomped_files, shimcache_csv):
    """Validate timestamps against ShimCache (AppCompatCache) entries.

    ShimCache records the last modification time of executables
    independently of NTFS timestamps, providing another corroboration point.
    """
    shim_df = pd.read_csv(shimcache_csv, low_memory=False)
    shim_df["LastModifiedTimeUTC"] = pd.to_datetime(
        shim_df["LastModifiedTimeUTC"], errors="coerce"
    )

    for entry in stomped_files:
        filepath = entry["file_path"]
        shim_match = shim_df[
            shim_df["Path"].str.lower() == filepath.lower()
        ]

        if not shim_match.empty:
            shim_time = shim_match["LastModifiedTimeUTC"].iloc[0]
            si_modified = pd.to_datetime(entry.get("si_created"))

            if pd.notna(shim_time) and pd.notna(si_modified):
                delta = abs((shim_time - si_modified).days)
                if delta > 30:
                    entry["shimcache_mismatch"] = True
                    entry["shimcache_time"] = str(shim_time)
                    print(f"[SHIMCACHE MISMATCH] {filepath}")
                    print(f"  SI timestamp: {si_modified}")
                    print(f"  ShimCache timestamp: {shim_time}")
                    print(f"  Delta: {delta} days")

    return stomped_files
```

### Paso 6: Generar un Informe de Detección de Timestomping

```python
import json

def generate_report(stomped_files, output_path):
    """Generate a structured JSON report of all timestomping detections."""
    report = {
        "report_title": "Timestomping Detection Analysis",
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "mitre_technique": "T1070.006 - Indicator Removal: Timestomp",
        "total_suspicious_files": len(stomped_files),
        "critical_findings": len([f for f in stomped_files if f["highest_confidence"] == "critical"]),
        "high_findings": len([f for f in stomped_files if f["highest_confidence"] == "high"]),
        "medium_findings": len([f for f in stomped_files if f["highest_confidence"] == "medium"]),
        "findings": stomped_files,
    }

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"Report written to {output_path}")
    print(f"  Critical: {report['critical_findings']}")
    print(f"  High: {report['high_findings']}")
    print(f"  Medium: {report['medium_findings']}")

generate_report(stomped_files, "D:\\Evidence\\timestomping_report.json")
```

## Verificación

- Confirmar que `MFTECmd` analice el `$MFT` sin errores y produzca columnas de marcas de tiempo tanto `0x10` (SI) como `0x30` (FN)
- Crear un archivo de prueba y utilizar una herramienta de timestomping (p. ej., NTimeStomp) en un laboratorio para verificar que la lógica de detección capture la manipulación
- Validar que la comprobación de nanosegundos en cero no genere falsos positivos excesivos en archivos creados por instaladores que establecen legítimamente sus marcas de tiempo
- Cruzar referencias de los archivos marcados con el USN Journal para confirmar que existan eventos `BASIC_INFO_CHANGE` en los momentos esperados
- Verificar que las marcas de tiempo de ShimCache y Amcache proporcionen corroboración independiente de las inconsistencias en la línea de tiempo
- Probar con imágenes del sistema conocidas como limpias para establecer una línea base de falsos positivos (algunos programas de respaldo/clonación restablecen legítimamente las marcas de tiempo)
- Confirmar que el pipeline de detección maneje correctamente las entradas MFT eliminadas (`InUse=false`), las cuales pueden contener evidencia de archivos manipulados que fueron eliminados posteriormente
