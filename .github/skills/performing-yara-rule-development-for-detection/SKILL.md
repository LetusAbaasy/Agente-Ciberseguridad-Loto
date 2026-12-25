---
name: desarrollo-reglas-yara-para-deteccion
description: Desarrolla reglas YARA y YARA-X precisas para la detección de malware
  identificando cadenas únicas, secuencias de bytes, rasgos de cabecera PE e indicadores
  de comportamiento en artefactos de malware desempaquetados mientras minimiza los falsos
  positivos. Úsese al crear firmas de detección para caza de amenazas, clasificar
  familias de malware o redactar reglas a partir de IOC como URLs C2, nombres de mutex
  y constantes de cifrado.
domain: cybersecurity
subdomain: malware-analysis
tags:
- yara
- deteccion-malware
- desarrollo-firmas
- caza-amenazas
- coincidencia-patrones
- yara-x
- desarrollo-indicadores
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1027
- T1055
- T1140
- T1497
---
# Desarrollo de reglas YARA para detección

## Resumen

YARA es la navaja suiza de coincidencia de patrones para investigadores de malware, permitiendo la identificación y clasificación de malware en función de patrones textuales o binarios. Las reglas YARA eficaces combinan patrones de cadenas únicas, secuencias de bytes, características de la cabecera PE, análisis de la tabla de importaciones y lógica condicional para detectar familias de malware evitando falsos positivos. El moderno YARA-X (reescrito en Rust, estable desde junio de 2025) aporta mayor rendimiento y nuevos módulos. Las reglas deben apuntar a artefactos de malware desempaquetados como cadenas en pila codificadas de forma rígida, URLs C2, nombres de mutex, constantes de cifrado y secuencias únicas de código, en lugar de firmas de empaquetadores.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren el desarrollo de reglas YARA para detección
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos

- Python 3.9+ con la biblioteca `yara-python`
- YARA 4.5+ o YARA-X 0.10+
- Herramientas de análisis PE (`pefile`, `pestudio`)
- Editor hexadecimal para identificar patrones de bytes únicos
- Acceso a muestras de malware (VirusTotal, MalwareBazaar)
- Comprensión del formato de archivo PE, cadenas y tablas de importación

## Conceptos fundamentales

### Estructura de la regla

Cada regla YARA consta de tres secciones: `meta` (metadatos descriptivos opcionales), `strings` (definiciones de patrones) y `condition` (lógica de coincidencia). Los tipos de cadena incluyen cadenas de texto (ASCII/wide/nocase), patrones hexadecimales con comodines y saltos, y expresiones regulares. Las condiciones combinan coincidencias de cadenas con propiedades del archivo mediante operadores booleanos.

### Estrategia de selección de cadenas

Las reglas eficaces apuntan a patrones exclusivos de la familia de malware que sobreviven a la recompilación. Las cadenas en pila codificadas de forma rígida son excelentes opciones porque los compiladores las incrustan de manera consistente. Los patrones de dominio C2, las rutinas personalizadas de cifrado, los mensajes de error únicos y las secuencias específicas de llamadas a API ofrecen anclajes de detección estables. Evite el código repetitivo generado por el compilador y las cadenas comunes de bibliotecas.

### Optimización del rendimiento

YARA evalúa las condiciones con evaluación en cortocircuito (*short-circuit*). Coloque primero las condiciones más discriminativas y económicas de evaluar. Use límites de `filesize` para descartar rápidamente archivos irrelevantes. Minimice el uso de expresiones regulares en favor de patrones hexadecimales. Use reglas `private` como bloques de construcción para lógica de detección compleja sin generar coincidencias independientes.

## Flujo de trabajo

### Paso 1: Analizar la muestra en busca de patrones únicos

```python
#!/usr/bin/env python3
"""Extract candidate strings and byte patterns for YARA rule creation."""
import pefile
import re
import sys
from collections import Counter


def extract_strings(filepath, min_length=6):
    """Extract ASCII and wide strings from binary."""
    with open(filepath, 'rb') as f:
        data = f.read()

    # ASCII strings
    ascii_strings = re.findall(
        rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}', data
    )

    # Wide (UTF-16LE) strings
    wide_strings = re.findall(
        rb'(?:[\x20-\x7e]\x00){' + str(min_length).encode() + rb',}', data
    )

    return {
        'ascii': [s.decode('ascii') for s in ascii_strings],
        'wide': [s.decode('utf-16-le') for s in wide_strings],
    }


def analyze_pe_imports(filepath):
    """Extract import table for API-based detection."""
    try:
        pe = pefile.PE(filepath)
    except pefile.PEFormatError:
        return []

    imports = []
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode('utf-8', errors='replace')
            for imp in entry.imports:
                if imp.name:
                    func_name = imp.name.decode('utf-8', errors='replace')
                    imports.append(f"{dll_name}!{func_name}")
    return imports


def find_unique_byte_patterns(filepath, pattern_length=16):
    """Find unique byte sequences suitable for YARA hex patterns."""
    with open(filepath, 'rb') as f:
        data = f.read()

    try:
        pe = pefile.PE(filepath)
        # Focus on code section
        for section in pe.sections:
            if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                code_start = section.PointerToRawData
                code_end = code_start + section.SizeOfRawData
                code_data = data[code_start:code_end]
                break
        else:
            code_data = data
    except Exception:
        code_data = data

    # Find byte patterns that appear exactly once
    patterns = []
    for i in range(0, len(code_data) - pattern_length, 4):
        pattern = code_data[i:i+pattern_length]
        if pattern.count(b'\x00') < pattern_length // 3:  # Skip null-heavy
            hex_pattern = ' '.join(f'{b:02X}' for b in pattern)
            patterns.append(hex_pattern)

    # Count frequency and return unique ones
    freq = Counter(patterns)
    unique = [p for p, count in freq.items() if count == 1]

    return unique[:20]  # Top 20 candidates


def suggest_rule_strings(filepath):
    """Suggest strings and patterns for YARA rule."""
    print(f"[+] Analyzing: {filepath}")

    # Extract strings
    strings = extract_strings(filepath)

    # Filter for suspicious/unique strings
    suspicious_keywords = [
        'http', 'https', 'cmd', 'powershell', 'mutex', 'pipe',
        'password', 'credential', 'inject', 'hook', 'debug',
        'sandbox', 'virtual', 'vmware', 'vbox',
    ]

    print("\n[+] Suspicious ASCII strings:")
    for s in strings['ascii']:
        if any(kw in s.lower() for kw in suspicious_keywords):
            print(f"  $ = \"{s}\" ascii")

    print("\n[+] Suspicious wide strings:")
    for s in strings['wide']:
        if any(kw in s.lower() for kw in suspicious_keywords):
            print(f"  $ = \"{s}\" wide")

    # Import analysis
    imports = analyze_pe_imports(filepath)
    suspicious_apis = [
        'VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory',
        'CreateRemoteThread', 'NtUnmapViewOfSection', 'RtlMoveMemory',
        'OpenProcess', 'CreateToolhelp32Snapshot',
        'InternetOpenA', 'HttpSendRequestA',
        'CryptEncrypt', 'CryptDecrypt',
    ]

    print("\n[+] Suspicious imports:")
    for imp in imports:
        func = imp.split('!')[-1]
        if func in suspicious_apis:
            print(f"  {imp}")

    # Byte patterns
    print("\n[+] Candidate hex patterns:")
    patterns = find_unique_byte_patterns(filepath)
    for p in patterns[:5]:
        print(f"  $hex = {{ {p} }}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <sample_path>")
        sys.exit(1)
    suggest_rule_strings(sys.argv[1])
```

### Paso 2: Escribir y probar reglas YARA

```python
import yara
import os

def create_yara_rule(rule_name, meta, strings, condition):
    """Generate a YARA rule from components."""
    meta_str = "\n".join(f'        {k} = "{v}"' for k, v in meta.items())
    strings_str = "\n".join(f"        {s}" for s in strings)

    rule = f"""rule {rule_name} {{
    meta:
{meta_str}

    strings:
{strings_str}

    condition:
        {condition}
}}"""
    return rule


def test_yara_rule(rule_text, test_dir):
    """Compile and test YARA rule against sample directory."""
    try:
        rules = yara.compile(source=rule_text)
    except yara.SyntaxError as e:
        print(f"[-] YARA syntax error: {e}")
        return None

    results = {"matches": [], "no_match": []}

    for filename in os.listdir(test_dir):
        filepath = os.path.join(test_dir, filename)
        if not os.path.isfile(filepath):
            continue

        matches = rules.match(filepath)
        if matches:
            results["matches"].append({
                "file": filename,
                "rules": [m.rule for m in matches],
            })
        else:
            results["no_match"].append(filename)

    print(f"[+] Matches: {len(results['matches'])}")
    print(f"[-] No match: {len(results['no_match'])}")
    return results


# Example: Create a rule for a hypothetical malware family
example_rule = create_yara_rule(
    rule_name="MalwareFamily_Variant_A",
    meta={
        "description": "Detects MalwareFamily Variant A",
        "author": "Malware Analysis Team",
        "date": "2025-01-01",
        "hash": "abc123...",
        "tlp": "WHITE",
    },
    strings=[
        '$mutex = "Global\\\\UniqueM4lwareMutex" ascii wide',
        '$c2_pattern = /https?:\\/\\/[a-z]{5,10}\\.(xyz|top|buzz)\\/gate\\.php/',
        '$api1 = "VirtualAllocEx" ascii',
        '$api2 = "WriteProcessMemory" ascii',
        '$api3 = "CreateRemoteThread" ascii',
        '$hex_decrypt = { 8B 45 ?? 33 C1 89 45 ?? 83 C1 04 }',
        '$pdb = "C:\\\\Users\\\\" ascii',
    ],
    condition=(
        'uint16(0) == 0x5A4D and filesize < 2MB and '
        '($mutex or $c2_pattern) and '
        '2 of ($api*) and '
        '$hex_decrypt'
    ),
)

print(example_rule)
```

### Paso 3: Pruebas de rendimiento y optimización

```python
import time

def benchmark_rule(rule_text, scan_directory, iterations=3):
    """Benchmark YARA rule scan performance."""
    rules = yara.compile(source=rule_text)

    files = []
    for root, _, filenames in os.walk(scan_directory):
        for f in filenames:
            files.append(os.path.join(root, f))

    print(f"[+] Benchmarking against {len(files)} files "
          f"({iterations} iterations)")

    times = []
    for i in range(iterations):
        start = time.perf_counter()
        matches = 0
        for filepath in files:
            try:
                result = rules.match(filepath)
                if result:
                    matches += 1
            except Exception:
                pass
        elapsed = time.perf_counter() - start
        times.append(elapsed)
        print(f"  Iteration {i+1}: {elapsed:.3f}s ({matches} matches)")

    avg_time = sum(times) / len(times)
    files_per_sec = len(files) / avg_time
    print(f"\n[+] Average: {avg_time:.3f}s ({files_per_sec:.0f} files/sec)")
    return avg_time
```

## Criterios de validación

- Las reglas YARA compilan sin errores de sintaxis
- Las reglas detectan las muestras de la familia de malware objetivo sin falsos negativos
- Tasa de falsos positivos inferior al 0,1 % al escanear un corpus de archivos limpios
- El rendimiento de las reglas permite escanear más de 1.000 archivos por segundo
- Las reglas sobreviven a modificaciones menores del malware (recompilación, cambios de cadenas)
- Los metadatos incluyen hash, autor, fecha, descripción y marcado TLP

## Referencias

- [Documentación oficial de YARA](https://virustotal.github.io/yara/)
- [Reescritura de YARA-X en Rust](https://github.com/VirusTotal/yara-x)
- [Repositorio comunitario Yara-Rules](https://github.com/Yara-Rules/rules)
- [ReversingLabs - Escritura de reglas YARA detalladas](https://www.reversinglabs.com/blog/writing-detailed-yara-rules-for-malware-detection)
- [Análisis profundo de creación de reglas YARA](https://cyberthreatintelligencenetwork.com/index.php/2024/09/11/yara-rule-crafting-a-deep-dive-into-signature-based-threat-hunting-strategies/)