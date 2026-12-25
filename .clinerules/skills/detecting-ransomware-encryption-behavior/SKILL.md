---
name: deteccion-de-comportamiento-de-cifrado-de-ransomware
description: 'Detecta actividad de cifrado de ransomware en tiempo real mediante
  análisis de entropía, monitoreo de E/S del sistema de archivos (Sysmon, watchdog,
  psutil) y puntuación de comportamiento para identificar modificaciones masivas de
  archivos, picos anormales de entropía en los datos escritos y comportamiento sospechoso
  de procesos característico de rutinas de cifrado. Úsalo al construir detección de
  ransomware en tiempo real, ajustar umbrales de entropía o investigar sospechas de
  cifrado activo en un endpoint.

  '
domain: ciberseguridad
subdomain: defensa-contra-ransomware
tags:
- ransomware
- deteccion
- entropia
- analisis-de-comportamiento
- monitoreo-de-archivos
- heuristicas
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1486
- T1490
mitre_f3:
  tactics:
  - monetization
  - positioning
  - stealth
  techniques:
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1017.001
    name: 'Conversion to Physical Monetary Instruments: Cash'
    tactic: monetization
    source: f3
  - id: T1219
    name: Remote Access Tools
    tactic: positioning
    source: attack
  - id: T1070
    name: Indicator Removal
    tactic: stealth
    source: attack
---

# Detección de comportamiento de cifrado de ransomware

## Cuándo usar

- Al construir o ajustar una capa de detección basada en comportamiento para ransomware que capture variantes desconocidas o de día cero
- Al monitorear servidores de archivos y endpoints en busca de actividad de cifrado masivo que evada la detección basada en firmas
- Al implementar detección basada en entropía para identificar cuándo los archivos se reemplazan con contenido cifrado (de alta entropía)
- Al analizar patrones de comportamiento de procesos sospechosos: aperturas, escrituras, renombrados y eliminaciones secuenciales rápidas de archivos
- Al validar reglas de detección EDR frente a patrones reales de cifrado de ransomware durante ejercicios de equipo rojo (red team)

**No usar** el análisis de entropía únicamente como señal de detección. Los archivos comprimidos (ZIP, JPEG, MP4) tienen naturalmente alta entropía y provocarán falsos positivos. Combine siempre la entropía con señales de comportamiento como la tasa de E/S y los patrones de cambio de nombre de archivos.

## Prerrequisitos

- Python 3.8+ con las bibliotecas `watchdog` y `psutil`
- Acceso administrativo para el monitoreo de procesos y captura de eventos del sistema de archivos
- Comprensión de la entropía de Shannon y su aplicación al análisis del contenido de archivos
- Windows: Sysmon instalado para el registro detallado de eventos de procesos y del sistema de archivos
- Linux: auditd configurado para monitoreo de acceso a archivos, o observadores basados en inotify
- Valores base de entropía para tipos de archivo comunes en el entorno monitoreado

## Flujo de trabajo

### Paso 1: Establecer líneas base de entropía

Calcular los rangos normales de entropía para los archivos en el entorno:

```
Entropy Baselines by File Type:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
File Type       Normal Entropy    Encrypted Entropy
.docx           3.5 - 6.5        7.8 - 8.0
.xlsx           4.0 - 6.8        7.8 - 8.0
.pdf            5.0 - 7.2        7.8 - 8.0
.txt            2.0 - 5.0        7.8 - 8.0
.csv            2.0 - 5.5        7.8 - 8.0
.sql            2.5 - 5.0        7.8 - 8.0
.jpg/.png       7.0 - 7.9        7.9 - 8.0 (hard to distinguish)
.zip/.7z        7.5 - 8.0        7.9 - 8.0 (hard to distinguish)

Key insight: Text-based files show the largest entropy jump when encrypted,
making them the best candidates for entropy-based detection.
```

### Paso 2: Implementar monitoreo de entropía en tiempo real

Monitorear las escrituras de archivos y calcular la entropía del nuevo contenido:

```python
import math
from collections import Counter

def shannon_entropy(data):
    """Calculate Shannon entropy of byte data (0.0 to 8.0 scale)."""
    if not data:
        return 0.0
    freq = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())

def is_encryption_entropy(data, threshold=7.5):
    """Check if data entropy indicates encryption."""
    entropy = shannon_entropy(data)
    return entropy >= threshold, entropy
```

### Paso 3: Monitorear patrones de E/S del sistema de archivos

Rastrear las operaciones de archivos a nivel de proceso en busca de patrones de ransomware:

```
Ransomware I/O Behavior Signatures:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1. Rapid sequential file modification:
   - >20 files modified per minute by single process
   - Read original → Write encrypted → Rename with new extension
   - Pattern: CreateFile → ReadFile → WriteFile → CloseHandle → MoveFile

2. File extension changes:
   - Original: report.docx → Encrypted: report.docx.locked
   - Many extensions changed within short time window

3. Ransom note creation:
   - Same text file (README.txt, DECRYPT.html) created in multiple directories
   - Created immediately after file encryption in each directory

4. Shadow copy deletion:
   - vssadmin.exe delete shadows /all /quiet
   - wmic.exe shadowcopy delete
   - PowerShell: Get-WmiObject Win32_Shadowcopy | Remove-WmiObject

5. Entropy spike pattern:
   - File read: entropy 3.5 (normal document)
   - File write: entropy 7.9 (encrypted content)
   - Delta > 3.0 is strong ransomware indicator
```

### Paso 4: Implementar puntuación de comportamiento

Combinar múltiples señales en una puntuación compuesta de ransomware:

```python
def calculate_ransomware_score(process_metrics):
    """Score process behavior for ransomware likelihood (0-100)."""
    score = 0

    # High file modification rate
    files_per_min = process_metrics.get("files_modified_per_minute", 0)
    if files_per_min > 50:
        score += 30
    elif files_per_min > 20:
        score += 15

    # Entropy increase in written files
    avg_entropy_delta = process_metrics.get("avg_entropy_delta", 0)
    if avg_entropy_delta > 3.0:
        score += 30
    elif avg_entropy_delta > 2.0:
        score += 15

    # File extension changes
    extension_changes = process_metrics.get("extension_changes", 0)
    if extension_changes > 10:
        score += 20
    elif extension_changes > 3:
        score += 10

    # Ransom note creation
    if process_metrics.get("ransom_note_created", False):
        score += 20

    return min(score, 100)
```

### Paso 5: Configurar umbrales de respuesta automatizada

Establecer umbrales de detección y acciones automatizadas de contención:

```
Detection Thresholds:
━━━━━━━━━━━━━━━━━━━━
Score 0-25:   INFORMATIONAL - Log only, no action
Score 25-50:  LOW - Alert SOC for investigation
Score 50-75:  HIGH - Alert SOC, suspend process, snapshot VM
Score 75-100: CRITICAL - Kill process, isolate endpoint, alert IR team

Automated Response Actions:
  - Suspend/kill the encrypting process
  - Disable network adapter to prevent lateral movement
  - Create volume shadow copy snapshot before further damage
  - Capture process memory dump for forensic analysis
  - Send SIEM alert with process details, affected files, and timeline
```

## Verificación

- Probar la detección contra muestras conocidas de ransomware en un entorno sandbox aislado
- Verificar que el monitoreo de entropía identifique correctamente los archivos cifrados frente a los comprimidos
- Confirmar que la puntuación de comportamiento produzca bajas tasas de falsos positivos en cargas de trabajo normales
- Validar que las acciones de respuesta automatizada se ejecuten en un tiempo aceptable (menos de 5 segundos)
- Probar con múltiples familias de ransomware (LockBit, BlackCat, Conti) para verificar la cobertura
- Medir la sobrecarga de monitoreo para asegurarse de que no degrade el rendimiento del endpoint

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Entropía de Shannon** | Medida matemática de la aleatoriedad en los datos (0-8 para bytes); los datos cifrados se aproximan a 8.0, mientras que los archivos de texto suelen estar entre 2 y 5 |
| **Entropía diferencial** | El cambio de entropía entre el contenido original y el modificado de un archivo; un pico indica cifrado |
| **Anomalía de tasa de E/S** | Tasa anormalmente alta de operaciones de lectura/escritura de archivos por un solo proceso, característica del cifrado masivo |
| **Puntuación de comportamiento** | Combinación de múltiples señales débiles (entropía, tasa de E/S, cambio de nombre de archivos) en una puntuación de confianza compuesta |
| **Evasión de entropía** | Técnicas utilizadas por ransomware avanzado para burlar la detección de entropía, como codificación de salida en Base64 o cifrado parcial |

## Herramientas y sistemas

- **Sysmon**: Monitor de sistema de Windows que proporciona eventos detallados del sistema de archivos y procesos para análisis de comportamiento
- **watchdog (Python)**: Biblioteca multiplataforma de monitoreo del sistema de archivos para la detección de cambios en archivos en tiempo real
- **psutil (Python)**: Biblioteca de monitoreo de procesos y sistemas para rastrear estadísticas de E/S por proceso
- **Elastic Endpoint**: Protección comercial de endpoints con detección integrada de comportamiento de ransomware mediante archivos señuelo (canary)
- **Wazuh**: Plataforma de seguridad de código abierto con monitoreo de integridad de archivos y capacidades de respuesta activa