---
name: despliegue-de-archivos-senuelo-para-deteccion-de-ransomware
description: 'Despliega archivos canario (honeytokens) en sistemas de archivos para detectar actividad de cifrado de ransomware en tiempo real. Utiliza documentos señuelo colocados estratégicamente y monitoreados mediante monitoreo de integridad de archivos o watchdogs a nivel de SO para activar alertas cuando el ransomware los modifica o cifra. Se activa para solicitudes que involucren despliegue de canarios contra ransomware, configuración de archivos miel, detección de ransomware basada en engaño o monitoreo de integridad de archivos para cifrado.

  '
domain: ciberseguridad
subdomain: defensa-contra-ransomware
tags:
- ransomware
- deteccion
- archivos-canario
- honeytokens
- engano
- integridad-de-archivos
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1486
- T1083
- T1490
- T1485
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

# Despliegue de Archivos Señuelo para Detección de Ransomware

## Cuándo Usar

- Al configurar detección de alerta temprana para ransomware en servidores de archivos o endpoints
- Al complementar EDR/AV con una capa de detección basada en engaño que atrape variantes desconocidas de ransomware
- Al crear alertas de ransomware de alta fidelidad con tasas muy bajas de falsos positivos (los usuarios legítimos no tienen motivo para tocar archivos señuelo)
- Al probar procedimientos de respuesta ante ransomware validando que las modificaciones de archivos canario activen el pipeline de alertas esperado
- Al proteger recursos compartidos de archivos de alto valor (finanzas, RR. HH., legal) con archivos trampa que indiquen actividad de cifrado no autorizada

**No usar** archivos señuelo como única defensa contra el ransomware. Son un mecanismo de detección, no de prevención, y deben complementar copias de seguridad, EDR y controles de acceso.

## Prerrequisitos

- Python 3.8+ con biblioteca `watchdog` para monitoreo de sistema de archivos multiplataforma
- Acceso administrativo a recursos compartidos de archivos o endpoints objetivo para la colocación de canarios
- Herramienta de monitoreo de integridad de archivos (FIM) o integración SIEM para enrutamiento de alertas
- Comprensión de la estructura de directorios objetivo para colocar canarios en ubicaciones de alto valor
- Windows: diario de cambios NTFS o acceso a la API ReadDirectoryChangesW
- Linux: soporte de inotify en el kernel (estándar en kernels modernos)

## Flujo de Trabajo

### Paso 1: Diseñar la Estrategia de Archivos Canario

Planifica la ubicación de los archivos para una máxima cobertura de detección:

```
Canary File Placement Strategy:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Naming Convention:
  - Use names that sort FIRST and LAST alphabetically in each directory
  - Ransomware typically enumerates directories A-Z or Z-A
  - Examples: _AAAA_budget_2024.docx, ~zzzz_report_final.xlsx

Placement Locations:
  - Root of every file share (\\server\share\_AAAA_canary.docx)
  - Desktop, Documents, Downloads on each endpoint
  - Department-specific shares (Finance, HR, Legal)
  - Backup staging directories
  - Home directories of high-privilege accounts

File Types:
  - .docx, .xlsx, .pdf (most targeted by ransomware)
  - .sql, .bak (database files, high value)
  - Mix of file types to detect ransomware that targets specific extensions
```

### Paso 2: Generar Archivos Canario Realistas

Crea archivos señuelo con contenido y metadatos realistas:

```python
import os
import time

def create_canary_docx(filepath, content="Q4 Financial Summary - Confidential"):
    """Create a realistic .docx canary file using python-docx."""
    from docx import Document
    doc = Document()
    doc.add_heading("Financial Report - CONFIDENTIAL", level=1)
    doc.add_paragraph(content)
    doc.add_paragraph(f"Generated: {time.strftime('%Y-%m-%d')}")
    doc.save(filepath)

def create_canary_txt(filepath):
    """Create a simple text canary with known content for hash verification."""
    content = "CANARY_TOKEN_DO_NOT_MODIFY\n"
    content += f"Created: {time.strftime('%Y-%m-%dT%H:%M:%S')}\n"
    content += "This file is monitored for unauthorized changes.\n"
    with open(filepath, "w") as f:
        f.write(content)
```

### Paso 3: Desplegar Observador del Sistema de Archivos

Monitorea los archivos canario ante cualquier modificación, renombrado o eliminación:

```python
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class CanaryHandler(FileSystemEventHandler):
    def __init__(self, canary_paths, alert_callback):
        self.canary_paths = set(canary_paths)
        self.alert_callback = alert_callback

    def on_modified(self, event):
        if event.src_path in self.canary_paths:
            self.alert_callback("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if event.src_path in self.canary_paths:
            self.alert_callback("DELETED", event.src_path)

    def on_moved(self, event):
        if event.src_path in self.canary_paths:
            self.alert_callback("RENAMED", event.src_path)
```

### Paso 4: Configurar Alertas y Respuesta

Define respuestas automatizadas cuando se activen los archivos canario:

```
Alert Response Matrix:
━━━━━━━━━━━━━━━━━━━━━
Event: Canary MODIFIED
  → Severity: CRITICAL
  → Action: Alert SOC, identify modifying process (PID), isolate endpoint

Event: Canary DELETED
  → Severity: HIGH
  → Action: Alert SOC, check for ransomware note in same directory

Event: Canary RENAMED (new extension added)
  → Severity: CRITICAL
  → Action: Alert SOC, check extension against known ransomware extensions
  → Automated: Kill modifying process, disable network interface

Event: Multiple canaries triggered within 60 seconds
  → Severity: EMERGENCY
  → Action: Network-wide isolation, activate incident response plan
```

### Paso 5: Validar Cobertura de Detección

Prueba que los archivos canario detecten el comportamiento real de ransomware:

```bash
# Simulate ransomware encryption (safe test - modifies canary content)
echo "ENCRYPTED_BY_TEST" > /path/to/canary/_AAAA_budget.docx

# Simulate ransomware rename (adds extension)
mv /path/to/canary/report.xlsx /path/to/canary/report.xlsx.locked

# Verify alerts were generated in SIEM/alerting system
```

## Verificación

- Confirma que todos los archivos canario estén presentes y sin modificar usando líneas base de hash almacenadas
- Verifica que modificar cualquier archivo canario genere una alerta dentro del plazo esperado (menos de 30 segundos)
- Prueba que el enrutamiento de alertas al SOC/SIEM funcione mediante una modificación controlada
- Valida que las acciones de respuesta automatizada (finalización de proceso, aislamiento de red) se ejecuten correctamente
- Comprueba que los archivos canario sobrevivan a las operaciones normales de copia de seguridad y restauración
- Asegúrate de que los usuarios y procesos legítimos estén excluidos de alertas de falsos positivos (agentes de respaldo, escaneos AV)

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Archivo Canario** | Archivo señuelo colocado en un directorio que se monitorea ante cualquier acceso o modificación, sirviendo como cable trampa para actividad no autorizada |
| **Honeytoken** | Categoría más amplia de artefactos de engaño (archivos, credenciales, registros de bases de datos) diseñados para alertar al accederse |
| **Monitoreo de Integridad de Archivos** | Monitoreo continuo de atributos de archivo (hash, tamaño, permisos, marcas de tiempo) para detectar cambios no autorizados |
| **ReadDirectoryChangesW** | API de Windows para monitorear cambios del sistema de archivos en un directorio; utilizada por la biblioteca watchdog en Windows |
| **inotify** | Subsistema del kernel de Linux para monitorear eventos del sistema de archivos; proporciona notificación casi instantánea de cambios |

## Herramientas y Sistemas

- **watchdog (Python)**: Biblioteca multiplataforma de monitoreo de eventos del sistema de archivos compatible con Windows, Linux y macOS
- **Canarytokens (Thinkst)**: Servicio gratuito hospedado para generar varios tipos de tokens canario, incluidos archivos, URLs y tokens DNS
- **OSSEC/Wazuh**: HIDS de código abierto con capacidades integradas de monitoreo de integridad de archivos y alertas
- **Elastic Endpoint**: Usa archivos canario internamente para protección contra ransomware y captura de claves
- **Sysmon**: Monitor del sistema Windows que registra eventos de creación de archivos (Event ID 11) para monitoreo de archivos canario
