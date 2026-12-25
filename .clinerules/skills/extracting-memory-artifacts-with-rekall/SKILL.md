---
name: extracting-memory-artifacts-with-rekall
description: 'Utiliza el framework forense de memoria Rekall para analizar volcados de memoria en busca de process hollowing, código inyectado mediante anomalías VAD, procesos ocultos y detección de rootkits. Aplica plugins como pslist, psscan, vadinfo, malfind y dlllist para extraer artefactos forenses de imágenes de memoria de Windows. Usar durante el análisis de memoria en respuesta a incidentes.'
domain: cybersecurity
subdomain: security-operations
tags:
- memory-forensics
- rekall
- process-hollowing
- code-injection
- vad-analysis
- incident-response
- security-operations
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1055
- T1005
---

# Extracción de Artefactos de Memoria con Rekall


## Cuándo Usar

- Al realizar pruebas de seguridad autorizadas que involucren la extracción de artefactos de memoria con Rekall
- Al analizar muestras de malware o artefactos de ataque en un entorno controlado
- Al realizar ejercicios de red team o pruebas de penetración
- Al construir capacidades de detección basadas en la comprensión de técnicas ofensivas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Utilizar Rekall para analizar volcados de memoria en busca de señales de compromiso, incluyendo inyección de procesos, procesos ocultos y conexiones de red sospechosas.

```python
from rekall import session
from rekall import plugins

# Create a Rekall session with a memory image
s = session.Session(
    filename="/path/to/memory.raw",
    autodetect=["rsds"],
    profile_path=["https://github.com/google/rekall-profiles/raw/master"]
)

# List processes
for proc in s.plugins.pslist():
    print(proc)

# Detect injected code
for result in s.plugins.malfind():
    print(result)
```

Pasos clave de análisis:
1. Cargar la imagen de memoria y detectar automáticamente el perfil
2. Ejecutar `pslist` y `psscan` para encontrar procesos ocultos
3. Usar `malfind` para detectar código inyectado o *hollowed* en los VADs de procesos
4. Examinar conexiones de red con `netscan`
5. Extraer DLLs y controladores sospechosos con `dlllist`/`modules`

## Ejemplos

```python
from rekall import session
s = session.Session(filename="memory.raw")
# Compare pslist vs psscan for hidden processes
pslist_pids = set(p.pid for p in s.plugins.pslist())
psscan_pids = set(p.pid for p in s.plugins.psscan())
hidden = psscan_pids - pslist_pids
print(f"Hidden PIDs: {hidden}")
```
