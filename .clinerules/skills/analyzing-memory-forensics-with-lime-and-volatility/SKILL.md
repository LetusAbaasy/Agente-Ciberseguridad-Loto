---
name: analyzing-memory-forensics-with-lime-and-volatility
description: 'Realiza la adquisición de memoria Linux mediante el módulo kernel LiME (Linux Memory Extraeor)
  y su análisis con el framework Volatility 3. Extrae listas de procesos,
  conexiones de red, historial de bash, módulos del kernel cargados, y código inyectado
  de imágenes de memoria Linux. Úsalo cuando se realice respuesta a incidentes en sistemas Linux comprometidos.

  '
domain: cybersecurity
subdomain: security-operations
tags:
- memory-forensics
- linux-forensics
- lime
- volatility
- incident-response
- kernel-modules
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1055
- T1003.001
- T1620
- T1564.001
---
# Análisis forense de memoria con LiME y Volatility


## Cuándo usarlo

- Cuando se investiguen incidentes de seguridad que requieran análisis forense de memoria con LiME y Volatility
- Cuando se estén construyendo reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se esté validando la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de testing

## Instructions

Adquiere la memoria Linux mediante el módulo kernel LiME, luego analiza con Volatility 3
para extraer artefactos forenses de la imagen de memoria.

```bash
# LiME acquisition
insmod lime-$(uname -r).ko "path=/evidence/memory.lime format=lime"

# Volatility 3 analysis
vol3 -f /evidence/memory.lime linux.pslist
vol3 -f /evidence/memory.lime linux.bash
vol3 -f /evidence/memory.lime linux.sockstat
```

```python
import volatility3
from volatility3.framework import contexts, automagic
from volatility3.plugins.linux import pslist, bash, sockstat

# Programmatic Volatility 3 usage
context = contexts.Context()
automagics = automagic.available(context)
```

Pasos clave de análisis:
1. Adquiere memoria con LiME (format=lime o format=raw)
2. Lista procesos con linux.pslist, compáralo con linux.psscan
3. Extrae historial de comandos bash con linux.bash
4. Lista conexiones de red con linux.sockstat
5. Verifica módulos del kernel cargados con linux.lsmod para detectar rootkits

## Ejemplos

```bash
# Full forensic workflow
vol3 -f memory.lime linux.pslist | grep -v "\[kthread\]"
vol3 -f memory.lime linux.bash
vol3 -f memory.lime linux.malfind
vol3 -f memory.lime linux.lsmod
```