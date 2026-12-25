---
name: emulacion-de-amenazas-con-atomic-red-team
description: 'Ejecuta pruebas de Atomic Red Team para la validación de técnicas MITRE ATT&CK
  utilizando el framework de Python atomic-operator. Carga definiciones de pruebas desde atomics
  en YAML, ejecuta simulaciones de ataque y valida la cobertura de detección. Úsese al probar reglas
  de detección SIEM, validar la cobertura EDR o realizar ejercicios de Purple Team.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- emulacion-amenazas
- atomic-red-team
- mitre-attack
- emulacion-adversarios
- atomic-operator
- purple-team
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
- T1685.002
---

# Realización de emulación de amenazas con Atomic Red Team


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren emulación de amenazas con Atomic Red Team
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de inteligencia de amenazas
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Utilice `atomic-operator` para ejecutar pruebas de Atomic Red Team y validar la cobertura de detección
frente a técnicas MITRE ATT&CK.

```python
from atomic_operator import AtomicOperator

operator = AtomicOperator()
# Run a specific technique test
operator.run(
    technique="T1059.001",  # PowerShell execution
    atomics_path="./atomic-red-team/atomics",
)
```

Flujo de trabajo clave:
1. Clonar el repositorio `atomic-red-team` para obtener las definiciones de pruebas
2. Seleccionar técnicas ATT&CK que coincidan con sus reglas de detección
3. Ejecutar pruebas atómicas utilizando `atomic-operator`
4. Verificar en SIEM/EDR las alertas correspondientes
5. Documentar brechas de detección y actualizar reglas

## Ejemplos

```python
# Parse atomic test YAML definitions
import yaml
with open("atomics/T1059.001/T1059.001.yaml") as f:
    tests = yaml.safe_load(f)
for test in tests.get("atomic_tests", []):
    print(f"Test: {test['name']}")
    print(f"  Platforms: {test.get('supported_platforms', [])}")
```
