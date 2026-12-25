---
name: realizando-fuzzing-con-aflplusplus
description: 'Realiza fuzzing guiado por cobertura de binarios compilados con AFL++, instrumentando objetivos mediante afl-cc/afl-clang-fast, minimizando corpus con afl-cmin y afl-tmin, ejecutando campañas paralelas con afl-fuzz y clasificando fallos con scripts de CASR o GDB. Úsese para fuzzing de binarios, descubrimiento de fallos y corrupción de memoria, pruebas guiadas por cobertura o ejecución de campañas de fuzzing con AFL++.

  '
domain: cybersecurity
subdomain: application-security
tags:
- fuzzing
- aflplusplus
- guiado-por-cobertura
- clasificacion-de-fallos
- analisis-binario
- pruebas-de-seguridad
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.PS-01
- PR.PS-04
- ID.RA-01
- PR.DS-10
mitre_attack:
- T1078
- T1190
- T1059
- T1005
---
# Realización de fuzzing con AFL++

## Descripción general

AFL++ es una bifurcación mantenida por la comunidad de American Fuzzy Lop (AFL) que proporciona fuzzing guiado por cobertura para binarios compilados. Instrumenta los objetivos en tiempo de compilación o mediante el modo QEMU/Unicorn para fuzzing solo de binarios, luego muta los corpus de entrada para descubrir nuevas rutas de código. AFL++ incluye programación avanzada (MOpt, rare), mutadores personalizados, CMPLOG para resolución de comparaciones de entrada a estado y modo persistente para fuzzing de alto rendimiento.

## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren fuzzing con aflplusplus
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad programadas o actividades de auditoría
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- AFL++ instalado (`apt install afl++` o compilado desde el código fuente)
- Código fuente del binario objetivo (para instrumentación en tiempo de compilación) o modo QEMU para solo binarios
- Corpus inicial de semillas con entradas válidas para el formato del objetivo
- Sistema Linux con `/proc/sys/kernel/core_pattern` configurado

## Pasos

1. Instrumente el binario objetivo con `afl-cc` o `afl-clang-fast`
2. Prepare el directorio del corpus de semillas con entradas válidas mínimas
3. Minimice el corpus con `afl-cmin` para eliminar semillas redundantes
4. Ejecute `afl-fuzz` con las banderas apropiadas (`-i input -o output`)
5. Supervise el progreso del fuzzing mediante `afl-whatsup` y las estadísticas de la interfaz
6. Clasifique los fallos con minimización mediante `afl-tmin` y análisis con CASR/GDB
7. Informe los fallos únicos con pasos para reproducirlos

## Salida esperada

```
+++ Findings +++
  unique crashes: 12
  unique hangs: 3
  last crash: 00:02:15 ago
+++ Coverage +++
  map density: 4.23% / 8.41%
  paths found: 1847
  exec speed: 2145/sec
```
