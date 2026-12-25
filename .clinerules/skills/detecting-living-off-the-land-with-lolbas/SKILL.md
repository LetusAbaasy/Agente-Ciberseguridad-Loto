---
name: detección-de-living-off-the-land-con-lolbas
description: Detecta el abuso de Living Off the Land Binaries (LOLBins/LOLBAS), incluyendo
  certutil, regsvr32, mshta y rundll32 mediante telemetría de procesos, reglas Sigma y
  análisis de procesos padre-hijo con datos de endpoint de Sysmon. Úsalo al cazar adversarios
  que abusan de binarios integrados de Windows para descargar, ejecutar o redirigir código
  malicioso mientras evaden la detección tradicional basada en ejecutables.
domain: ciberseguridad
subdomain: detección-de-amenazas
tags:
- lolbas
- lolbins
- reglas-sigma
- monitoreo-de-procesos
- sysmon
- detección-en-endpoints
- caza-de-amenazas
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Content Format Conversion
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-06
- ID.RA-05
mitre_attack:
- T1078
- T1190
- T1059
---

# Detección de Living Off the Land con LOLBAS

## Visión General

Living Off the Land Binaries, Scripts, and Libraries (LOLBAS) son utilidades legítimas del sistema de las que abusan los atacantes para ejecutar acciones maliciosas mientras evaden la detección. Esta habilidad cubre la detección del abuso de `certutil.exe`, `regsvr32.exe`, `mshta.exe`, `rundll32.exe`, `msbuild.exe` y otros LOLBins utilizando telemetría de procesos de Sysmon y registros de eventos de Windows, combinada con detección basada en reglas Sigma.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar living off the land con LOLBAS
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Sysmon o Registro de Eventos de Seguridad de Windows (Event ID 4688) con registro de línea de comandos habilitado
- Herramienta de conversión de reglas Sigma (`sigmac` o `sigma-cli`)
- Plataforma SIEM (Splunk, Elastic o similar) para ingestión de registros
- Python 3.8+ con la biblioteca `pySigma`
- Base de datos de referencia del proyecto LOLBAS

## Pasos

1. **Establecer Lista de Vigilancia de LOLBins** — Construye una lista priorizada de binarios monitoreados (`certutil`, `mshta`, `regsvr32`, `rundll32`, `msbuild`, `installutil`, `cmstp`, `wmic`, `bitsadmin`)
2. **Recopilar Telemetría de Procesos** — Ingiere el Event ID 1 de Sysmon (Process Create) y eventos 4688 de Windows con captura completa de línea de comandos
3. **Construir Reglas de Detección Sigma** — Crea reglas Sigma que coincidan con argumentos sospechosos de línea de comandos, actividad de red y anomalías padre-hijo para cada LOLBin
4. **Analizar Relaciones Padre-Hijo** — Marca procesos padre inesperados que generen LOLBins (por ejemplo, Excel iniciando `certutil`, Word iniciando `mshta`)
5. **Puntuar y Priorizar Alertas** — Aplica puntuación de riesgo basada en anomalías de argumentos, proceso padre, ruta de ejecución e indicadores de red
6. **Generar Informe de Detección** — Produce un informe estructurado de todas las detecciones de abuso de LOLBins con mapeo a MITRE ATT&CK

## Salida Esperada

- Informe JSON que liste los eventos detectados de abuso de LOLBins con puntuaciones de severidad
- Mapeo de técnicas MITRE ATT&CK para cada detección (T1218, T1105, T1140, T1127)
- Análisis de anomalías de procesos padre-hijo
- Detalles de coincidencia de reglas Sigma con datos de eventos sin procesar
