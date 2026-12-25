---
name: hunting-for-anomalous-powershell-execution
description: 'Busca actividad maliciosa de PowerShell analizando el registro de bloques de script (Evento 4104), el registro de módulos (Evento 4103) y eventos de creación de procesos. El analista procesa archivos EVTX de registros de eventos de Windows para detectar comandos ofuscados, intentos de omisión de AMSI, cargas útiles codificadas, palabras clave de volcado de credenciales y download cradles sospechosos. Se activa para solicitudes de threat hunting en PowerShell, análisis de bloques de script, detección de comandos codificados o identificación de omisión de AMSI.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- powershell
- script-block-logging
- event-4104
- amsi
- threat-hunting
- evtx
- obfuscation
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
- T1003
---
# Búsqueda de Ejecución Anómala de PowerShell

## Descripción General

El registro de bloques de script de PowerShell (Event ID 4104) almacena el texto completo desofuscado del script ejecutado en un endpoint Windows, lo que lo convierte en la fuente de datos principal para buscar PowerShell malicioso. Combinado con el registro de módulos (4103) y eventos de creación de procesos, los analistas pueden detectar comandos codificados, patrones de omisión de AMSI, *download cradles*, herramientas de robo de credenciales y técnicas de ataque sin archivos (*fileless*) incluso cuando el atacante utiliza capas de ofuscación.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran búsqueda de ejecución anómala de PowerShell
- Al construir reglas de detección o consultas de threat hunting para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Exportaciones de registros de eventos de Windows (`.evtx`) de `Microsoft-Windows-PowerShell/Operational`
- Python 3.8+ con las bibliotecas `python-evtx` y `lxml`
- Registro de bloques de script (*Script Block Logging*) habilitado mediante Directiva de Grupo
- Comprensión de las técnicas comunes de ataque en PowerShell

## Pasos

1. Analizar archivos EVTX extrayendo el texto del bloque de script del Evento 4104 y sus metadatos
2. Reensamblar bloques de script multiparte mediante correlación de `ScriptBlock ID`
3. Escanear el texto del script en busca de indicadores de omisión de AMSI y patrones de ofuscación
4. Detectar ejecución de comandos codificados y cargas útiles en base64
5. Identificar *download cradles*, volcado de credenciales y comandos de movimiento lateral
6. Puntuar y priorizar hallazgos según la severidad de la amenaza

## Salida Esperada

```json
{
  "total_events": 1247,
  "suspicious_events": 23,
  "amsi_bypass_attempts": 2,
  "encoded_commands": 8,
  "download_cradles": 5,
  "credential_access": 3
}
```
