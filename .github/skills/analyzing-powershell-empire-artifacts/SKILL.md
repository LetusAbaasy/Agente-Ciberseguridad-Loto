---
name: analizando-artefactos-de-powershell-empire
description: Detectar artefactos del framework post-exploitación PowerShell Empire en los registros de Windows Script Block Logging (evento ID 4104) y Module Logging (evento ID 4103), incluido la cadena predeterminada de lanzador, payloads codificados en Base64 con WebClient/deBase64String, invocaciones conocidas de módulos (Invoke-Mimikatz, Invoke-Kerberoast), y patrones de URLs de staging. Úsalo cuando se realice hunting o confirmación de actividad C2 de Empire en registros de eventos de Windows.
domain: cybersecurity
subdomain: threat-hunting
tags:
- PowerShell-Empire
- threat-hunting
- Script-Block-Logging
- base64
- stager
- C2
- MITRE-ATT&CK
- T1059.001
- forensics
d3fend_techniques:
- Executable Denylisting
- ejecución Isolation
- archivo Metadata Consistency validación
- Content Format Conversion
- archivo Content Análisis
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1059.001
- T1071.001
- T1003.001
- T1558.003
- T1027.010
---
# Análisis de Artefactos de PowerShell Empire

## Descripción general

PowerShell Empire es un framework post-exploitación compuesto por listeners, stagers y agents. Sus artefactos dejan huellas detectables en los registros de eventos de Windows, particularmente en el registro de Script Block Logging (evento ID 4104) y Module Logging (evento ID 4103). Esta habilidad analiza los registros de eventos para la cadena predeterminada de lanzador de Empire (`powershell -noP -sta -w 1 -enc`), payloads codificados en Base64 que contienen `System.Net.WebClient` y `FromBase64String`, invocaciones conocidas de módulos (Invoke-Mimikatz, Invoke-Kerberoast, Invoke-TokenManipulation) y patrones de URLs de staging.

## Cuándo usarlo

- Cuando se investigue incidentes de seguridad que requieran el análisis de artefactos de PowerShell Empire
- Cuando se construyan reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se valide la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Python 3.9+ con acceso a registros de eventos de Windows o archivos EVTX exportados
- Script Block Logging (evento ID 4104) habilitado mediante Group Policy
- Module Logging (evento ID 4103) habilitado para cobertura completa

## Patrones clave de detección

1. **Lanzador predeterminado** — `powershell -noP -sta -w 1 -enc` seguido por un blob codificado en Base64
2. **Indicadores de stager** — `System.Net.WebClient`, `DownloadData`, `DownloadString`, `FromBase64String`
3. **Firmas de módulos** — Invoke-Mimikatz, Invoke-Kerberoast, Invoke-TokenManipulation, Invoke-PSInject, Invoke-DCOM
4. **Cadenas de agentes** — agentes predeterminados de Empire en la configuración del listener HTTP
5. **URLs de staging** — `/login/process.php`, `/admin/get.php` y patrones URI predeterminados similares

## Salida

Informe JSON con IOCs coincidentes, payloads codificados en Base64 descodificados, cronología de eventos sospechosos, mapeo de técnicas MITRE ATT&CK y puntuaciones de severidad.