---
name: analizando-registros-de-script-block-powershell
description: Analiza registros de Windows PowerShell Script Block (evento ID 4104) de archivos EVTX para detectar comandos obfuscatados, payloads codificados y técnicas Living-off-the-Land. Utiliza python-evtx para extraer y reconstruir scripts multi-block, aplica análisis de entropía y coincidencia de patrones para comandos Base64 codificados, abuso de Invoke-Expression, cradles de descarga y intentos de evadir AMSI.
domain: cybersecurity
subdomain: security-operations
tags:
- powershell
- script-block-logging
- event-id-4104
- obfuscation-detection
- windows-forensics
- endpoint-security
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1059.001
- T1027.010
- T1140
- T1105
---
# Análisis de Registro de Script Block PowerShell


## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren análisis de registro de script block PowerShell
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Instrucciones

1. Instala las dependencias: `pip install python-evtx lxml`
2. Recopila registros operativos de PowerShell: `Microsoft-Windows-PowerShell%4Operational.evtx`
3. Parsea entradas del evento ID 4104 mediante python-evtx para extraer ScriptBlockText, ScriptBlockId y MessageNumber/MessageTotal con el fin de reconstruir scripts multi-part.
4. Aplica heurísticas de detección:
   - Comandos codificados en Base64 (`-EncodedCommand`, `FromBase64String`)
   - Cradles de descarga (`DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `Net.WebClient`)
   - Patrones de evasión de AMSI (`AmsiUtils`, `amsiInitFailed`)
   - Indicadores de obfuscación (alta entropía, inserción de tick-mark, concatenación de cadenas)
5. Genera un informe con scripts reconstruidos, puntuaciones de riesgo y mapeo a MITRE ATT&CK.

```bash
python scripts/agent.py --evtx-file /path/to/PowerShell-Operational.evtx --output ps_analysis.json
```

## Ejemplos

### Detectar ejecución de comando codificado
```python
import base64
if "-encodedcommand" in script_text.lower():
    encoded = script_text.split()[-1]
    decoded = base64.b64decode(encoded).decode("utf-16-le")
```

### Reconstruir Script Multi-Block
Scripts divididos en múltiples eventos 4104 comparten un `ScriptBlockId`. Concatena los bloques ordenados por `MessageNumber` para recuperar el script completo.