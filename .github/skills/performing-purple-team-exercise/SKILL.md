---
name: realizacion-de-ejercicio-purple-team
description: 'Realiza ejercicios de purple team coordinando la emulación de adversarios del red team con la validación de detección del blue team utilizando escenarios de ataque mapeados a MITRE ATT&CK, pruebas de detección en tiempo real y remediación colaborativa de brechas. Úsese cuando los equipos SOC necesiten validar capacidades de detección, mejorar las habilidades de los analistas y cerrar brechas de detección mediante colaboración ofensivo-defensiva estructurada.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- purple-team
- red-team
- blue-team
- mitre-attack
- emulacion-de-adversarios
- validacion-de-deteccion
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
---
# Realización de Ejercicio de Purple Team

## Cuándo Usar

Use esta habilidad cuando:
- Los equipos SOC necesiten validar que las reglas de detección realmente se disparen ante las amenazas que buscan identificar
- Las evaluaciones de red team hayan producido hallazgos que requieran traducirse en mejoras de detección
- Nuevas herramientas de detección o migraciones de SIEM requieran validación de la cobertura de detección
- La capacitación de analistas requiera experiencia práctica con técnicas de ataque reales y respuestas en el SIEM
- Estén programados ciclos trimestrales o semestrales de validación de detección

**No usar** para ejercicios de red team no anunciados: los ejercicios de purple team requieren coordinación explícita entre equipos ofensivos y defensivos con colaboración en tiempo real.

## Requisitos Previos

- Capacidad de red team: equipo interno u operador de purple team contratado
- Herramientas de simulación de ataques: Atomic Red Team, MITRE Caldera o marco C2 (autorizado)
- Acceso al SIEM para monitoreo de alertas en tiempo real durante el ejercicio
- Inventario de reglas de detección mapeadas a ATT&CK con los nombres de alerta esperados
- Entorno de pruebas aislado o alcance aprobado en producción con aprobación de gestión de cambios
- Canal de comunicación (Slack/Teams) para coordinación red-blue en tiempo real

## Flujo de Trabajo

### Paso 1: Definir el Alcance y los Objetivos del Ejercicio

Documente los parámetros del ejercicio:

```yaml
purple_team_exercise:
  exercise_id: PT-2024-Q1
  date: 2024-03-20
  duration: 8 hours (09:00-17:00 UTC)
  scope:
    environment: Production (Finance VLAN, 10.0.5.0/24)
    systems_in_scope:
      - WORKSTATION-TEST01 (10.0.5.100) — Test endpoint
      - DC-TEST (10.0.5.200) — Test domain controller
      - FILESERVER-TEST (10.0.5.201) — Test file server
    systems_excluded:
      - All production domain controllers
      - Customer-facing systems
  objectives:
    - Validate 15 detection rules mapped to FIN7 TTPs
    - Test SOC analyst response to real attack indicators
    - Identify detection gaps for credential access and lateral movement
    - Measure detection latency for each technique
  threat_scenario: FIN7 campaign targeting financial data via spearphishing
  authorization: Approved by CISO, Change Request CR-2024-0567
  communication: #purple-team-2024q1 Slack channel
```

### Paso 2: Construir el Plan de Pruebas Mapeado a ATT&CK

Cree una matriz de pruebas técnica por técnica:

| # | ID ATT&CK | Técnica | Herramienta de Prueba | Detección Esperada | Métrica Blue Team |
|---|-----------|---------|----------------------|--------------------|-------------------|
| 1 | T1566.001 | Spearphishing Attachment | Correo manual | Alerta de pasarela de correo | Detección S/N, latencia |
| 2 | T1204.002 | User Execution | Documento con macro | Creación de proceso en Sysmon | Detección S/N, latencia |
| 3 | T1059.001 | PowerShell | Atomic RT #1-3 | Alerta de ejecución de PowerShell | Detección S/N, latencia |
| 4 | T1053.005 | Scheduled Task | Atomic RT | Alerta de creación de tarea programada | Detección S/N, latencia |
| 5 | T1547.001 | Registry Run Keys | Atomic RT | Alerta de modificación de registro | Detección S/N, latencia |
| 6 | T1003.001 | LSASS Memory | Mimikatz | Alerta de volcado de credenciales | Detección S/N, latencia |
| 7 | T1550.002 | Pass-the-Hash | Mimikatz | Detección de anomalía NTLM | Detección S/N, latencia |
| 8 | T1021.002 | SMB/PsExec | PsExec | Alerta de creación de servicio PsExec | Detección S/N, latencia |
| 9 | T1047 | WMI | wmic /node | Alerta de ejecución remota WMI | Detección S/N, latencia |
| 10 | T1021.001 | RDP | xfreerdp | Alerta de movimiento lateral RDP | Detección S/N, latencia |
| 11 | T1071.001 | Web C2 | Cobalt Strike | Detección de baliza C2 | Detección S/N, latencia |
| 12 | T1041 | Exfiltration C2 | Rclone | Alerta de exfiltración de datos | Detección S/N, latencia |
| 13 | T1490 | Inhibit Recovery | vssadmin | Alerta de eliminación de instantáneas | Detección S/N, latencia |
| 14 | T1486 | Data Encrypted | Cifrado de prueba | Detección de cifrado masivo | Detección S/N, latencia |
| 15 | T1070.001 | Clear Logs | wevtutil | Detección de borrado de registros | Detección S/N, latencia |

### Paso 3: Ejecutar Técnicas de Red Team

Ejecute cada técnica con Atomic Red Team (o ejecución manual):

```powershell
# Install Atomic Red Team
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics

# Test 1: T1059.001 — PowerShell Execution
Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Executing T1059.001 - PowerShell"
Invoke-AtomicTest T1059.001 -TestNumbers 1
# Notify blue team: "T1059.001 executed at $(Get-Date)"

# Test 2: T1053.005 — Scheduled Task Creation
Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Executing T1053.005 - Scheduled Task"
Invoke-AtomicTest T1053.005 -TestNumbers 1

# Test 3: T1547.001 — Registry Run Key
Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Executing T1547.001 - Registry Persistence"
Invoke-AtomicTest T1547.001 -TestNumbers 1,2

# Test 4: T1003.001 — Credential Dumping
Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Executing T1003.001 - LSASS Access"
Invoke-AtomicTest T1003.001 -TestNumbers 1,2

# Test 5: T1490 — Shadow Copy Deletion
Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Executing T1490 - Inhibit Recovery"
Invoke-AtomicTest T1490 -TestNumbers 1

# Cleanup after each test
Invoke-AtomicTest T1059.001 -TestNumbers 1 -Cleanup
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
Invoke-AtomicTest T1547.001 -TestNumbers 1,2 -Cleanup
```

### Paso 4: Monitorear la Detección del Blue Team en Tiempo Real

El blue team monitorea el SIEM durante la ejecución:

```spl
--- Real-time purple team monitoring dashboard
index=notable earliest=-1h
| where Computer IN ("WORKSTATION-TEST01", "DC-TEST", "FILESERVER-TEST")
  OR src IN ("10.0.5.100", "10.0.5.200", "10.0.5.201")
| eval detection_latency = _time - orig_time
| eval latency_seconds = round(detection_latency, 0)
| sort _time
| table _time, rule_name, urgency, src, dest, user, latency_seconds

--- Check specific technique detection
index=sysmon Computer="WORKSTATION-TEST01" earliest=-15m
(EventCode=1 OR EventCode=3 OR EventCode=10 OR EventCode=11 OR EventCode=13)
| sort _time
| table _time, EventCode, Image, CommandLine, TargetFilename, TargetObject
```

Registre los resultados en tiempo real:

```python
exercise_results = {
    "exercise_id": "PT-2024-Q1",
    "results": [
        {
            "technique": "T1059.001",
            "name": "PowerShell Execution",
            "execution_time": "09:15:00",
            "detected": True,
            "alert_name": "Suspicious PowerShell Encoded Command",
            "detection_time": "09:15:47",
            "latency_seconds": 47,
            "notes": "Detected via Sysmon EventCode 1 with encoded command pattern"
        },
        {
            "technique": "T1003.001",
            "name": "LSASS Memory Access",
            "execution_time": "10:30:00",
            "detected": False,
            "alert_name": None,
            "detection_time": None,
            "latency_seconds": None,
            "notes": "GAP: No detection rule for LSASS access. Sysmon EventCode 10 present but no correlation rule."
        }
    ]
}
```

### Paso 5: Remediación Colaborativa de Brechas

Para cada brecha, el blue team construye reglas de detección de inmediato:

```spl
--- Gap: T1003.001 — No LSASS access detection
--- Build rule during exercise
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
GrantedAccess IN ("0x1010", "0x1038", "0x1fffff", "0x40")
NOT SourceImage IN ("*\\svchost.exe", "*\\csrss.exe", "*\\MsMpEng.exe")
| stats count by Computer, SourceImage, SourceUser, GrantedAccess
| where count > 0
```

Después de construirla, vuelva a probar:
```
Red Team: "Re-executing T1003.001 at 11:45"
Blue Team: "Confirmed — alert 'LSASS Memory Access Detected' fired at 11:45:32 (32s latency)"
Result: GAP CLOSED
```

### Paso 6: Generar el Informe del Ejercicio

```python
def generate_purple_team_report(results):
    total = len(results["results"])
    detected = sum(1 for r in results["results"] if r["detected"])
    gaps = sum(1 for r in results["results"] if not r["detected"])
    avg_latency = sum(r["latency_seconds"] for r in results["results"]
                      if r["latency_seconds"]) / max(detected, 1)

    report = f"""
PURPLE TEAM EXERCISE REPORT — {results['exercise_id']}
{'=' * 60}

SUMMARY:
  Techniques Tested:     {total}
  Detected:              {detected} ({detected/total*100:.0f}%)
  Gaps Identified:       {gaps} ({gaps/total*100:.0f}%)
  Avg Detection Latency: {avg_latency:.0f} seconds

DETAILED RESULTS:
"""
    for r in results["results"]:
        status = "DETECTED" if r["detected"] else "GAP"
        latency = f"{r['latency_seconds']}s" if r["latency_seconds"] else "N/A"
        report += f"  [{status}] {r['technique']} — {r['name']} (Latency: {latency})\n"
        if not r["detected"]:
            report += f"          Action: {r['notes']}\n"

    return report
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Purple Team** | Ejercicio colaborativo donde los equipos rojo (ofensivo) y azul (defensivo) trabajan juntos para validar y mejorar la detección |
| **Emulación de Adversarios** | Simulación estructurada de TTP específicas de actores de amenazas para probar capacidades defensivas |
| **Validación de Detección** | Proceso de confirmar que las reglas de detección se disparen correctamente cuando se ejecuta la técnica objetivo |
| **Latencia de Detección** | Tiempo entre la ejecución de la técnica y la generación de la alerta en el SIEM, medido durante ejercicios de purple team |
| **Remediación de Brechas** | Creación o ajuste inmediato de reglas de detección para técnicas que no fueron detectadas durante las pruebas |
| **Atomic Red Team** | Biblioteca de código abierto de pruebas pequeñas y enfocadas para técnicas individuales de ATT&CK |

## Herramientas y Sistemas

- **Atomic Red Team**: Biblioteca de pruebas de ataque de código abierto de Red Canary para validación técnica por técnica
- **MITRE Caldera**: Plataforma automatizada de emulación de adversarios que soporta cadenas de ataque mapeadas a ATT&CK
- **Vectr**: Plataforma de gestión de purple team para seguimiento de resultados de ejercicios y mejoras en cobertura de detección
- **Prelude Operator**: Herramienta de emulación de adversarios que soporta escenarios de ataque automatizados de múltiples pasos
- **AttackIQ**: Plataforma de simulación de brechas y ataques (BAS) para validación continua de detección

## Escenarios Comunes

- **Validación Trimestral**: Probar las 20 principales reglas de detección frente a técnicas ATT&CK para asegurar su eficacia continua
- **Validación de Nuevas Herramientas**: Tras desplegar un nuevo EDR, validar la cobertura de detección frente a técnicas base
- **Capacitación de Analistas**: Analistas junior observan ataques reales en tiempo real con guía experta en investigación en SIEM
- **Validación Post-Incidente**: Tras un incidente real, emular la cadena de ataque para verificar las mejoras de detección
- **Evidencia de Cumplimiento**: Documentar resultados de validación de detección para auditorías SOC 2, ISO 27001 o PCI DSS

## Formato de Salida

```
PURPLE TEAM EXERCISE REPORT — PT-2024-Q1
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Date:         2024-03-20 (09:00-17:00 UTC)
Scenario:     FIN7 Financial Sector Campaign
Scope:        Finance VLAN (10.0.5.0/24)

RESULTS:
  Techniques Tested:     15
  Detected:              11 (73%)
  Gaps Identified:       4 (27%)
  Gaps Remediated Same Day: 3
  Avg Detection Latency: 38 seconds

DETAILED RESULTS:
  [PASS]  T1566.001 Spearphishing Attachment      — 12s latency
  [PASS]  T1204.002 User Execution (Macro)         — 8s latency
  [PASS]  T1059.001 PowerShell Execution            — 47s latency
  [PASS]  T1053.005 Scheduled Task                  — 23s latency
  [PASS]  T1547.001 Registry Run Keys               — 31s latency
  [FAIL]  T1003.001 LSASS Memory Access             — REMEDIATED during exercise
  [FAIL]  T1550.002 Pass-the-Hash                   — REMEDIATED during exercise
  [PASS]  T1021.002 PsExec                          — 15s latency
  [PASS]  T1047 WMI Remote Execution                — 42s latency
  [PASS]  T1021.001 RDP Lateral Movement            — 28s latency
  [FAIL]  T1071.001 Web C2 Beaconing                — REMEDIATED during exercise
  [PASS]  T1041 Exfiltration over C2                — 67s latency
  [PASS]  T1490 Shadow Copy Deletion                — 5s latency
  [FAIL]  T1486 Data Encryption for Impact          — OPEN — requires endpoint telemetry
  [PASS]  T1070.001 Event Log Clearing              — 11s latency

POST-EXERCISE COVERAGE: 93% (14/15) — up from 73% at start
REMAINING GAP: T1486 requires EDR file monitoring enhancement
```
