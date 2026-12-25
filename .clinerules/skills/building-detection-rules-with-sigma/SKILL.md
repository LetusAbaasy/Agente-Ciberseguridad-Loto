---
name: building-detection-rules-with-sigma
description: 'Builds independiente del proveedor reglas de detección usando the Sigma regla format for
  amenaza detección en todas las SIEM plataformas incluidos Splunk, Elastic, y Microsoft
  Sentinel. Usa cuando creating portable detección registroic desde inteligencia de amenazas, mapeareo
  reglas to MITRE ATT&CK techniques, o convertiring community Sigma reglas en plataforma-specific
  consultas usando sigmac o pySigma backends.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- sigma
- detección-rules
- siem
- mitre-attack
- splunk
- elastic
- sentinel
d3fend_techniques:
- Execution Isolation
- proceso Termination
- Hardware-based proceso Isolation
- Web Session acceso Mediation
- proceso Suspension
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1059.001
- T1003.001
- T1055
- T1053.005
- T1547.001
---
# Construcción de reglas de detección con Sigma

## Cuándo usarlo

Usa esta habilidad cuando:
- SOC ingenieros need to Crea reglas de detección portable en todas las múltiples SIEM plataformas
- inteligencia de amenazas informes describe TTPs requiring nuevo detección cobertura
- existente vendor-specific reglas need standardization en a shareable format
- The team adopts Sigma as a detección-as-code standard in CI/CD pipelines

**No usar** para en tiempo real streaming detección (Sigma es para batch/scheduled searches) o cuando the objetivo SIEM has native detección funcionalidades que Sigma cannot express (e.g., Splunk RBA risk scoring).

## Requisitos previos

- Python 3.8+ con `pySigma` y adecuado backend (`pySigma-backend-splunk`, `pySigma-backend-elasticsearch`, `pySigma-backend-microsoft365defender`)
- Sigma regla repositorio cloned: `git clone https://github.com/SigmaHQ/sigma.git`
- MITRE ATT&CK framework knowledge para technique mapeareo
- Understanding of objetivo SIEM registro fuente campo mapeareos

## flujo de trabajo

### Paso 1: Define detección registroic desde inteligencia de amenazas

Start con a amenaza informe o ATT&CK technique. Ejemplo: detectaring Mimikatz credencial dumping (T1003.001 — LSASS Memory):

```yaml
title: Mimikatz Credential Dumping via LSASS Access
id: 0d894093-71bc-43c3-8d63-bf520e73a7c5
status: stable
level: high
description: Detects process accessing lsass.exe memory, indicative of credential dumping tools like Mimikatz
references:
    - https://attack.mitre.org/techniques/T1003/001/
    - https://github.com/gentilkiwi/mimikatz
date: 2024/03/15
modified: 2024/03/15
tags:
    - attack.credential_access
    - attack.t1003.001
logsource:
    category: process_access
    product: windows
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess|contains:
            - '0x1010'
            - '0x1038'
            - '0x1fffff'
            - '0x40'
    filter_main_svchost:
        SourceImage|endswith: '\svchost.exe'
    filter_main_csrss:
        SourceImage|endswith: '\csrss.exe'
    filter_main_wininit:
        SourceImage|endswith: '\wininit.exe'
    condition: selection and not 1 of filter_main_*
falsepositives:
    - Legitimate security tools accessing LSASS
    - Windows Defender scanning
    - CrowdStrike Falcon sensor
```

### Paso 2: Valida Sigma regla Syntax

Usa `sigma comprobar` to Valida the regla:

```bash
# Install pySigma and validators
pip install pySigma pySigma-validators-sigmaHQ

# Validate rule
sigma check rule.yml
```

Como alternativa, Valida con Python:

```python
from sigma.rule import SigmaRule
from sigma.validators.core import SigmaValidator

rule = SigmaRule.from_yaml(open("rule.yml").read())
validator = SigmaValidator()
issues = validator.validate_rule(rule)
for issue in issues:
    print(f"{issue.severity}: {issue.message}")
```

### Paso 3: Convierte to objetivo SIEM consulta

**Convierte to Splunk SPL:**

```python
from sigma.rule import SigmaRule
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.splunk import splunk_windows_pipeline

pipeline = splunk_windows_pipeline()
backend = SplunkBackend(pipeline)

rule = SigmaRule.from_yaml(open("rule.yml").read())
splunk_query = backend.convert_rule(rule)
print(splunk_query[0])
```

Salida:
```spl
TargetImage="*\\lsass.exe" (GrantedAccess="*0x1010*" OR GrantedAccess="*0x1038*"
OR GrantedAccess="*0x1fffff*" OR GrantedAccess="*0x40*")
NOT (SourceImage="*\\svchost.exe") NOT (SourceImage="*\\csrss.exe")
NOT (SourceImage="*\\wininit.exe")
```

**Convierte to Elastic consulta (Lucene):**

```python
from sigma.backends.elasticsearch import LuceneBackend
from sigma.pipelines.elasticsearch import ecs_windows_pipeline

pipeline = ecs_windows_pipeline()
backend = LuceneBackend(pipeline)
elastic_query = backend.convert_rule(rule)
print(elastic_query[0])
```

**Convierte to Microsoft Sentinel KQL:**

```python
from sigma.backends.microsoft365defender import Microsoft365DefenderBackend

backend = Microsoft365DefenderBackend()
kql_query = backend.convert_rule(rule)
print(kql_query[0])
```

### Paso 4: mapearea to MITRE ATT&CK y Añade cobertura Metadata

Tag cada regla con ATT&CK technique IDs in the `tags` campo:

```yaml
tags:
    - attack.credential_access        # Tactic
    - attack.t1003.001                # Sub-technique
    - attack.t1003                    # Parent technique
```

Rastrea detección cobertura usando the ATT&CK Navigator:

```python
import json

# Generate ATT&CK Navigator layer from Sigma rules
layer = {
    "name": "SOC Detection Coverage",
    "versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},
    "domain": "enterprise-attack",
    "techniques": []
}

# Parse Sigma rules directory for technique tags
import os
from sigma.rule import SigmaRule

for root, dirs, files in os.walk("sigma/rules/windows/"):
    for f in files:
        if f.endswith(".yml"):
            rule = SigmaRule.from_yaml(open(os.path.join(root, f)).read())
            for tag in rule.tags:
                if str(tag).startswith("attack.t"):
                    technique_id = str(tag).replace("attack.", "").upper()
                    layer["techniques"].append({
                        "techniqueID": technique_id,
                        "color": "#31a354",
                        "score": 1
                    })

with open("coverage_layer.json", "w") as f:
    json.dump(layer, f, indent=2)
```

### Paso 5: Prueba regla contra muestra datos

Crea Prueba datos y Valida the regla catches the expected eventoos:

```bash
# Use sigma test framework
sigma test rule.yml --target splunk --pipeline splunk_windows

# Or manually test in Splunk with sample data
# Upload Sysmon process_access log with known Mimikatz signature
```

Valida falso positivo rate by ejecutarning contra 7 days of producción datos in a non-alerting saved search.

### Paso 6: Despliega to producción SIEM

Despliega the convertired consulta as a programado search o correlation regla:

**Splunk ES Correlation Search:**
```spl
| tstats summariesonly=true count from datamodel=Endpoint.Processes
  where Processes.process_name="*\\lsass.exe"
  by Processes.src, Processes.user, Processes.process_name, Processes.parent_process_name
| `drop_dm_object_name(Processes)`
| where count > 0
```

**Elastic seguridad regla (TOML format):**
```toml
[rule]
name = "LSASS Memory Access - Credential Dumping"
description = "Detects suspicious access to LSASS process memory"
risk_score = 73
severity = "high"
type = "eql"
query = '''
process where event.action == "access" and
  process.name == "lsass.exe" and
  not process.executable : ("*\\svchost.exe", "*\\csrss.exe")
'''

[rule.threat]
framework = "MITRE ATT&CK"
[[rule.threat.technique]]
id = "T1003"
name = "OS Credential Dumping"
```

### Paso 7: versión control y CI/CD Integration

Almacena reglas in Git con automatizado pruebas:

```yaml
# .github/workflows/sigma-ci.yml
name: Sigma Rule CI
on: [push, pull_request]
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install pySigma pySigma-validators-sigmaHQ
      - run: sigma check rules/
      - run: sigma convert -t splunk -p splunk_windows rules/ > /dev/null
```

## Conceptos clave

| Term | Definición |
|------|-----------|
| **Sigma** | independiente del proveedor regla de detección format (YAML-based) que compiles to SIEM-specific consultas mediante backends |
| **pySigma** | Python library replacing legacy sigmac para regla conversion, validation, y pipeline procesoing |
| **Backend** | pySigma plugin que translates Sigma detección registroic en a Plataforma objetivo consulta language (SPL, KQL, Lucene) |
| **Pipeline** | campo mapeareo configuration que translates generic Sigma campo names to SIEM-specific campo names |
| **Logsource** | Sigma regla section defining the category (process_creation, red_connection) y product (windows, linux) of the objetivo datos |
| **Detection-as-Code** | Practice of managing reglas de detección in versión control con CI/CD pruebas y automatizado desplegarment |

## Herramientas y sistemas

- **SigmaHQ**: Official Sigma regla repositorio con 3,000+ community-maintained reglas de detección on GitHub
- **pySigma**: Python-based Sigma regla procesoing framework con modular backends y pipelines
- **ATT&CK Navigator**: MITRE herramienta para visualizing detección cobertura mapearped to ATT&CK techniques
- **Uncoder.IO**: Web-based Sigma regla convertirer admitiring 30+ SIEM plataformas para quick translation

## Escenarios habituales

- **New CVE detección**: Write Sigma regla para exploitation Indicadors (e.g., registro4Shell JNDI lookup patterns in web registros)
- **Hunting regla Promotion**: Convierte ad-hoc Splunk hunting consulta en Sigma regla para ongoing automatizado detección
- **Multi-SIEM Migration**: convertiring 500+ Splunk correlation searches to Sigma para migration to Elastic seguridad
- **Purple Team Salida**: Convierte red team findings en Sigma reglas para immediate defensive cobertura
- **Threat Intel operativoization**: Transform IOC-based amenaza informes en behavioral Sigma reglas

## Formato de salida

```
SIGMA RULE DEPLOYMENT REPORT
━━━━━━━━━━━━━━━━━━━━━━━━━━━
Rule ID:      0d894093-71bc-43c3-8d63-bf520e73a7c5
Title:        Mimikatz Credential Dumping via LSASS Access
ATT&CK:       T1003.001 - LSASS Memory
Severity:     High
Status:       Deployed to Production

Conversions:
  Splunk SPL:    PASS — Saved search "sigma_lsass_access" created
  Elastic EQL:   PASS — Detection rule ID elastic-0d894093 enabled
  Sentinel KQL:  PASS — Analytics rule deployed via ARM template

Testing:
  True Positives:    4/4 test cases matched
  False Positives:   2 in 7-day backtest (svchost edge case — filter added)
  Performance:       Avg execution 3.2s on 50M events/day
```