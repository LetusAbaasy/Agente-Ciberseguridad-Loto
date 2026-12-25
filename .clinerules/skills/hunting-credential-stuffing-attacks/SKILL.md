---
name: hunting-credential-stuffing-attacks
description: 'Detecta ataques de credential stuffing analizando registros de autenticación en busca de anomalías en la velocidad de inicio de sesión, diversidad de ASNs, patrones de password spraying y distribución geográfica de intentos fallidos. Utiliza análisis estadístico sobre Splunk o datos de registros sin procesar. Usar al investigar campañas de toma de control de cuentas o al construir reglas de detección para abuso de autenticación.'
domain: cybersecurity
subdomain: security-operations
tags:
- credential-stuffing
- authentication-logs
- login-anomaly
- asn-analysis
- threat-hunting
- account-takeover
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1003
- T1110
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: T1110.004
    name: 'Brute Force:  Credential Stuffing'
    tactic: initial-access
    source: attack
  - id: T1110.003
    name: 'Brute Force: Password Spraying'
    tactic: initial-access
    source: attack
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
---

# Búsqueda de Ataques de Credential Stuffing


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran búsqueda de ataques de *credential stuffing*
- Al construir reglas de detección o consultas de threat hunting para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Analizar los registros de autenticación para detectar *credential stuffing* identificando patrones de fallos de inicio de sesión distribuidos, alta diversidad de IPs y distribución sospechosa de ASNs.

```python
import pandas as pd
from collections import Counter

# Load auth logs
df = pd.read_csv("auth_logs.csv", parse_dates=["timestamp"])

# Credential stuffing indicator: many IPs trying few accounts
ip_per_account = df[df["status"] == "failed"].groupby("username")["source_ip"].nunique()
accounts_under_attack = ip_per_account[ip_per_account > 50]
```

Indicadores clave de detección:
1. Alto número de IPs de origen únicas por nombre de usuario fallido
2. Baja tasa de éxito en muchas cuentas (< 1%)
3. Concentración de ASNs provenientes de proveedores en la nube/proxy
4. Imposibilidad geográfica (misma cuenta, ubicaciones distantes)
5. Uniformidad de User-Agent entre IPs distribuidas

## Ejemplos

```python
# Password spray: one password tried across many accounts
spray = df[df["status"] == "failed"].groupby(["source_ip", "password_hash"]).agg(
    accounts=("username", "nunique")).reset_index()
sprays = spray[spray["accounts"] > 10]
```
