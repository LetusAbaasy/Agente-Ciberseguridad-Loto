---
name: detección-de-exfiltración-de-datos-interna-mediante-dlp
description: 'Detecta exfiltración interna de datos analizando violaciones de políticas
  DLP, patrones de acceso a archivos, anomalías de volumen de carga y actividad fuera
  de horario en registros de endpoints y en la nube. Utiliza pandas para analítica de
  comportamiento y líneas base estadísticas. Úsalo al investigar amenazas internas o
  construir analítica de comportamiento de usuarios para prevención de pérdida de datos.

  '
domain: ciberseguridad
subdomain: operaciones-de-seguridad
tags:
- amenaza-interna
- prevención-de-pérdida-de-datos
- dlp
- detección-de-exfiltración
- ueba
- operaciones-de-seguridad
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1048
- T1041
---

# Detección de Exfiltración de Datos Interna Mediante DLP


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar exfiltración interna de datos mediante DLP
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Analiza registros de actividad de endpoints, acceso a almacenamiento en la nube y eventos DLP de correo electrónico para detectar patrones de exfiltración de datos usando líneas base de comportamiento y detección estadística de anomalías.

```python
import pandas as pd

df = pd.read_csv("file_activity.csv", parse_dates=["timestamp"])
# Baseline: average daily upload volume per user
baseline = df.groupby(["user", df["timestamp"].dt.date])["bytes_transferred"].sum()
user_avg = baseline.groupby("user").mean()

# Alert on users exceeding 3x their baseline
today = df[df["timestamp"].dt.date == pd.Timestamp.today().date()]
today_totals = today.groupby("user")["bytes_transferred"].sum()
anomalies = today_totals[today_totals > user_avg * 3]
```

Indicadores clave:
1. Volumen de carga superior a 3 veces la línea base diaria
2. Acceso a archivos fuera del alcance normal
3. Descargas masivas antes de una renuncia
4. Patrones de acceso a archivos fuera de horario
5. Picos de uso de dispositivos USB/externos

## Ejemplos

```python
# Detect off-hours activity
df["hour"] = df["timestamp"].dt.hour
off_hours = df[(df["hour"] < 6) | (df["hour"] > 22)]
suspicious = off_hours.groupby("user").size().sort_values(ascending=False)
```
