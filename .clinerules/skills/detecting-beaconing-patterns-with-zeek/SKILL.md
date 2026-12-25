---
name: deteccion-de-patrones-de-beaconing-con-zeek
description: 'Realiza análisis estadístico de los intervalos de conexión en conn.log de Zeek
  para detectar patrones de beaconing C2. Utiliza la biblioteca ZAT para cargar registros de Zeek
  en DataFrames de Pandas, calcula la desviación estándar del tiempo entre llegadas y marca
  conexiones periódicas con bajo jitter. Úsese al buscar llamadas de retorno (callbacks) de
  comando y control en datos de red.'
domain: ciberseguridad
subdomain: operaciones-de-seguridad
tags:
- seguridad-de-redes
- zeek
- beaconing-c2
- analisis-conn-log
- zat
- caza-de-amenazas
- analisis-estadistico
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1071.001
- T1071.004
- T1573
- T1008
- T1095
---

# Detección de patrones de beaconing con Zeek


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar patrones de beaconing con Zeek
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Instrucciones

Cargue datos de `conn.log` de Zeek utilizando ZAT (Zeek Analysis Tools), agrupe las conexiones por pares origen/destino y calcule estadísticas de tiempo para identificar el beaconing.

```python
from zat.log_to_dataframe import LogToDataFrame
import numpy as np

log_to_df = LogToDataFrame()
conn_df = log_to_df.create_dataframe('/path/to/conn.log')

# Group by src/dst pair and calculate inter-arrival time
for (src, dst), group in conn_df.groupby(['id.orig_h', 'id.resp_h']):
    times = group['ts'].sort_values()
    intervals = times.diff().dt.total_seconds().dropna()
    if len(intervals) > 10:
        std_dev = np.std(intervals)
        mean_interval = np.mean(intervals)
        # Low std_dev relative to mean = likely beaconing
```

Pasos clave del análisis:
1. Analizar `conn.log` de Zeek en un DataFrame con ZAT `LogToDataFrame`
2. Agrupar conexiones por pares de IP de origen y destino
3. Calcular intervalos de tiempo entre llegadas de conexiones consecutivas
4. Calcular la desviación estándar y el coeficiente de variación
5. Marcar pares con bajo coeficiente de variación como posibles beacons

## Ejemplos

```python
from zat.log_to_dataframe import LogToDataFrame
log_to_df = LogToDataFrame()
df = log_to_df.create_dataframe('conn.log')
print(df[['id.orig_h', 'id.resp_h', 'ts', 'duration']].head())
```
