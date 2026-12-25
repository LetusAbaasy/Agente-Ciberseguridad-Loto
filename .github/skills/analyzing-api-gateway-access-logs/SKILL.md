---
name: analizando-registros-de-acceso-a-la-puerta-de-enlace-api
description: 'Analiza registros de acceso a la puerta de enlace API (AWS API Gateway, Kong, Nginx) para detectar ataques BOLA/IDOR, bypass de límites de velocidad, escaneo de credenciales e intentos de inyección. Utiliza pandas para análisis estadístico de patrones de solicitudes y detección de anomalías. Úsalo al investigar abusos de API o al construir reglas de detección específicas de API.

  '
domain: cybersecurity
subdomain: security-operations
tags:
- api-security
- analisis-de-registros-de-acceso
- aws-api-gateway
- kong
- nginx
- detection-de-bola
- bypass-de-limite-de-velocidad
- operaciones-de-seguridad
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1190
- T1110.004
- T1078.004
- T1119
---
# Análisis de registros de acceso a la puerta de enlace API

## Cuándo utilizar

- Al investigar incidentes de seguridad que requieren analizar los registros de acceso a la puerta de enlace de API
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad.
- Acceso a un entorno de prueba o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba.

## Instrucciones

Analizar los registros de acceso a la puerta de enlace API para identificar patrones de ataque, incluido el objeto roto autorización de nivel (BOLA), exposición excesiva de datos e intentos de inyección.

```python
import pandas as pd

df = pd.read_json("api_gateway_logs.json", lines=True)
# Detect BOLA: same user accessing many different resource IDs
bola = df.groupby(["user_id", "endpoint"]).agg(
    unique_ids=("resource_id", "nunique")).reset_index()
suspicious = bola[bola["unique_ids"] > 50]
```
Patrones de detección clave:
1. BOLA/IDOR: enumeración secuencial de ID de recursos
2. Omisión del límite de velocidad mediante manipulación del encabezado
3. Escaneo de credenciales (sobretensiones 401 de una sola fuente)
4. Inyección SQL/NoSQL en parámetros de consulta
5. Métodos HTTP inusuales (DELETE, PATCH) en puntos finales de solo lectura

## Ejemplos

```python
# Detect 401 surges indicating credential scanning
auth_failures = df[df["status_code"] == 401]
scanner_ips = auth_failures.groupby("source_ip").size()
scanners = scanner_ips[scanner_ips > 100]
```