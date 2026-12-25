---
name: analyzing-cloud-storage-access-patterns
description: Detectar accesos anormales en AWS S3, GCS y Azure Blob Storage analizando eventos de CloudTrail, registros de auditoría de GCS y análisis de almacenamiento de Azure para descargas masivas fuera del horario laboral, acceso desde nuevas IPs y picos de llamadas a API (por ejemplo, GetObject) mediante líneas de base estadísticas y detección de anomalías en series temporales. Utilice cuando investigue una posible exfiltración de datos en la nube o esté creando reglas de detección relacionadas.
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- aws-s3
- gcs
- azure-blob-storage
- cloudtrail
- data-access-anomaly
- exfiltration-detection
atlas_techniques:
- AML.T0024
- AML.T0056
- nist_ai_rmf:
  - MEASURE-2.7
  - MAP-5.1
  - MANAGE-2.4
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1530
- T1567.002
- T1619
- T1078.004
- T1048
---
# Análisis de patrones de acceso al almacenamiento en la nube


## Cuándo utilizar

- Al investigar incidentes de seguridad que requieran analizar patrones de acceso al almacenamiento en la nube
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis.
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Familiaridad con conceptos y herramientas de seguridad en la nube.
- Acceso a un entorno de prueba o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba.

## Instrucciones

1. Instalar dependencias: `pip install boto3 requests`
2. Consulte CloudTrail para eventos de datos de S3 mediante AWS CLI o boto3.
3. Cree líneas de base de acceso: volumen de solicitudes por hora, recuentos de objetos por usuario, historial de IP de origen.
4. Detectar anomalías:
   - Acceso fuera del horario de atención (fuera de 8:00 a. m. a 6:00 p. m. hora local)
   - Descargas masivas: >100 llamadas GetObject desde un único principal en 1 hora
   - Nuevas IP de origen no vistas en los 30 días anteriores
   - Picos de enumeración de ListBucket (indicador de reconocimiento)
5. Generar informe de hallazgos priorizados.
```bash
python scripts/agent.py --bucket my-sensitive-data --hours-back 24 --output s3_access_report.json
```

## Ejemplos

### Evento de datos de CloudTrail S3
```json
{"eventName": "GetObject", "requestParameters": {"bucketName": "sensitive-data", "key": "financials/q4.xlsx"},
 "sourceIPAddress": "203.0.113.50", "userIdentity": {"arn": "arn:aws:iam::123456789012:user/analyst"}}
```