---
name: analisis-forense-en-la-nube-con-aws-cloudtrail
description: Investigue el compromiso de cuentas de AWS consultando CloudTrail con LookupEvents de boto3 o SQL de AWS Athena sobre registros entregados en S3, filtrando por agentes de usuario sospechosos, direcciones IP de origen y nombres de eventos para reconstruir la línea de tiempo de un atacante. Úsese al rastrear llamadas API no autorizadas, exfiltración de datos de S3, escalada de privilegios en IAM o exposición de credenciales, y al elaborar un informe forense de hallazgos y pasos de remediación.
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- aws
- cloudtrail
- forense
- respuesta-a-incidentes
- dfir
- boto3
- s3
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
- T1003
---

# Análisis forense en la nube con AWS CloudTrail

## Cuándo utilizarlo

- Al investigar un presunto compromiso de una cuenta de AWS.
- Después de detectar llamadas API no autorizadas o exposición de credenciales.
- Durante la respuesta a incidentes que involucren infraestructura en la nube.
- Al analizar la exfiltración de datos en S3 o la escalada de privilegios en IAM.
- Para la reconstrucción forense de la línea de tiempo posterior a un incidente.

## Requisitos previos

- Cuenta de AWS con CloudTrail habilitado (eventos de administración y de datos).
- Permisos de IAM para `cloudtrail:LookupEvents`, `s3:GetObject` y `athena:StartQueryExecution`.
- SDK de Python `boto3` instalado.
- Registros de CloudTrail entregados en S3 con una tabla de Athena configurada opcionalmente.
- AWS CLI configurado con las credenciales apropiadas.

## Flujo de trabajo

1. **Definir el alcance de la investigación**: identifique el marco temporal, las cuentas afectadas y las credenciales comprometidas.
2. **Consultar CloudTrail**: utilice `lookup_events` de boto3 o Athena para recuperar los eventos API relevantes.
3. **Filtrar por indicadores**: busque agentes de usuario sospechosos, direcciones IP de origen y nombres de eventos.
4. **Reconstruir la cronología**: construya una secuencia cronológica de las acciones del atacante a partir de las llamadas API.
5. **Analizar patrones de acceso**: identifique accesos a datos, cambios en IAM y modificaciones de recursos.
6. **Identificar mecanismos de persistencia**: verifique la creación de nuevos usuarios de IAM, claves de acceso, roles o funciones Lambda.
7. **Generar el informe**: elabore una línea de tiempo forense con los hallazgos y los pasos de remediación.

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| LookupEvents | API de CloudTrail para consultar eventos de administración (últimos 90 días). |
| Consultas de Athena | Consultas SQL sobre los registros de CloudTrail en S3 para análisis histórico. |
| Análisis de agente de usuario | Identificación de firmas de herramientas (AWS CLI, SDK, consola, personalizadas). |
| AccessKeyId | Seguimiento de la actividad mediante una clave de acceso de IAM específica. |
| EventName | Nombre de la acción de la API de AWS (p. ej., `GetObject`, `CreateUser`, `AssumeRole`). |
| sourceIPAddress | IP de origen de la llamada API para análisis de geolocalización. |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Cliente CloudTrail de boto3 | Consulta programática de eventos de CloudTrail. |
| AWS Athena | Análisis basado en SQL de los registros de CloudTrail en S3. |
| AWS CLI | Consultas de CloudTrail desde la línea de comandos. |
| jq | Procesamiento de JSON para analizar eventos de CloudTrail. |
| CloudTrail Lake | Almacén avanzado de datos de eventos con soporte para consultas SQL. |

## Formato de salida

```
Forensic Report: AWS-IR-[DATE]-[SEQ]
Account: [AWS Account ID]
Timeframe: [Start] to [End]
Compromised Credentials: [Access Key IDs]
Suspicious Events: [Count]
Source IPs: [List of attacker IPs]
Actions Taken: [API calls by attacker]
Data Accessed: [S3 objects, secrets, etc.]
Persistence Mechanisms: [New users, keys, roles]
```
