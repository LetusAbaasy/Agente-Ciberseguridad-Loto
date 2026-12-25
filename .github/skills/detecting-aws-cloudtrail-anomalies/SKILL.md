---
name: detectando-anomalias-en-aws-cloudtrail
description: Detecta patrones inusuales de llamadas a la API en registros de AWS CloudTrail
  utilizando boto3, líneas base estadísticas y análisis de comportamiento para identificar
  compromiso de credenciales, escalada de privilegios y acceso no autorizado a recursos.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- seguridad-en-la-nube
- aws
- cloudtrail
- deteccion-de-anomalias
- deteccion-de-amenazas
- boto3
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1580
- T1538
- T1098.001
- T1526
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - defense-impairment
  techniques:
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: T1586.003
    name: 'Compromise Accounts: Cloud Accounts'
    tactic: resource-development
    source: attack
  - id: F1005
    name: Account Manipulation
    tactic: positioning
    source: f3
  - id: F1005.002
    name: 'Account Manipulation: Add Authorized User'
    tactic: positioning
    source: f3
  - id: F1005.001
    name: 'Account Manipulation: Account Linking'
    tactic: defense-impairment
    source: f3
---
# Detección de Anomalías en AWS CloudTrail

## Descripción General

AWS CloudTrail registra las llamadas a la API en los servicios de AWS. Esta habilidad cubre la consulta de eventos de CloudTrail con la API `lookup_events` de boto3, la construcción de líneas base estadísticas de actividad normal de API y la detección de anomalías como orígenes de eventos inusuales, anomalías geográficas, llamadas de API de alta frecuencia y patrones de uso de API por primera vez que indican credenciales comprometidas o amenazas internas.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar anomalías en AWS CloudTrail
- Al crear reglas de detección o consultas de cacería de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Python 3.9+ con la biblioteca `boto3`
- Credenciales de AWS con permisos de lectura de CloudTrail (cloudtrail:LookupEvents)
- Comprensión de AWS IAM y patrones comunes de API
- CloudTrail habilitado en la cuenta de AWS objetivo (eventos de administración como mínimo)

## Pasos

### Paso 1: Consultar Eventos de CloudTrail
Usa lookup_events del cliente de CloudTrail en boto3 para recuperar la actividad reciente de la API con paginación.

### Paso 2: Construir Línea Base de Actividad
Agrega eventos por usuario, IP de origen, origen del evento y nombre del evento para establecer patrones de comportamiento normal.

### Paso 3: Detectar Anomalías
Marca patrones inusuales: nuevos orígenes de eventos por usuario, llamadas de API por primera vez, cambios geográficos de IP, tasas altas de error y uso de APIs sensibles (cambios de políticas de IAM, KMS y S3).

### Paso 4: Generar Informe de Detección
Produce un informe JSON con puntuaciones de anomalía, los principales usuarios sospechosos y acciones recomendadas de investigación.

## Salida Esperada

Informe JSON con estadísticas de eventos, desviaciones de la línea base, usuarios/IPs anómalos, llamadas a APIs sensibles y análisis de tasas de error.
