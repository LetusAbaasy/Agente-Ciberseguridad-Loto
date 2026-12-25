---
name: implementing-cloud-workload-protection
description: 'Implementa protección de cargas de trabajo en la nube usando boto3
  y las APIs de google-cloud para monitoreo de seguridad en tiempo de ejecución,
  detección de anomalías de procesos y verificación de integridad de archivos en instancias
  EC2/GCE. Escanea en busca de criptominería, reverse shells y binarios no autorizados.
  Usar al construir controles de seguridad en tiempo de ejecución para cargas de
  cómputo en la nube.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- cwpp
- workload-protection
- boto3
- runtime-security
- process-anomaly-detection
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
- T1071
---

# Implementar Protección de Cargas de Trabajo en la Nube


## Cuándo Usar

- Al desplegar o configurar capacidades de protección de cargas de trabajo en la nube en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Familiaridad con conceptos y herramientas de seguridad en la nube
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Instrucciones

Monitorea las cargas de trabajo en la nube en busca de amenazas en tiempo de ejecución revisando listas de procesos, conexiones de red, integridad de archivos y anomalías de utilización de recursos.

```python
import boto3

ssm = boto3.client("ssm")
# Run command on EC2 instances to check for suspicious processes
response = ssm.send_command(
    InstanceIds=["i-1234567890abcdef0"],
    DocumentName="AWS-RunShellScript",
    Parameters={"commands": ["ps aux | grep -E 'xmrig|minerd|cryptonight'"]},
)
```

Áreas clave de protección:
1. Monitoreo de procesos para criptomineros y reverse shells
2. Monitoreo de integridad de archivos críticos del sistema
3. Auditoría de conexiones de red para callbacks de C2
4. Detección de anomalías en la utilización de recursos (picos de CPU)
5. Detección de binarios no autorizados mediante comparación de hashes

## Ejemplos

```python
# Check for unauthorized outbound connections
ssm.send_command(
    InstanceIds=instances,
    DocumentName="AWS-RunShellScript",
    Parameters={"commands": ["ss -tlnp | grep ESTABLISHED"]},
)
```
