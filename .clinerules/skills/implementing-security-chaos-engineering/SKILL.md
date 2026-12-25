---
name: implementando-ingenieria-del-caos-de-seguridad
description: 'Implementa experimentos de ingeniería del caos de seguridad que deshabilitan o degradan
  deliberadamente controles de seguridad para verificar capacidades de detección y respuesta.
  Prueba escenarios de omisión de WAF, eliminación de reglas de firewall, interrupción de pipelines de registros
  y desactivación de EDR mediante boto3 y subprocess. Úsalo al validar la cobertura de detección
  y la resiliencia del SOC.

  '
domain: cybersecurity
subdomain: security-operations
tags:
- security-chaos-engineering
- detection-validation
- resilience-testing
- control-validation
- security-operations
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1027
- T1070
---


# Implementación de ingeniería del caos de seguridad


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de ingeniería del caos de seguridad en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Diseña y ejecuta experimentos de caos de seguridad que interrumpan intencionalmente controles de seguridad para verificar que los sistemas de detección, alerta y respuesta funcionen correctamente.

```python
# Example: Verify detection when a security group is opened
import boto3
ec2 = boto3.client("ec2")

# Chaos experiment: temporarily add 0.0.0.0/0 rule
ec2.authorize_security_group_ingress(
    GroupId="sg-12345",
    IpProtocol="tcp", FromPort=22, ToPort=22,
    CidrIp="0.0.0.0/0",
)
# Verify: does GuardDuty/Config alert fire within SLA?
# Rollback: remove the rule after verification
```

Experimentos clave:
1. Abrir un grupo de seguridad y verificar las alertas de AWS Config Rules
2. Deshabilitar CloudTrail y verificar el tiempo de detección
3. Crear un usuario administrador en IAM y verificar que se dispare la alerta
4. Simular un fallo en el pipeline de registros y comprobar brechas de monitoreo
5. Desplegar un hash de malware de prueba y verificar la respuesta del EDR

## Ejemplos

```python
# Rollback function for safe experiment execution
def run_experiment(setup_fn, verify_fn, rollback_fn, timeout=300):
    try:
        setup_fn()
        result = verify_fn(timeout)
    finally:
        rollback_fn()
    return result
```