---
name: enumeracion-de-cuentas-aws-con-scoutsuite
description: Ejecute la herramienta de código abierto y sin agente ScoutSuite (mediante pip install y el CLI `scout`) contra una cuenta de AWS para enumerar recursos entre servicios, identificar configuraciones erróneas y generar un informe HTML interactivo de seguridad. Úsese al evaluar la postura general de seguridad de una cuenta de AWS con credenciales IAM de solo lectura, como durante una auditoría de seguridad en la nube o una revisión de cumplimiento.
domain: cybersecurity
subdomain: cloud-security
tags:
- aws
- scoutsuite
- seguridad-en-la-nube
- enumeracion
- configuracion-erronea
- auditoria-de-seguridad
- cspm
- nccgroup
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
---

# Enumeración de cuentas AWS con ScoutSuite

## Descripción general

ScoutSuite es una herramienta de auditoría de seguridad multinube de código abierto desarrollada por NCC Group que permite evaluar de forma integral la postura de seguridad de entornos AWS. Consulta las APIs de AWS para recopilar datos de configuración en todos los servicios, almacena los resultados localmente y genera informes HTML interactivos que destacan las áreas de alto riesgo. ScoutSuite no requiere agentes y funciona analizando cómo se configuran, acceden y monitorean los recursos en la nube.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren enumeración de cuentas de AWS con ScoutSuite.
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados.
- Al ejecutar pruebas de seguridad programadas o actividades de auditoría.
- Al validar controles de seguridad mediante pruebas prácticas.

## Requisitos previos

- Python 3.6 o superior instalado.
- AWS CLI configurado con las credenciales IAM apropiadas.
- Permisos IAM de solo lectura en los servicios de AWS objetivo (se recomienda la política administrada `SecurityAudit`).
- Gestor de paquetes `pip` para instalar ScoutSuite.
- Acceso de red a los puntos finales de la API de AWS.

## Instalación y configuración

### Instalar ScoutSuite

```bash
pip install scoutsuite
```

### Verificar la instalación

```bash
scout --version
```

### Configurar credenciales de AWS

```bash
aws configure
# Or use environment variables:
export AWS_ACCESS_KEY_ID=<your-key>
export AWS_SECRET_ACCESS_KEY=<your-secret>
export AWS_DEFAULT_REGION=us-east-1
```

### Política IAM requerida

Adjunte las políticas administradas por AWS `SecurityAudit` y `ViewOnlyAccess` al usuario o rol de IAM que ejecute ScoutSuite. Para un escaneo exhaustivo, puede ser necesaria una política personalizada:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "acm:Describe*",
        "acm:List*",
        "cloudformation:Describe*",
        "cloudformation:Get*",
        "cloudformation:List*",
        "cloudtrail:Describe*",
        "cloudtrail:Get*",
        "cloudtrail:List*",
        "cloudwatch:Describe*",
        "cloudwatch:Get*",
        "cloudwatch:List*",
        "config:Describe*",
        "config:Get*",
        "config:List*",
        "dynamodb:Describe*",
        "dynamodb:List*",
        "ec2:Describe*",
        "ec2:Get*",
        "elasticloadbalancing:Describe*",
        "iam:Generate*",
        "iam:Get*",
        "iam:List*",
        "iam:Simulate*",
        "kms:Describe*",
        "kms:Get*",
        "kms:List*",
        "lambda:Get*",
        "lambda:List*",
        "logs:Describe*",
        "logs:Get*",
        "rds:Describe*",
        "rds:List*",
        "redshift:Describe*",
        "route53:Get*",
        "route53:List*",
        "s3:Get*",
        "s3:List*",
        "ses:Get*",
        "ses:List*",
        "sns:Get*",
        "sns:List*",
        "sqs:Get*",
        "sqs:List*",
        "ssm:Describe*",
        "ssm:Get*",
        "ssm:List*"
      ],
      "Resource": "*"
    }
  ]
}
```

## Ejecución de ScoutSuite

### Escaneo completo de AWS

```bash
scout aws
```

### Escanear solo servicios específicos

```bash
scout aws --services s3 iam ec2 rds
```

### Escanear regiones específicas

```bash
scout aws --regions us-east-1 us-west-2 eu-west-1
```

### Usar un rol asumido para escaneo entre cuentas

```bash
scout aws --profile target-account-profile
```

### Excluir servicios específicos del escaneo

```bash
scout aws --skip iam ec2
```

### Especificar directorio de salida

```bash
scout aws --report-dir /tmp/scoutsuite-reports/
```

## Análisis del informe

ScoutSuite genera un informe HTML interactivo almacenado localmente. El informe incluye:

1. **Panel principal (Dashboard)**: descripción general de los hallazgos por severidad (peligro, advertencia, correcto).
2. **Hallazgos por servicio**: agrupados por servicio de AWS (IAM, S3, EC2, RDS, etc.).
3. **Verificaciones basadas en reglas**: cada hallazgo se asigna a una regla de buenas prácticas de seguridad.
4. **Inventario de recursos**: listado completo de los recursos enumerados.

### Áreas clave a revisar en el informe

| Servicio | Verificaciones críticas |
|----------|-------------------------|
| IAM | MFA en cuenta raíz, política de contraseñas, credenciales sin usar, políticas con privilegios excesivos. |
| S3 | Buckets públicos, buckets sin cifrar, versionado deshabilitado, registro de acceso deshabilitado. |
| EC2 | Grupos de seguridad con `0.0.0.0/0`, volúmenes EBS sin cifrar, direcciones IP públicas. |
| RDS | Accesibilidad pública, bases de datos sin cifrar, retención de copias de seguridad. |
| CloudTrail | Registro deshabilitado, validación de archivos de registro, multirregión deshabilitada. |
| Lambda | Acceso público, secretos en variables de entorno, configuración de VPC. |

## Interpretación de hallazgos

### Niveles de severidad

- **Danger (Rojo)**: problemas críticos de seguridad que requieren remediación inmediata (p. ej., buckets de S3 con acceso público de escritura).
- **Warning (Naranja)**: hallazgos de riesgo moderado que deberían atenderse (p. ej., claves de acceso IAM sin usar).
- **Good (Verde)**: buenas prácticas de seguridad configuradas correctamente.

### Hallazgos comunes de alto riesgo

1. **Cuenta raíz de IAM sin MFA**: la cuenta raíz de AWS no tiene habilitada la autenticación multifactor.
2. **Política de bucket S3 permite acceso público**: políticas de bucket con `Principal` establecido en `"*"`.
3. **Grupo de seguridad permite SSH sin restricciones**: regla de entrada que permite `0.0.0.0/0` en el puerto 22.
4. **CloudTrail no habilitado en todas las regiones**: brechas en el registro de auditoría permiten actividad API no monitoreada.
5. **Instancia RDS accesible públicamente**: puntos finales de base de datos accesibles desde Internet.

## Flujo de trabajo de remediación

1. Ejecutar el escaneo de ScoutSuite para establecer una línea base.
2. Exportar los hallazgos y priorizarlos por severidad.
3. Crear tickets de remediación para los hallazgos de peligro y advertencia.
4. Implementar correcciones (actualizar grupos de seguridad, habilitar cifrado, restringir acceso).
5. Volver a ejecutar ScoutSuite para verificar la remediación.
6. Programar escaneos regulares (semanalmente o después de cambios de infraestructura).

## Integración con CI/CD

```bash
# Run ScoutSuite in CI/CD pipeline and fail on danger findings
scout aws --services s3 iam ec2 --no-browser --report-dir ./scout-report/

# Parse results programmatically
python -c "
import json
with open('./scout-report/scoutsuite-results/scoutsuite_results.json') as f:
    results = json.load(f)
    for service in results.get('services', {}):
        findings = results['services'][service].get('findings', {})
        for finding_id, finding in findings.items():
            if finding.get('flagged_items', 0) > 0 and finding.get('level') == 'danger':
                print(f'CRITICAL: {finding_id} - {finding.get(\"description\", \"\")}')
"
```

## Capacidad multinube

ScoutSuite admite múltiples proveedores de nube mediante el mismo framework:

```bash
# Azure
scout azure --cli

# GCP
scout gcp --user-account

# AWS with specific profile
scout aws --profile production
```

## Referencias

- Repositorio de ScoutSuite en GitHub: https://github.com/nccgroup/ScoutSuite
- Lista de verificación de auditoría de seguridad de AWS
- CIS AWS Foundations Benchmark
- Pilar de seguridad de AWS Well-Architected
