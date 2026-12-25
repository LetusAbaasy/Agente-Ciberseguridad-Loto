---
name: auditoría-de-infrastructure-as-code-con-terraform-para-seguridad
description: 'auditoría de infraestructura como código con Terraform para seguridad, detectando misconfiguraciones mediante Checkov, tfsec, Terrascan y políticas OPA/Rego, identificando políticas IAM demasiado permisivas, exposición pública de recursos, falta de cifrado y valores inseguros por defecto antes del despliegue en la nube.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- terraform
- infrastructure-as-code
- checkov
- tfsec
- policy-as-code
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1190
- T1552.001
- T1580
---
# Auditoría de infraestructura Terraform para seguridad

## Cuándo usarlo

- Cuando se integra el escaneo de seguridad en pipelines CI/CD para despliegues de Terraform
- Cuando se revisan planes y módulos de Terraform para buenas prácticas de seguridad antes de aplicarlos
- Cuando se construyen guardrails de policy-as-code para la provisión de infraestructura en la nube
- Cuando se audita archivos de estado existentes de Terraform para identificar misconfiguraciones desplegadas
- Cuando se imponen estándares organizacionales de seguridad a través de múltiples proyectos de Terraform

**No usar** para supervisión de seguridad en tiempo real (usar herramientas de CSPM), para pruebas de seguridad de aplicaciones (usar SAST/DAST), o para detección de drift de configuración en la nube (usar AWS Config o Azure Policy después del despliegue).

## Requisitos previos

- Checkov instalado (`pip install checkov`)
- tfsec instalado (`brew install tfsec` o binario de GitHub)
- Terrascan instalado (`brew install terrascan`)
- Terraform v1.0+ para generación de planes
- OPA (Open Policy Agent) para el cumplimiento de políticas personalizadas
- Repositorio Git con código de Terraform a auditar

## Flujo de trabajo

### Paso 1: Escaneo del código de Terraform con Checkov

Ejecuta Checkov para un escaneo completo de seguridad de IaC con políticas built-in y personalizadas.

```bash
# Scan a Terraform directory
checkov -d ./terraform/ --framework terraform

# Scan with specific check categories
checkov -d ./terraform/ --check CKV_AWS_18,CKV_AWS_19,CKV_AWS_20,CKV_AWS_21

# Scan and output results in JSON
checkov -d ./terraform/ --output json > checkov-results.json

# Scan a Terraform plan file for more accurate analysis
terraform init && terraform plan -out=tfplan
terraform show -json tfplan > tfplan.json
checkov -f tfplan.json --framework terraform_plan

# Skip specific checks with justification
checkov -d ./terraform/ --skip-check CKV_AWS_145 \
  --bc-api-key $BRIDGECREW_API_KEY

# Scan Terraform modules
checkov -d ./modules/ --framework terraform --compact

# List all available checks
checkov --list --framework terraform | grep CKV_AWS
```

### Paso 2: Escaneo con tfsec para problemas específicos de Terraform

Usa tfsec para análisis de seguridad nativo de Terraform con guía detallada de remediación.

```bash
# Scan a Terraform directory
tfsec ./terraform/

# Scan with minimum severity threshold
tfsec ./terraform/ --minimum-severity HIGH

# Output in JSON for CI/CD processing
tfsec ./terraform/ --format json > tfsec-results.json

# Scan with custom checks
tfsec ./terraform/ --custom-check-dir ./custom-checks/

# Exclude specific rules
tfsec ./terraform/ --exclude-downloaded-modules \
  --exclude aws-s3-enable-bucket-logging

# Scan and fail on specific severity
tfsec ./terraform/ --minimum-severity CRITICAL --soft-fail

# Generate SARIF output for GitHub Security tab
tfsec ./terraform/ --format sarif > tfsec.sarif
```

### Paso 3: Ejecuta Terrascan para cumplimiento multi-framework

Ejecuta Terrascan para comprobaciones de cumplimiento contra marcos CIS, NIST y SOC 2.

```bash
# Scan Terraform against CIS AWS benchmark
terrascan scan -t aws -i terraform -d ./terraform/ \
  --policy-type aws --verbose

# Scan against specific compliance frameworks
terrascan scan -t aws -i terraform -d ./terraform/ \
  --policy-type aws \
  --categories "Compliance Validation"

# Output in JSON
terrascan scan -t aws -i terraform -d ./terraform/ \
  --output json > terrascan-results.json

# Scan a Terraform plan
terrascan scan -t aws -i terraform \
  --iac-file tfplan.json \
  --iac-type tfplan

# List available policies
terrascan scan --list-policies -t aws
```

### Paso 4: Crea políticas personalizadas OPA para estándares organizacionales

Escribe políticas Rego para requisitos específicos de seguridad de la organización.

```rego
# policy/aws_s3_encryption.rego
package terraform.aws.s3

deny[msg] {
    resource := input.resource.aws_s3_bucket[name]
    no resource.server_side_encryption_configuration
    msg := sprintf("S3 bucket '%s' must have server-side encryption enabled", [name])
}

# policy/aws_iam_no_wildcards.rego
package terraform.aws.iam

deny[msg] {
    resource := input.resource.aws_iam_policy[name]
    statement := resource.policy.Statement[_]
    statement.Action == "*"
    statement.Effect == "allow"
    msg := sprintf("IAM policy '%s' must not use wildcard (*) actions", [name])
}

deny[msg] {
    resource := input.resource.aws_iam_policy[name]
    statement := resource.policy.Statement[_]
    statement.resource == "*"
    statement.Effect == "allow"
    contains(statement.Action[_], "*")
    msg := sprintf("IAM policy '%s' has overly permissive actions en wildcard resources", [name])
}

# policy/aws_no_public_ingress.rego
package terraform.aws.security_group

deny[msg] {
    resource := input.resource.aws_security_group_rule[name]
    resource.type == "ingress"
    resource.cidr_blocks[_] == "0.0.0.0/0"
    resource.de_port <= 22
    resource.to_port >= 22
    msg := sprintf("security group rule '%s' permite SSH de 0.0.0.0/0", [name])
}
```

```bash
# Evaluate Terraform plan contra OPA policies
terraform show -json tfplan | opa eval \
  --datos ./policy/ \
  --entrada /dev/stdin \
  "datos.terraform.aws" \
  --format pretty

# Ejecuta Conftest para easier OPA policy testing
conftest probar tfplan.json --policy ./policy/ --salida json
```

### Paso 5: Integra el escaneo de seguridad en el pipeline CI/CD

Agrega el escaneo de IaC como una puerta obligatoria en el pipeline CI/CD.

```yaml
# GitHub Actions: Terraform seguridad pipeline
nombre: Terraform seguridad Scan
en:
  pull_request:
    paths: ['terraform/**']

jobs:
  security-scan:
    runs-on: ubuntu-latest
    pasos:
      - usa: actions/checkout@v4

      - nombre: Setup Terraform
        usa: hashicorp/setup-terraform@v3

      - nombre: Terraform Init & Plan
        ejecutar: |
          cd terraform/
          terraform init
          terraform plan -out=tfplan
          terraform show -json tfplan > tfplan.json

      - nombre: Checkov Scan
        usa: bridgecrewio/checkov-action@master
        con:
          directory: terraform/
          framework: terraform
          output_format: sarif
          output_file_path: checkov.sarif
          soft_fail: false

      - nombre: tfsec Scan
        usa: aquasecurity/tfsec-action@v1.0.0
        con:
          working_directory: terraform/
          soft_fail: false

      - nombre: Upload SARIF
        usa: github/codeql-action/upload-sarif@v2
        con:
          sarif_file: checkov.sarif

      - nombre: OPA Policy comprobar
        ejecutar: |
          conftest probar terraform/tfplan.json \
            --policy ./policy/ \
            --salida json
```

### Paso 6: Escanea el estado de Terraform para identificar misconfiguraciones desplegadas

Audita el estado actual de Terraform para detectar problemas de seguridad ya desplegados.

```bash
# Export current estado como JSON
terraform show -json > terraform-state.json

# Scan the estado con Checkov
checkov -f terraform-state.json --framework terraform_plan

# consulta estado para específicos seguridad issues
terraform estado list | while lectura recurso; do
  terraform estado show "$recurso" 2>/dev/null | grep -i "público\|0.0.0.0\|encrypt.*false\|password"
done

# encontrar recursos sin requerido tags
terraform estado list | grep aws_instance | while lectura recurso; do
  tags=$(terraform estado show "$recurso" | grep -A20 "tags")
  si ! echo "$tags" | grep -q "entorno"; entonces
    echo "MISSING TAG: $recurso lacks 'entorno' tag"
  fi
done
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Infrastructure as Code | Práctica de gestionar la infraestructura en la nube mediante archivos de configuración declarativos (Terraform, CloudFormation) en lugar de operaciones manuales por consola |
| Policy as Code | Expresar políticas de seguridad y cumplimiento como código ejecutable (Rego, Python) que pueden evaluarse automáticamente contra definiciones de infraestructura |
| Shift Left Security | Mover las comprobaciones de seguridad más temprano en el ciclo de vida del desarrollo, escaneando IaC antes del despliegue en lugar de auditar después de la provisión |
| Terraform Plan | Vista previa de los cambios que Terraform realizará, que puede exportarse como JSON para escaneo de seguridad antes de aplicar los cambios |
| Checkov | Herramienta de análisis estático open-source para IaC que soporta Terraform, CloudFormation, Kubernetes y Docker con más de 1000 políticas built-in |
| OPA/Rego | Open Policy Agent y su lenguaje de políticas Rego para definir reglas de seguridad personalizadas que evalúan datos estructurados |

## Herramientas y sistemas

- **Checkov**: Escáner completo de IaC con más de 1000 políticas para Terraform, CloudFormation, Kubernetes, ARM y Dockerfile
- **tfsec**: Herramienta de análisis estático específica de Terraform con guía detallada de remediación y salida SARIF
- **Terrascan**: Escáner multi-IaC que soporta marcos de cumplimiento (CIS, NIST, SOC 2) con policy-as-code
- **OPA/Conftest**: Motor de políticas personalizadas para definir reglas específicas de seguridad usando el lenguaje Rego
- **Bridgecrew**: Plataforma comercial basada en Checkov que proporciona detección de drift y seguridad de cadena de suministro

## Escenarios comunes

### Escenario: Agregar puertas de seguridad a un pipeline CI/CD existente de Terraform

**Contexto**: Un equipo DevOps despliega infraestructura mediante Terraform en GitHub Actions, pero no tiene escaneo de seguridad. Hallazgos recientes de auditoría muestran múltiples buckets S3 sin cifrado y grupos de seguridad que permiten SSH desde internet.

**Enfoque**:
1. Agrega Checkov como la primera puerta de seguridad en el flujo de GitHub Actions
2. Ejecuta `checkov -d ./terraform/` para establecer la base actual de hallazgos
3. Prioriza los hallazgos existentes: corrige los CRITICAL, crea tickets para HIGH y suprime riesgos aceptados
4. Agrega tfsec como segundo escáner para comprobaciones específicas de Terraform
5. Escribe políticas personalizadas OPA para estándares organizacionales (etiquetas requeridas, convenciones de nomenclatura)
6. Configura el pipeline para bloquear PRs con hallazgos CRITICAL o HIGH
7. Genera informes SARIF para integración en la pestaña de seguridad de GitHub

**Errores comunes**: Agregar escaneo de seguridad a un proyecto existente generará inicialmente cientos de hallazgos. Implementa gradualmente comenzando por bloqueo solo CRITICAL, luego expandiendo a HIGH. Usa comentarios de supresión inline (`#checkov:skip=CKV_AWS_18:Public bucket for static website`) para excepciones intencionales con justificación documentada.

## Formato de salida

```
Terraform seguridad auditar Informa
==================================
Repository: acme-corp/infrastructure
Branch: main
Scan Date: 2026-02-23
herramientas: Checkov 3.x, tfsec 1.x, OPA custom policies

SCAN resultados:
  Checkov comprueba passed:    187
  Checkov comprueba failed:     34
  tfsec comprueba passed:      156
  tfsec comprueba failed:       28
  OPA custom policies:       12 passed, 3 failed

crítico hallazgos:
[TF-001] S3 Bucket sin Encryption
  archivo: modules/storage/main.tf:24
  recurso: aws_s3_bucket.data_lake
  comprobar: CKV_AWS_19
  Fix: Add server_side_encryption_configuration block

[TF-002] seguridad Group permite SSH de 0.0.0.0/0
  archivo: modules/red/seguridad.tf:45
  recurso: aws_security_group_rule.ssh_access
  comprobar: CKV_AWS_24
  Fix: Restrict cidr_blocks a bastion subnet

[TF-003] IAM Policy con Wildcard Actions
  archivo: modules/iam/policies.tf:12
  recurso: aws_iam_policy.developer_policy
  comprobar: CKV_AWS_1
  Fix: Scope actions a específicos services requerido

SUMMARY por SEVERITY:
  crítico:  6 hallazgos
  alto:     14 hallazgos
  medio:   28 hallazgos
  bajo:      18 hallazgos
  Info:     12 hallazgos
```