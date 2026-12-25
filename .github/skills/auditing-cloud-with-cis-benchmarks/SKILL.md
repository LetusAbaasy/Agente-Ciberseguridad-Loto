---
name: auditoría-cloud-con-cis-benchmarks
description: auditar AWS, Azure, y GCP entornos contra los CIS Foundations Benchmarks mediante ejecuciones automatizadas de escaneo con herramientas como Prowler y ScoutSuite, interpretar controles fallidos y rastrear la remediación para cumplimiento continuo. Usa cuando se realice una auditoría de seguridad en la nube, validando el cumplimiento de los benchmarks CIS (CIS v5 AWS, v4 Azure, v4 GCP), o al establecer supervisión continua del cumplimiento en la nube.
domain: ciberseguridad
subdomain: seguridad-en-nube
tags:
- cis-benchmarks
- auditoría-en-nube
- evaluación-de-cumplimiento
- prowler
- endurecimiento-seguro
nist_ai_rmf:
- GOVERN-1.1
- GOVERN-4.2
- MAP-2.3
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1098.003
- T1685.002
- T1580
---
# Auditoría en la nube con CIS Benchmarks

## Cuándo usarlo

- Cuando se realice auditorías iniciales de seguridad en entornos en la nube contra benchmarks estándar del sector
- Cuando se prepare para auditores SOC 2, ISO 27001 o regulaciones que requieran referencia a controles CIS
- Cuando se establezca una base de seguridad medible para nuevas cuentas o suscripciones en la nube
- Cuando se rastree la mejora del cumplimiento con reevaluaciones periódicas
- Cuando se evalúe la postura de seguridad de entornos en la nube adquiridos o heredados

**No usar** para detección automatizada de amenazas en tiempo real (ver detectando-amenzas-en-la-nube-con-guardduty), para pruebas de penetración a nivel de aplicación (ver realizando-pruebas-de-penetran-ción-en-la-nube), o para marcos regulatorios no basados en CIS (consultar archivos específicos de habilidades regulares).

## Requisitos previos

- Acceso solo de lectura a las cuentas objetivo en la nube (política AWS SecurityAudit, rol Azure Reader, rol GCP Viewer)
- Herramientas como Prowler, ScoutSuite o herramientas CSPM nativas instaladas y configuradas
- Conocimiento de la estructura del benchmark CIS: secciones, controles, perfiles (nivel 1 y nivel 2)
- Acceso a remediación para implementar correcciones (separado de las credenciales utilizadas para auditar)

## Flujo de trabajo

### Paso 1: Seleccionar la versión adecuada del CIS Benchmark

Elegir la versión correcta del benchmark para cada proveedor en la nube. Las versiones actuales, como de 2025, incluyen el CIS AWS Foundations Benchmark v5.0, el CIS Azure Foundations Benchmark v4.0 y el CIS GCP Foundations Benchmark v4.0.

```
CIS Benchmark Coverage Areas:
+-------------------+-------------------------+------------------------+
| Section           | AWS v5.0                | Azure v4.0             |
+-------------------+-------------------------+------------------------+
| Identity & Access | IAM policies, MFA, root | Azure AD, RBAC, PIM    |
| Logging           | CloudTrail, Config      | Activity Log, Diag     |
| Monitoring        | CloudWatch alarms       | Defender, Sentinel     |
| Networking        | VPC, SG, NACLs         | NSG, ASG, Firewall     |
| Storage           | S3 encryption, access   | Storage encryption     |
| Database          | RDS encryption          | SQL TDE, auditing      |
+-------------------+-------------------------+------------------------+

CIS Profile Levels:
  Level 1: Practical security settings that can be implemented without significant
           performance impact or reduced functionality
  Level 2: Defense-in-depth settings that may reduce functionality or require
           additional planning for implementation
```

### Paso 2: Ejecutar evaluación automatizada con Prowler

Ejecutar escaneos completos del benchmark CIS mediante Prowler para la evaluación automatizada de controles en AWS, Azure y GCP.

```bash
# AWS CIS v5.0 assessment
prowler aws \
  --compliance cis_5.0_aws \
  --profile audit-account \
  --output-formats json-ocsf,html,csv \
  --output-directory ./cis-audit-$(date +%Y%m%d)

# Azure CIS v4.0 assessment
prowler azure \
  --compliance cis_4.0_azure \
  --subscription-ids "sub-id-1,sub-id-2" \
  --output-formats json-ocsf,html,csv \
  --output-directory ./cis-audit-azure-$(date +%Y%m%d)

# GCP CIS v4.0 assessment
prowler gcp \
  --compliance cis_4.0_gcp \
  --project-ids "project-1,project-2" \
  --output-formats json-ocsf,html,csv \
  --output-directory ./cis-audit-gcp-$(date +%Y%m%d)

# Multi-account AWS scan using ScoutSuite
scout suite aws \
  --profile audit-account \
  --report-dir ./scout-report \
  --ruleset cis-5.0 \
  --force
```

### Paso 3: Interpretar resultados y priorizar remediación

Analizar los resultados de la auditoría por sección y severidad. Priorizar primero los controles de nivel 1, ya que representan la higiene básica de seguridad, luego abordar los controles de nivel 2 para una defensa en profundidad.

```bash
# Parse Prowler results for failed controls
cat ./cis-audit-*/prowler-output-*.json | \
  jq '[.[] | select(.StatusExtended == "FAIL")] | group_by(.CheckID) |
  map({control: .[0].CheckID, description: .[0].CheckTitle,
  failed_resources: length, severity: .[0].Severity}) |
  sort_by(-.failed_resources)'

# Generate compliance score by section
cat ./cis-audit-*/prowler-output-*.json | \
  jq 'group_by(.Section) | map({
    section: .[0].Section,
    total: length,
    passed: [.[] | select(.StatusExtended == "PASS")] | length,
    failed: [.[] | select(.StatusExtended == "FAIL")] | length,
    score: (([.[] | select(.StatusExtended == "PASS")] | length) / length * 100 | round)
  })'
```

### Paso 4: Remediar controles críticos y altos

Abordar los controles fallidos comenzando por los elementos con mayor impacto. Utilizar AWS Config, Azure Policy o Terraform para aplicar correcciones de forma sistemática.

```bash
# CIS 1.4: Ensure no root account access key exists
aws iam list-access-keys --user-name root
# If keys exist, delete them
aws iam delete-access-key --user-name root --access-key-id AKIAEXAMPLE

# CIS 2.1.1: Ensure S3 bucket default encryption is enabled
for bucket in $(aws s3api list-buckets --query 'Buckets[*].Name' --output text); do
  aws s3api put-bucket-encryption --bucket "$bucket" \
    --server-side-encryption-configuration '{
      "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
    }' 2>/dev/null && echo "Encrypted: $bucket" || echo "FAILED: $bucket"
done

# CIS 3.1: Ensure CloudTrail is enabled in all regions
aws cloudtrail create-trail \
  --name organization-trail \
  --s3-bucket-name cloudtrail-logs-bucket \
  --is-multi-region-trail \
  --enable-log-file-validation \
  --kms-key-id arn:aws:kms:us-east-1:123456789012:key/key-id

aws cloudtrail start-logging --name organization-trail

# CIS 4.x: Configure CloudWatch metric filters and alarms
aws logs put-metric-filter \
  --log-group-name CloudTrail/DefaultLogGroup \
  --filter-name UnauthorizedAPICalls \
  --filter-pattern '{ ($.errorCode = "*UnauthorizedAccess*") || ($.errorCode = "AccessDenied*") }' \
  --metric-transformations metricName=UnauthorizedAPICalls,metricNamespace=CISBenchmark,metricValue=1
```

### Paso 5: Establecer supervisión continua del cumplimiento

Implementar supervisión automatizada del cumplimiento para detectar desviaciones en la configuración entre auditorías periódicas. Utilizar AWS Security Hub, Azure Policy o GCP Security Command Center.

```bash
# AWS: Enable CIS v5.0 in Security Hub
aws securityhub batch-enable-standards \
  --standards-subscription-requests '[
    {"StandardsArn": "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/5.0.0"}
  ]'

# Azure: Assign CIS benchmark policy initiative
az policy assignment create \
  --name cis-azure-benchmark \
  --scope "/subscriptions/<sub-id>" \
  --policy-set-definition "1a5bb27d-173f-493e-9568-eb56638dbd0e" \
  --params '{"effect": {"value": "AuditIfNotExists"}}'

# Schedule periodic Prowler assessments
# Run weekly via cron or CI/CD pipeline
0 2 * * 1 prowler aws --compliance cis_5.0_aws --output-formats csv --output-directory /opt/audits/weekly-$(date +\%Y\%m\%d)
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| CIS Benchmark | Directrices prescriptivas de configuración de seguridad desarrolladas por el Centro para la Seguridad en Internet mediante consenso comunitario |
| Perfil nivel 1 | Controles prácticos de seguridad implementables sin impacto significativo en rendimiento o funcionalidad, representando higiene de seguridad |
| Perfil nivel 2 | Controles de defensa en profundidad que pueden restringir la funcionalidad y requieren planificación cuidadosa antes de su implementación |
| Benchmark Foundations | Benchmark CIS específico para proveedores de nube cubriendo IAM, registro, supervisión, red y seguridad de almacenamiento |
| ID de control | Identificador numérico único para cada recomendación del CIS (por ejemplo, 1.4 para la verificación de acceso root con clave, 2.1.1 para cifrado S3) |
| Puntuación de cumplimiento | Porcentaje de controles CIS en estado aprobado, rastreado con el tiempo para medir la mejora de la postura de seguridad |
| Evaluación automatizada | Evaluación impulsada por herramientas de los controles del CIS mediante APIs de proveedores de nube para verificar configuraciones de recursos contra requisitos del benchmark |
| Procedimiento de remediación ejecutable | Procedimiento documentado paso a paso para corregir un control específico fallido del CIS, incluyendo comprobaciones previas y validación |

## Herramientas & sistemas

- **Prowler**: Herramienta de seguridad en la nube open-source que realiza más de 300 comprobaciones, incluidas evaluaciones de benchmarks CIS para AWS, Azure y GCP
- **ScoutSuite**: Herramienta de auditoría de seguridad multi-nube con conjuntos de reglas del benchmark CIS generando informes HTML
- **AWS Security Hub**: Servicio nativo de AWS que apoya el CIS AWS Foundations Benchmark como estándar de seguridad
- **Azure Policy**: Servicio de gobernanza con iniciativas de políticas integradas del benchmark CIS para supervisión automatizada del cumplimiento
- **GCP Security Command Center**: Servicio nativo de GCP que evalúa configuraciones contra el CIS GCP Foundations Benchmark

## Escenarios comunes

### Escenario: Evaluación previa al CIS para certificación SOC 2

**Contexto**: Una empresa SaaS que busca la certificación SOC 2 Type II necesita demostrar controles de seguridad en la nube alineados con benchmarks CIS. El auditor requiere evidencia de supervisión continua del cumplimiento a través de 45 cuentas AWS.

**Enfoque**:
1. Ejecutar una evaluación CIS v5.0 mediante Prowler en todas las 45 cuentas para establecer la puntuación base de cumplimiento
2. Exportar resultados a CSV y categorizar los fallos por sección (IAM, Registro, Supervisión, Red)
3. Mapear cada control del CIS al criterio pertinente de los Trust Services Criteria de SOC 2 (CC6.1, CC6.6, CC7.1, etc.)
4. Remediar todos los controles fallidos de nivel 1 en 30 días y los de nivel 2 en 60 días
5. Habilitar el CIS v5.0 en AWS Security Hub para supervisión continua y detección automatizada de desviaciones
6. Generar informes semanales de cumplimiento mostrando la trayectoria de mejora para el auditor
7. Documentar excepciones para controles intencionalmente no implementados con justificación de aceptación de riesgo

**Errores comunes**: Remediar controles sin probar primero en un entorno de pruebas puede romper cargas de trabajo en producción. Ignorar completamente los controles de nivel 2 debilita la narrativa del auditor incluso si no son estrictamente requeridos.

## Formato de salida

```
CIS Benchmark Audit Report
============================
Cloud Provider: AWS
Benchmark Version: CIS AWS Foundations Benchmark v5.0
Accounts Assessed: 45
Assessment Date: 2025-02-23
Tool: Prowler v4.3.0

OVERALL COMPLIANCE SCORE: 74%

COMPLIANCE BY SECTION:
  1. Identity and Access Management:  68% (41/60 controls passed)
  2. Storage:                         82% (28/34 controls passed)
  3. Logging:                         91% (20/22 controls passed)
  4. Monitoring:                      55% (18/33 controls passed)
  5. Networking:                      78% (32/41 controls passed)

TOP FAILED CONTROLS (by affected accounts):
  [1.4]   Root account has active access keys           - 3/45 accounts
  [1.5]   MFA not enabled for root account              - 2/45 accounts
  [2.1.1] S3 default encryption not enabled             - 12/45 accounts
  [3.1]   CloudTrail not multi-region                   - 8/45 accounts
  [4.3]   No alarm for root account usage               - 28/45 accounts
  [5.1]   VPC flow logs not enabled                     - 15/45 accounts
  [5.4]   Security groups allow 0.0.0.0/0 ingress      - 22/45 accounts

REMEDIATION PRIORITY:
  Critical (Fix within 7 days):  Root access keys, missing root MFA
  High (Fix within 30 days):     S3 encryption, CloudTrail, VPC flow logs
  Medium (Fix within 60 days):   CloudWatch alarms, security group restrictions
  Low (Fix within 90 days):      Level 2 controls, informational items
```