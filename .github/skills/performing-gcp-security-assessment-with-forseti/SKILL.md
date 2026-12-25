---
name: realizacion-evaluacion-seguridad-gcp-con-forseti
description: 'Realiza evaluaciones integrales de seguridad en entornos de Google Cloud
  Platform utilizando Forseti Security, Security Command Center y gcloud CLI para
  auditar políticas IAM, reglas de firewall, permisos de almacenamiento y cumplimiento
  frente a CIS GCP Foundations Benchmark.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- gcp
- forseti
- security-command-center
- auditoria-iam
- cis-benchmark
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
- GOVERN-1.1
- GOVERN-4.2
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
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

# Realización de Evaluación de Seguridad en GCP con Forseti

## Cuándo Usar

- Al realizar evaluaciones periódicas de seguridad en organizaciones y proyectos de GCP
- Al incorporar nuevos proyectos de GCP y establecer líneas base de seguridad
- Cuando el cumplimiento exige una evaluación frente a CIS GCP Foundations Benchmark
- Al auditar enlaces de IAM, reglas de firewall y ACL de almacenamiento en múltiples proyectos de GCP
- Al construir monitoreo continuo de seguridad para infraestructura de GCP

**No usar** como reemplazo de GCP Security Command Center Premium para detección de amenazas en tiempo real, para escaneo de vulnerabilidades a nivel de aplicación (usa Web Security Scanner) ni para seguridad específica de GKE (usa GKE Security Posture).

## Requisitos Previos

- Organización de GCP con rol IAM de Organization Admin o Security Admin
- CLI `gcloud` autenticada con permisos suficientes (`roles/securitycenter.admin`, `roles/iam.securityReviewer`)
- Security Command Center (SCC) habilitado a nivel de organización
- ScoutSuite instalado para comparación multinube (`pip install scoutsuite`)
- Python 3.8+ para scripts de auditoría personalizados utilizando las bibliotecas `google-cloud-asset` y `google-cloud-securitycenter`

## Flujo de Trabajo

### Paso 1: Habilitar Security Command Center e Inventario de Activos

Habilita SCC y configura Cloud Asset Inventory para obtener visibilidad integral de los recursos.

```bash
# Enable Security Command Center API
gcloud services enable securitycenter.googleapis.com \
  --project=PROJECT_ID

# Enable Cloud Asset API
gcloud services enable cloudasset.googleapis.com \
  --project=PROJECT_ID

# List all assets in the organization
gcloud asset search-all-resources \
  --scope=organizations/ORG_ID \
  --asset-types="compute.googleapis.com/Instance,storage.googleapis.com/Bucket,iam.googleapis.com/ServiceAccount" \
  --format="table(name, assetType, location, project)"

# Export asset inventory to BigQuery for analysis
gcloud asset export \
  --organization=ORG_ID \
  --output-bigquery-force \
  --output-bigquery-dataset=projects/PROJECT_ID/datasets/asset_inventory \
  --output-bigquery-table=resources \
  --content-type=resource
```

### Paso 2: Auditar Políticas y Enlaces de IAM

Revisa las políticas de IAM en toda la organización en busca de enlaces excesivamente permisivos, roles primitivos y uso indebido de cuentas de servicio.

```bash
# List all IAM policy bindings at org level
gcloud organizations get-iam-policy ORG_ID \
  --format=json > org-iam-policy.json

# Find all users with Owner or Editor roles across projects
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --query="policy:roles/owner OR policy:roles/editor" \
  --format="table(resource, policy.bindings.role, policy.bindings.members)"

# Identify service accounts with admin roles
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --query="policy.bindings.members:serviceAccount AND policy:roles/owner" \
  --format=json

# Check for allUsers or allAuthenticatedUsers bindings (public access)
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --query="policy:allUsers OR policy:allAuthenticatedUsers" \
  --format="table(resource, policy.bindings.role, policy.bindings.members)"

# List service account keys older than 90 days
gcloud iam service-accounts keys list \
  --iam-account=SA_EMAIL \
  --managed-by=user \
  --format="table(name,validAfterTime,validBeforeTime)"
```

### Paso 3: Evaluar Reglas de Firewall y Configuración de Red

Audita las reglas de firewall de VPC en busca de reglas de entrada excesivamente permisivas, falta de registro y exposición de red.

```bash
# List all firewall rules allowing ingress from 0.0.0.0/0
gcloud compute firewall-rules list \
  --filter="direction=INGRESS AND sourceRanges=0.0.0.0/0" \
  --format="table(name, network, allowed, sourceRanges, targetTags)"

# Find firewall rules allowing all protocols/ports
gcloud compute firewall-rules list \
  --filter="direction=INGRESS AND allowed[].IPProtocol=all" \
  --format="table(name, network, sourceRanges, targetTags)"

# Check for SSH (22) and RDP (3389) open to internet
gcloud compute firewall-rules list \
  --filter="direction=INGRESS AND sourceRanges=0.0.0.0/0 AND (allowed[].ports=22 OR allowed[].ports=3389)" \
  --format="table(name, network, allowed, sourceRanges)"

# Audit VPC flow log configuration
gcloud compute networks subnets list \
  --format="table(name, region, enableFlowLogs, logConfig.aggregationInterval)"
```

### Paso 4: Auditar Permisos de Buckets de Cloud Storage

Comprueba si existen buckets de almacenamiento accesibles públicamente y configuraciones de cifrado faltantes.

```bash
# List all buckets in a project
gsutil ls -p PROJECT_ID

# Check bucket IAM for public access
for bucket in $(gsutil ls -p PROJECT_ID); do
  echo "=== $bucket ==="
  gsutil iam get "$bucket" | grep -E "allUsers|allAuthenticatedUsers" && \
    echo "  WARNING: PUBLIC ACCESS DETECTED" || \
    echo "  OK: No public access"
done

# Check bucket encryption configuration
for bucket in $(gsutil ls -p PROJECT_ID); do
  echo "=== $bucket ==="
  gsutil kms encryption "$bucket" 2>/dev/null || echo "  Using Google-managed encryption"
done

# Check uniform bucket-level access enforcement
for bucket in $(gsutil ls -p PROJECT_ID); do
  gsutil uniformbucketlevelaccess get "$bucket"
done
```

### Paso 5: Ejecutar ScoutSuite para una Evaluación Integral

Ejecuta ScoutSuite para una evaluación de seguridad automatizada de múltiples comprobaciones del entorno GCP.

```bash
# Run ScoutSuite against GCP
python3 -m ScoutSuite gcp \
  --user-account \
  --all-projects \
  --report-dir ./scoutsuite-gcp-report

# Run with service account credentials
python3 -m ScoutSuite gcp \
  --service-account /path/to/service-account-key.json \
  --all-projects \
  --report-dir ./scoutsuite-gcp-report

# Open the HTML report
open ./scoutsuite-gcp-report/gcp-report.html
```

### Paso 6: Consultar Hallazgos de Security Command Center

Recupera y analiza hallazgos de SCC para vulnerabilidades, configuraciones erróneas y amenazas.

```bash
# List active SCC findings
gcloud scc findings list ORG_ID \
  --filter="state=\"ACTIVE\" AND severity=\"CRITICAL\"" \
  --format="table(finding.category, finding.severity, finding.resourceName, finding.eventTime)"

# List findings by category
gcloud scc findings list ORG_ID \
  --filter="state=\"ACTIVE\" AND category=\"PUBLIC_BUCKET_ACL\"" \
  --format=json

# Get finding statistics grouped by category
gcloud scc findings group ORG_ID \
  --group-by="category" \
  --filter="state=\"ACTIVE\""

# List compliance violations from SCC
gcloud scc findings list ORG_ID \
  --filter="state=\"ACTIVE\" AND sourceProperties.compliance_standard=\"CIS\"" \
  --format="table(finding.category, finding.severity, finding.resourceName)"
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Security Command Center | Plataforma nativa de seguridad y gestión de riesgos de GCP que proporciona inventario de activos, detección de vulnerabilidades y monitoreo de amenazas |
| Forseti Security | Conjunto de herramientas de seguridad de código abierto para GCP (ahora obsoleto en favor de SCC) que proporcionaba inventario, escaneo, aplicación y notificaciones |
| Cloud Asset Inventory | Servicio de GCP que proporciona un inventario completo de recursos en la nube con metadatos, políticas IAM y configuraciones de políticas de organización |
| CIS GCP Foundations Benchmark | Directrices de mejores prácticas de seguridad del Center for Internet Security específicas para la configuración de Google Cloud Platform |
| Acceso Uniforme a Nivel de Bucket | Configuración de almacenamiento de GCP que deshabilita las ACL heredadas y aplica el acceso exclusivamente mediante políticas IAM para un control coherente |
| Política de Organización | Mecanismo de gobernanza basado en restricciones de GCP que limita las configuraciones de recursos en toda la jerarquía de la organización |

## Herramientas y Sistemas

- **Security Command Center**: CSPM nativo de GCP que ofrece inventario de activos, hallazgos de vulnerabilidades y puntuación de cumplimiento
- **ScoutSuite**: Herramienta de auditoría de seguridad multinube con comprobaciones integrales de GCP para IAM, cómputo, almacenamiento y redes
- **gcloud CLI**: Interfaz de línea de comandos principal para consultar configuraciones de recursos y ajustes de seguridad de GCP
- **Cloud Asset Inventory**: API para buscar y exportar metadatos de recursos y políticas IAM en proyectos de GCP
- **Forseti Security**: Conjunto de herramientas heredado de código abierto para seguridad en GCP, reemplazado por SCC pero aún referenciado en marcos de cumplimiento

## Escenarios Comunes

### Escenario: Evaluación de una Organización de GCP Recién Adquirida

**Contexto**: Tras una adquisición empresarial, el equipo de seguridad necesita evaluar la postura de seguridad de la organización de GCP de la empresa adquirida, que cuenta con más de 30 proyectos.

**Enfoque**:
1. Habilitar la API de Cloud Asset y exportar el inventario completo de recursos a BigQuery para su análisis
2. Ejecutar `gcloud asset search-all-iam-policies` para encontrar todos los enlaces `Owner`/`Editor` y concesiones de acceso público
3. Auditar las reglas de firewall en todos los proyectos en busca de tráfico de entrada excesivamente permisivo desde `0.0.0.0/0`
4. Comprobar todos los buckets de almacenamiento para acceso público utilizando `gsutil iam get`
5. Ejecutar ScoutSuite para una evaluación automatizada integral con informe HTML
6. Habilitar SCC y revisar todos los hallazgos `CRITICAL` y `HIGH`
7. Generar una hoja de ruta de remediación priorizada por riesgo para el equipo de integración

**Errores Comunes**: Los enlaces IAM de GCP se heredan desde la organización hasta la carpeta y el proyecto. Un enlace permisivo a nivel de organización afecta a todos los proyectos subordinados. Audita siempre IAM en cada nivel de la jerarquía, no solo a nivel de proyecto.

## Formato de Salida

```
GCP Security Assessment Report
=================================
Organization: acme-acquired-org (ORG_ID: 123456789)
Projects Assessed: 34
Assessment Date: 2026-02-23
Standards: CIS GCP Foundations 2.0

IAM FINDINGS:
  Users with Owner role at org level:       3
  Service accounts with Editor role:        12
  Resources with allUsers binding:           5
  Service account keys > 90 days:           18

NETWORK FINDINGS:
  Firewall rules allowing 0.0.0.0/0:       14
  SSH open to internet:                      7
  RDP open to internet:                      2
  Subnets without VPC flow logs:            22

STORAGE FINDINGS:
  Publicly accessible buckets:               5
  Buckets without CMEK encryption:          28
  Buckets without uniform access:           15

CRITICAL FINDINGS: 12
HIGH FINDINGS: 34
MEDIUM FINDINGS: 78
LOW FINDINGS: 145

TOP REMEDIATION PRIORITIES:
  1. Remove allUsers bindings from 5 storage buckets (CRITICAL)
  2. Restrict 0.0.0.0/0 firewall rules to specific CIDRs (HIGH)
  3. Rotate 18 service account keys older than 90 days (HIGH)
  4. Enable VPC flow logs on 22 subnets (MEDIUM)
```
