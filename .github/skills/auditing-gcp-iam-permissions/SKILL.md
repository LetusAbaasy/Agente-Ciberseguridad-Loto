---
name: auditoría de permisos IAM en GCP
description: 'auditoría de la plataforma Google Cloud IAM para identificar asignaciones de permisos demasiado permissive, uso de roles primitivos, proliferación de claves de cuentas de servicio y riesgos de acceso interproyecto mediante gcloud CLI, Policy Analizarr y IAM Recommender.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- gcp
- iam
- auditoría-permisos
- cuentas-servicio
- policy-analyzer
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1098.003
- T1528
- T1548.005
- T1580
---
# Auditoría de permisos IAM en GCP

## Cuándo usarlo

- Cuando se realizan evaluaciones de seguridad de las configuraciones IAM de una organización o proyecto de GCP
- Cuando se identifican cuentas de servicio con permisos excesivos o acceso no utilizado
- Cuando los requisitos de cumplimiento requieren revisar controles de acceso y asignación de roles
- Cuando se investiga movimiento lateral mediante malconfiguraciones IAM
- Cuando se busca reducir el alcance de impacto de credenciales comprometidas al limitar permisos

**No usar** para auditoría de reglas de firewall VPC (usar herramientas de seguridad de red), para auditoría de RBAC en GKE (usar herramientas específicas de Kubernetes RBAC) o para detección en tiempo real de amenazas en acciones IAM (usar SCC para detección de eventos de amenaza).

## Requisitos previos

- Organización o proyecto de GCP con roles `roles/iam.securityReviewer` y `roles/cloudAsset.viewer`
- CLI de gcloud autenticado con permisos adecuados
- API de Cloud Asset habilitada (`gcloud services enable cloudasset.googleapis.com`)
- API de IAM Recommender habilitada (`gcloud services enable recommender.googleapis.com`)
- API de Policy Analizarr habilitada (`gcloud services enable policyanalyzer.googleapis.com`)

## Flujo de trabajo

### Paso 1: Enumerar asignaciones IAM a través de la organización

Listar todas las asignaciones IAM en niveles de organización, folder y proyecto para comprender el panorama completo del acceso.

```bash
# Organization-level IAM bindings
gcloud organizations get-iam-policy ORG_ID \
  --format=json > org-iam-policy.json

# Search all IAM policies across the organization
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --format="table(resource, policy.bindings.role, policy.bindings.members)" \
  --limit=500

# Find all users and service accounts with Owner role
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --query="policy:roles/owner" \
  --format="table(resource, policy.bindings.members)"

# Find all bindings using primitive roles (Owner, Editor, Viewer)
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --query="policy:roles/owner OR policy:roles/editor" \
  --format=json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for result in data:
    resource = result.get('resource', '')
    for binding in result.get('policy', {}).get('bindings', []):
        role = binding.get('role', '')
        if role in ['roles/owner', 'roles/editor']:
            for member in binding.get('members', []):
                print(f'{resource} | {role} | {member}')
"
```

### Paso 2: Auditar cuentas de servicio y sus claves

Identificar cuentas de servicio con permisos excesivos, claves administradas por usuario y cuentas no utilizadas.

```bash
# List all service accounts in a project
gcloud iam service-accounts list \
  --project=PROJECT_ID \
  --format="table(email, displayName, disabled)"

# Check for user-managed keys (should be minimized)
for sa in $(gcloud iam service-accounts list --project=PROJECT_ID --format="value(email)"); do
  keys=$(gcloud iam service-accounts keys list \
    --iam-account="$sa" \
    --managed-by=user \
    --format="table(name.basename(),validAfterTime,validBeforeTime)")
  if [ -n "$keys" ]; then
    echo "=== $sa ==="
    echo "$keys"
  fi
done

# Find service accounts with admin roles across all projects
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --query="policy.bindings.members:serviceAccount AND (policy:roles/owner OR policy:roles/editor OR policy:admin)" \
  --format="table(resource, policy.bindings.role, policy.bindings.members)"

# Check service account IAM policies (who can impersonate)
for sa in $(gcloud iam service-accounts list --project=PROJECT_ID --format="value(email)"); do
  echo "=== $sa ==="
  gcloud iam service-accounts get-iam-policy "$sa" --format=json 2>/dev/null
done
```

### Paso 3: Usar IAM Recommender para identificar permisos excesivos

Utilizar el recomendador IAM de GCP para encontrar roles que otorgan más acceso del necesario según su uso real.

```bash
# List IAM role recommendations for a project
gcloud recommender recommendations list \
  --project=PROJECT_ID \
  --recommender=google.iam.policy.Recommender \
  --location=global \
  --format="table(name, description, priority, stateInfo.state)"

# Get detailed recommendation
gcloud recommender recommendations describe RECOMMENDATION_ID \
  --project=PROJECT_ID \
  --recommender=google.iam.policy.Recommender \
  --location=global \
  --format=json

# List insights about IAM usage
gcloud recommender insights list \
  --project=PROJECT_ID \
  --insight-type=google.iam.policy.Insight \
  --location=global \
  --format="table(name, description, severity, category)"

# Apply a recommendation (after review)
gcloud recommender recommendations mark-claimed RECOMMENDATION_ID \
  --project=PROJECT_ID \
  --recommender=google.iam.policy.Recommender \
  --location=global \
  --etag=ETAG
```

### Paso 4: Analizar permisos efectivos con Policy Analizarr

Usar Policy Analizarr para determinar los permisos efectivos para principios específicos o recursos.

```bash
# Check who has access to a specific resource
gcloud asset analyze-iam-policy \
  --organization=ORG_ID \
  --full-resource-name="//storage.googleapis.com/projects/_/buckets/sensitive-data-bucket" \
  --format="table(identityList.identities, accessControlLists.accesses.role)"

# Check what resources a specific user can access
gcloud asset analyze-iam-policy \
  --organization=ORG_ID \
  --identity="user:developer@company.com" \
  --format="table(accessControlLists.resources.fullResourceName, accessControlLists.accesses.role)"

# Check who can perform a specific action
gcloud asset analyze-iam-policy \
  --organization=ORG_ID \
  --full-resource-name="//cloudresourcemanager.googleapis.com/projects/PROJECT_ID" \
  --permissions="iam.serviceAccounts.actAs,iam.serviceAccountKeys.create" \
  --format="table(identityList.identities, accessControlLists.accesses.permission)"

# Find all principals with allUsers or allAuthenticatedUsers access
gcloud asset search-all-iam-policies \
  --scope=organizations/ORG_ID \
  --query="policy:allUsers OR policy:allAuthenticatedUsers" \
  --format="table(resource, policy.bindings.role, policy.bindings.members)"
```

### Paso 5: Comprobar delegaciones de dominio amplio y riesgos de impersonación

Identificar cuentas de servicio con delegación de dominio amplio y capacidades de impersonación.

```bash
# Check for service accounts with domain-wide delegation
# (Requires Admin SDK access to list delegated accounts)
gcloud iam service-accounts list --project=PROJECT_ID --format=json | python3 -c "
import json, sys
accounts = json.load(sys.stdin)
for sa in accounts:
    email = sa.get('email', '')
    # Check if the SA has domain-wide delegation enabled
    # This requires Admin SDK API access
    print(f'SA: {email} - Check admin.google.com for delegation status')
"

# Find service accounts that other identities can impersonate
for sa in $(gcloud iam service-accounts list --project=PROJECT_ID --format="value(email)"); do
  policy=$(gcloud iam service-accounts get-iam-policy "$sa" --format=json 2>/dev/null)
  if echo "$policy" | python3 -c "
import json, sys
p = json.load(sys.stdin)
for b in p.get('bindings', []):
    if b['role'] in ['roles/iam.serviceAccountTokenCreator', 'roles/iam.serviceAccountUser']:
        print(f'  {b[\"role\"]}: {b[\"members\"]}')
" 2>/dev/null; then
    echo "=== Impersonation risk: $sa ==="
  fi
done
```

### Paso 6: Generar informe de auditoría e implementar remedios

Compilar hallazgos e implementar reducciones recomendadas de permisos.

```bash
# Remove primitive role and replace with predefined role
gcloud projects remove-iam-policy-binding PROJECT_ID \
  --member="user:developer@company.com" \
  --role="roles/editor"

gcloud projects add-iam-policy-binding PROJECT_ID \
  --member="user:developer@company.com" \
  --role="roles/compute.viewer"

gcloud projects add-iam-policy-binding PROJECT_ID \
  --member="user:developer@company.com" \
  --role="roles/storage.objectViewer"

# Delete unused service account keys
gcloud iam service-accounts keys delete KEY_ID \
  --iam-account=SA_EMAIL

# Disable unused service accounts
gcloud iam service-accounts disable SA_EMAIL --project=PROJECT_ID
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Rol primitivo | Roles legados de GCP (Owner, Editor, Viewer) que otorgan permisos amplios a través de todos los servicios; no recomendado para producción |
| Rol predefinido | Rol gestionado por GCP con alcance específico a servicios y acciones, ofreciendo acceso más granular que los roles primitivos |
| IAM Recommender | Servicio basado en ML de GCP que analiza el uso actual de permisos y sugiere reducciones de roles para alcanzar el principio del menor privilegio |
| Policy Analizarr | Herramienta para análisis de acceso efectivo IAM a través de la jerarquía organizacional, respondiendo consultas sobre quién puede acceder a qué |
| Clave de cuenta de servicio | Credencial administrada por usuario para autenticación de cuentas de servicio; riesgo de seguridad como las claves pueden ser exportadas y no caducan automáticamente |
| Delegación de dominio amplio | Otorga a una cuenta de servicio la capacidad de impersonar cualquier usuario en el dominio de Google Workspace, un riesgo significativo de escalada de privilegios |

## Herramientas y sistemas

- **CLI de gcloud**: Herramienta principal para consultas y gestión de políticas IAM, cuentas de servicio y asignaciones de roles
- **IAM Recommender**: Motor de recomendación basado en ML para reducir permisos excesivos basados en el uso actual
- **Policy Analizarr**: Herramienta de análisis del acceso efectivo IAM a nivel organizacional para comprender quién puede acceder a qué
- **Cloud Asset Inventory**: Búsqueda interproyecto para políticas IAM y metadatos de recursos
- **ScoutSuite**: Herramienta de auditoría multi-cloud con comprobaciones específicas de IAM en GCP para asignaciones de roles y cuentas de servicio

## Escenarios comunes

### Escenario: Reducción del uso de roles primitivos a través de una organización de GCP

**Contexto**: Una auditoría revela que el 60% de las asignaciones IAM a través de la organización usan roles primitivos (Owner/Editor). El equipo de seguridad necesita migrar a roles predefinidos sin interrumpir los flujos de trabajo de desarrolladores.

**Enfoque**:
1. Ejecutar `gcloud asset search-all-iam-policies` para inventariar todas las asignaciones de roles primitivos
2. Usar IAM Recommender para obtener sugerencias basadas en ML para reemplazarlos con roles predefinidos
3. Para cada asignación, usar Policy Analizarr para entender qué es lo que el principal accede realmente
4. Crear un documento de mapeo: rol primitivo → roles predefinidos específicos necesarios
5. Aplicar roles predefinidos junto con los roles primitivos durante un período de prueba
6. Supervisar errores de acceso denegado mediante registros de auditoría de Cloud
7. Eliminar roles primitivos después de confirmar que no hay problemas de acceso durante 2 semanas

**Errores comunes**: Los roles primitivos incluyen permisos a través de todos los servicios de GCP, por lo tanto, reemplazarlos requiere múltiples roles predefinidos. El Recommender puede sugerir roles demasiado restrictivos si el período de observación no captura todos los casos de uso. Roles personalizados pueden cubrir las brechas donde ningún rol predefinido coincide exactamente con el conjunto de permisos necesario.

## Formato de salida

```
GCP IAM Permissions Audit Report
===================================
Organization: acme-org (ORG_ID: 123456789)
Projects Audited: 25
Audit Date: 2026-02-23

IAM BINDING SUMMARY:
  Total bindings:                    342
  Using primitive roles:             205 (60%)
  Using predefined roles:            112 (33%)
  Using custom roles:                 25 (7%)

CRITICAL FINDINGS:
[IAM-001] Service Account with Owner Role
  SA: admin-sa@prod-project.iam.gserviceaccount.com
  Role: roles/owner on project prod-project
  User-Managed Keys: 3 (oldest: 14 months)
  Remediation: Replace with specific predefined roles, delete old keys

[IAM-002] allAuthenticatedUsers Binding
  Resource: gs://public-data-bucket
  Role: roles/storage.objectViewer
  Risk: Any Google account holder can read bucket contents
  Remediation: Restrict to specific user groups or service accounts

SERVICE ACCOUNT HEALTH:
  Total service accounts:            67
  With user-managed keys:            23
  Keys older than 90 days:           18
  Unused accounts (90+ days):        12
  With domain-wide delegation:        2

RECOMMENDER SUGGESTIONS:
  Total recommendations:             45
  Priority HIGH:                     12
  Estimated permissions reduced:     2,847 individual permissions
```