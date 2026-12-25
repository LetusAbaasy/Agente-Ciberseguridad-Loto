---
name: auditoría-kubernetes-cluster-rbac
description: 'auditoría de configuraciones RBAC en clusters Kubernetes para identificar roles demasiado permisivos,
  permisos con comodines, bindings ClusterRole peligrosos, abuso de cuentas de servicio,
  y caminos de escalación de privilegios mediante kubectl, rbac-tool, KubiScan, y Kubeaudit.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- kubernetes
- rbac
- access-control
- eks
- gke
- aks
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1098.006
- T1552.007
- T1611
- T1613
- T1078.004
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - defense-impairment
  techniques:
  - id: F1033
    nombre: Abuso de acceso por usuarios internos
    táctica: initial-access
    fuente: f3
  - id: F1005
    nombre: Manipulación de cuentas
    táctica: positioning
    fuente: f3
  - id: F1005.002
    nombre: 'Manipulación de cuentas: Agregar usuario autorizado'
    táctica: positioning
    fuente: f3
  - id: T1531
    nombre: Eliminación de acceso a cuenta
    táctica: positioning
    fuente: attack
---
# Auditoría de RBAC en Cluster Kubernetes

## Cuándo usarlo

- Cuando se realizan evaluaciones de seguridad en clusters Kubernetes (EKS, GKE, AKS, o self-managed)
- Cuando se valida que las políticas RBAC imponen el principio del menor privilegio para usuarios y cuentas de servicio
- Cuando se investiga movimiento lateral o escalación de privilegios dentro de un cluster Kubernetes
- Cuando auditorías de cumplimiento requieren documentación sobre controles de acceso y permisos
- Cuando se onborda nuevos equipos a un cluster compartido y se definen políticas RBAC adecuadas

**No usar** para auditoría de políticas de red (usar herramientas como Cilium o Calico), para escaneo de imágenes container (usar Trivy o Grype), o para supervisión de seguridad en tiempo real (usar Falco o Sysdig Secure).

## Requisitos previos

- kubectl configurado con permisos de lectura de cluster-admin o equivalente al objetivo cluster
- rbac-tool instalado (`kubectl krew install rbac-tool` o binario desde GitHub)
- KubiScan instalado (`pip install kubiscan`)
- Kubeaudit instalado (`brew install kubeaudit` o desde releases de GitHub)
- acceso a los registros de auditoría del cluster para correlacionar hallazgos RBAC con el acceso real a la API

## Flujo de trabajo

### Paso 1: Enumerar ClusterRoles y Roles con Permisos Peligrosos

Identificar roles con permisos comodines, acceso a secrets, ejecución en pods, o capacidades de escalación.

```bash
# List all ClusterRoles with wildcard verb access
kubectl get clusterroles -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data['items']:
    name = role['metadata']['name']
    for rule in role.get('rules', []):
        verbs = rule.get('verbs', [])
        resources = rule.get('resources', [])
        if '*' in verbs or '*' in resources:
            print(f'ClusterRole: {name}')
            print(f'  Verbs: {verbs}')
            print(f'  Resources: {resources}')
            print(f'  API Groups: {rule.get(\"apiGroups\", [])}')
            print()
"

# Find roles that can read secrets
kubectl get clusterroles -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data['items']:
    name = role['metadata']['name']
    for rule in role.get('rules', []):
        resources = rule.get('resources', [])
        verbs = rule.get('verbs', [])
        if ('secrets' in resources or '*' in resources) and ('get' in verbs or 'list' in verbs or '*' in verbs):
            if not name.startswith('system:'):
                print(f'ClusterRole: {name} -> can access secrets (verbs: {verbs})')
"

# Find roles with pod/exec permissions (container escape risk)
kubectl get clusterroles -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for role in data['items']:
    name = role['metadata']['name']
    for rule in role.get('rules', []):
        resources = rule.get('resources', [])
        if 'pods/exec' in resources or 'pods/*' in resources:
            print(f'ClusterRole: {name} -> has pods/exec access')
"
```

### Paso 2: Auditar ClusterRoleBindings y RoleBindings

Revisar bindings para identificar quién tiene acceso elevado y detectar asignaciones amplias a grupos.

```bash
# List all ClusterRoleBindings with the subjects
kubectl get clusterrolebindings -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for binding in data['items']:
    name = binding['metadata']['name']
    role = binding['roleRef']['name']
    subjects = binding.get('subjects', [])
    for subject in subjects:
        kind = subject.get('kind', '')
        subj_name = subject.get('name', '')
        ns = subject.get('namespace', 'cluster-wide')
        print(f'{name} -> Role: {role} | {kind}: {subj_name} ({ns})')
" | sort

# Find bindings to cluster-admin
kubectl get clusterrolebindings -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for binding in data['items']:
    if binding['roleRef']['name'] == 'cluster-admin':
        print(f\"Binding: {binding['metadata']['name']}\")
        for subject in binding.get('subjects', []):
            print(f\"  {subject.get('kind')}: {subject.get('name')} (ns: {subject.get('namespace', 'N/A')})\")
"

# Find bindings granting access to all authenticated users
kubectl get clusterrolebindings -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for binding in data['items']:
    for subject in binding.get('subjects', []):
        if subject.get('name') in ['system:authenticated', 'system:unauthenticated']:
            print(f\"WARNING: {binding['metadata']['name']} grants {binding['roleRef']['name']} to {subject['name']}\")
"
```

### Paso 3: Escaneo con rbac-tool para Análisis Comprehensivo

Usar rbac-tool para análisis automatizado de RBAC, incluyendo consultas who-can y generación de políticas.

```bash
# Who can get secrets across all namespaces
kubectl rbac-tool who-can get secrets

# Who can create pods (potential for container escape)
kubectl rbac-tool who-can create pods

# Who can exec into pods
kubectl rbac-tool who-can create pods/exec

# Who can escalate privileges (bind/escalate verbs)
kubectl rbac-tool who-can bind clusterroles
kubectl rbac-tool who-can escalate clusterroles

# Generate RBAC policy report
kubectl rbac-tool analysis

# Visualize RBAC relationships
kubectl rbac-tool viz --outformat dot > rbac-graph.dot
dot -Tpng rbac-graph.dot -o rbac-graph.png
```

### Paso 4: Ejecutar KubiScan para Detección de Permisos Peligrosos

Usar KubiScan para identificar automáticamente cuentas de servicio riesgosas, pods y configuraciones RBAC peligrosas.

```bash
# Run KubiScan to find risky roles
python3 -m kubiscan -rroles   # List risky Roles
python3 -m kubiscan -rcr      # List risky ClusterRoles
python3 -m kubiscan -rrb      # List risky RoleBindings
python3 -m kubiscan -rcrb     # List risky ClusterRoleBindings

# Find risky service accounts
python3 -m kubiscan -rs       # Risky service accounts

# Find pods running with risky service accounts
python3 -m kubiscan -rp       # Risky pods

# Check for privilege escalation paths
python3 -m kubiscan -pe       # Privilege escalation vectors

# Generate full report
python3 -m kubiscan -a        # All checks
```

### Paso 5: Auditar Montaje y Uso de Tokens de Cuentas de Servicio

Comprobar si hay montajes innecesarios de tokens de cuenta de servicio que podrían permitir movimiento lateral desde pods comprometidos.

```bash
# Find pods with automounted service account tokens
kubectl get pods --all-namespaces -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for pod in data['items']:
    name = pod['metadata']['name']
    ns = pod['metadata']['namespace']
    sa = pod['spec'].get('serviceAccountName', 'default')
    automount = pod['spec'].get('automountServiceAccountToken', True)
    if automount and sa != 'default':
        print(f'{ns}/{name} -> SA: {sa} (token auto-mounted)')
"

# Find service accounts with non-default token secrets
kubectl get serviceaccounts --all-namespaces -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for sa in data['items']:
    name = sa['metadata']['name']
    ns = sa['metadata']['namespace']
    secrets = sa.get('secrets', [])
    if name != 'default' and len(secrets) > 0:
        print(f'{ns}/{name}: {len(secrets)} secret(s) bound')
"

# Check for pods running as privileged or with host access
kubectl get pods --all-namespaces -o json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for pod in data['items']:
    name = pod['metadata']['name']
    ns = pod['metadata']['namespace']
    for container in pod['spec'].get('containers', []):
        sc = container.get('securityContext', {})
        if sc.get('privileged', False) or sc.get('runAsUser', 1) == 0:
            print(f'RISK: {ns}/{name}/{container[\"name\"]} - privileged={sc.get(\"privileged\",False)} runAsRoot={sc.get(\"runAsUser\",\"not set\")==0}')
"
```

### Paso 6: Ejecutar Kubeaudit para Validación de Políticas de Seguridad y RBAC

Ejecutar Kubeaudit para comprobaciones comprehensivas de seguridad, incluyendo hallazgos relacionados con RBAC.

```bash
# Run all kubeaudit checks
kubeaudit all --kubeconfig ~/.kube/config

# Run specific RBAC-related checks
kubeaudit privesc    # Check for allowPrivilegeEscalation
kubeaudit rootfs     # Check for readOnlyRootFilesystem
kubeaudit nonroot    # Check for runAsNonRoot
kubeaudit capabilities  # Check for dangerous capabilities

# Output as JSON for processing
kubeaudit all --kubeconfig ~/.kube/config -f json > kubeaudit-results.json
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| RBAC | Control de acceso basado en roles en Kubernetes, un método para regular el acceso a recursos del cluster según los roles de usuarios individuales o cuentas de servicio |
| ClusterRole | Definición de rol con alcance cluster-wide que especifica permisos (verbos sobre recursos) aplicables en todos los namespaces |
| ClusterRoleBinding | Asocia un ClusterRole con sujetos (usuarios, grupos, cuentas de servicio) en el ámbito del cluster |
| Cuenta de Servicio | Identidad asociada a pods para autenticarse ante el servidor API de Kubernetes, montada automáticamente a menos que se deshabilite |
| automountServiceAccountToken | Campo en la especificación del pod que controla si el token de cuenta de servicio es montado automáticamente en el filesystem del pod |
| Escalación de Privilegios | Verbos RBAC (bind, escalate, impersonate) que permiten a un usuario otorgarse o conceder a otros permisos elevados |

## Herramientas y Sistemas

- **kubectl**: CLI principal para consultas de recursos RBAC en Kubernetes (roles, bindings, cuentas de servicio)
- **rbac-tool**: Plugin de kubectl para análisis de RBAC, incluyendo consultas who-can, visualización y generación de políticas
- **KubiScan**: Herramienta Python para escaneo de RBAC en Kubernetes, detectando permisos riesgosos y caminos de escalación de privilegios
- **Kubeaudit**: Herramienta de auditoría de seguridad que verifica pods y workloads por patrones anti-seguridad, incluyendo problemas RBAC
- **rakkess**: Plugin de kubectl que muestra una matriz de acceso para el usuario actual sobre todos los tipos de recursos

## Escenarios Comunes

### Escenario: Auditoría de un Cluster EKS compartido por múltiples equipos de desarrollo

**Contexto**: Un cluster EKS compartido sirve a cuatro equipos de desarrollo. RBAC fue configurado durante la inicialización pero no ha sido revisado en 12 meses. Los equipos informan que pueden acceder a los namespaces de otros equipos.

**Enfoque**:
1. Listar todos los ClusterRoleBindings para identificar bindings que otorgan acceso amplio a usuarios autenticados
2. Ejecutar `kubectl rbac-tool who-can get secrets` para encontrar sujetos que puedan leer secrets en múltiples namespaces
3. Descubrir que un ClusterRoleBinding concede `edit` a `system:authenticated`, otorgando acceso de escritura cluster-wide a todos los usuarios
4. Ejecutar KubiScan para identificar cuentas de servicio con permisos riesgosos y pods ejecutados con cuentas de servicio elevadas
5. Reemplazar el ClusterRoleBinding por bindings de roles con alcance namespace para cada equipo
6. Deshabilitar automountServiceAccountToken en workloads que no necesiten acceso a la API
7. Crear una NetworkPolicy para aislar el tráfico entre namespaces de los equipos

**Errores comunes**: Eliminar ClusterRoleBindings puede romper pipelines CI/CD y operadores que dependen del acceso cluster-wide. Siempre auditar qué workloads usan los bindings antes de eliminarlos. En EKS, las roles IAM se mapean a grupos Kubernetes mediante el ConfigMap aws-auth, por lo tanto, los cambios en RBAC deben coordinarse con los mapeos de roles IAM.

## Formato de salida

```
Kubernetes RBAC Audit Report
===============================
Cluster: production-eks (EKS 1.28)
Audit Date: 2026-02-23
Namespaces: 12

RBAC INVENTORY:
  ClusterRoles: 48 (18 custom, 30 system)
  ClusterRoleBindings: 32 (12 custom, 20 system)
  Roles (namespaced): 24
  RoleBindings (namespaced): 36
  Service Accounts: 67

CRITICAL FINDINGS:
[RBAC-001] ClusterRoleBinding Grants edit to system:authenticated
  Binding: authenticated-edit
  Effect: ALL authenticated users have edit access across ALL namespaces
  Risk: Any user can modify resources in any namespace
  Remediation: Replace with namespace-scoped RoleBindings per team

[RBAC-002] Custom ClusterRole with Wildcard Permissions
  ClusterRole: developer-admin
  Rules: verbs=["*"], resources=["*"], apiGroups=["*"]
  Bindings: 4 users via developer-admin-binding
  Risk: Equivalent to cluster-admin without the name
  Remediation: Scope to specific resources and verbs needed

SUMMARY:
  Principals with cluster-admin: 6 (recommended: <= 3)
  Roles with wildcard permissions: 4
  Service accounts with secret access: 12
  Pods with auto-mounted tokens: 45 / 67
  Privileged containers: 8
```