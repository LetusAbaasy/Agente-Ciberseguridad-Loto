---
name: implementando-endurecimiento-rbac-para-kubernetes
description: >-
  Endurece RBAC de Kubernetes diseñando Roles y ClusterRoles con mínimo privilegio, auditando
  RoleBindings, eliminando la proliferación de cluster-admin, separando cuentas de servicio e integrando
  un proveedor de identidad OIDC externo. Úsalo al reforzar el control de acceso del clúster, eliminar
  ClusterRoleBindings excesivos o endurecer permisos de cuentas de servicio frente a escalada de privilegios
  y movimiento lateral. Palabras clave: RBAC, Role, ClusterRole, RoleBinding, least privilege,
  service account, OIDC, cluster-admin. No utilizar para descubrir rutas existentes de escalada:
  usar auditing-kubernetes-rbac-privilege-escalation.
domain: cybersecurity
subdomain: container-security
tags:
- kubernetes
- rbac
- access-control
- least-privilege
- security-hardening
- iam
- oidc
- service-accounts
nist_csf:
- PR.PS-01
- PR.IR-01
- ID.AM-08
- DE.CM-01
mitre_attack:
- T1610
- T1611
- T1609
- T1525
---


# Implementación de endurecimiento RBAC para Kubernetes

## Descripción general

RBAC en Kubernetes regula el acceso a los recursos del clúster en función de los roles asignados a usuarios, grupos y cuentas de servicio. Las configuraciones predeterminadas suelen otorgar permisos excesivos y, sin un endurecimiento activo, RBAC se convierte en un vector de ataque principal para escalada de privilegios, movimiento lateral y exfiltración de datos. El endurecimiento exige aplicar principios de mínimo privilegio, eliminar enlaces `ClusterRole` innecesarios, separar cuentas de servicio, integrar proveedores de identidad externos y auditar de forma continua.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de endurecimiento RBAC para Kubernetes en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Clúster de Kubernetes v1.24+ con RBAC habilitado (predeterminado desde v1.6)
- Acceso con `kubectl` y permisos `cluster-admin` para la auditoría inicial
- Proveedor de identidad externo (OIDC) para autenticación de usuarios
- Registro de auditoría habilitado en el servidor de API

## Principios básicos de endurecimiento

### 1. Eliminar la proliferación de `cluster-admin`

Audita y elimina los enlaces `cluster-admin` innecesarios:

```bash
# List all cluster-admin bindings
kubectl get clusterrolebindings -o json | jq -r '
  .items[] |
  select(.roleRef.name == "cluster-admin") |
  "\(.metadata.name) -> \(.subjects[]? | "\(.kind)/\(.name) (\(.namespace // "cluster"))")"
'
```

### 2. Roles con alcance de espacio de nombres frente a `ClusterRoles`

Usa `Role` y `RoleBinding` en lugar de `ClusterRole` y `ClusterRoleBinding`:

```yaml
# Good: Namespace-scoped role
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: application
  name: app-developer
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list", "watch", "create", "update", "patch"]
  - apiGroups: [""]
    resources: ["pods", "pods/log"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  namespace: application
  name: app-developer-binding
subjects:
  - kind: Group
    name: dev-team
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: app-developer
  apiGroup: rbac.authorization.k8s.io
```

### 3. Cuentas de servicio dedicadas por carga de trabajo

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: payment-processor
  namespace: payments
automountServiceAccountToken: false  # Disable auto-mount
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-processor
  namespace: payments
spec:
  template:
    spec:
      serviceAccountName: payment-processor
      automountServiceAccountToken: true  # Only mount when explicitly needed
      containers:
        - name: processor
          image: payments/processor:v2.1@sha256:abc...
```

### 4. Restringir permisos peligrosos

Bloquea los permisos que permiten escalada de privilegios:

```yaml
# Dangerous verbs/resources to restrict:
# - secrets: get, list, watch (exposes all secrets in namespace)
# - pods/exec: create (enables command execution in pods)
# - pods: create with privileged securityContext
# - serviceaccounts/token: create (generates new tokens)
# - clusterroles/clusterrolebindings: create, update (self-escalation)
# - nodes/proxy: create (bypasses API server authorization)

# Safe read-only role example
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: security-viewer
rules:
  - apiGroups: [""]
    resources: ["pods", "services", "namespaces", "nodes"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments", "daemonsets", "statefulsets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "list", "watch"]
```

### 5. Integración OIDC para autenticación de usuarios

```yaml
# API server flags for OIDC integration
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
    - name: kube-apiserver
      command:
        - kube-apiserver
        - --oidc-issuer-url=https://idp.company.com
        - --oidc-client-id=kubernetes
        - --oidc-username-claim=email
        - --oidc-groups-claim=groups
        - --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt
```

## Proceso de auditoría RBAC

### Paso 1: Enumerar todos los enlaces

```bash
# All ClusterRoleBindings with subjects
kubectl get clusterrolebindings -o json | jq -r '
  .items[] | select(.subjects != null) |
  .subjects[] as $s |
  "\(.metadata.name) | \(.roleRef.name) | \($s.kind)/\($s.name)"
' | sort | column -t -s '|'

# All RoleBindings across namespaces
kubectl get rolebindings --all-namespaces -o json | jq -r '
  .items[] | select(.subjects != null) |
  .subjects[] as $s |
  "\(.metadata.namespace) | \(.metadata.name) | \(.roleRef.name) | \($s.kind)/\($s.name)"
' | sort | column -t -s '|'
```

### Paso 2: Identificar cuentas de servicio con privilegios excesivos

```bash
# Find service accounts with cluster-admin or admin roles
kubectl get clusterrolebindings -o json | jq -r '
  .items[] |
  select(.roleRef.name == "cluster-admin" or .roleRef.name == "admin") |
  select(.subjects[]?.kind == "ServiceAccount") |
  "\(.subjects[] | select(.kind == "ServiceAccount") | "\(.namespace)/\(.name)")"
'
```

### Paso 3: Comprobar el uso de la cuenta de servicio `default`

```bash
# Find pods using the default service account
kubectl get pods --all-namespaces -o json | jq -r '
  .items[] |
  select(.spec.serviceAccountName == "default" or .spec.serviceAccountName == null) |
  "\(.metadata.namespace)/\(.metadata.name)"
'
```

### Paso 4: Verificar montaje automático de tokens

```bash
# Find pods with auto-mounted service account tokens
kubectl get pods --all-namespaces -o json | jq -r '
  .items[] |
  select(.spec.automountServiceAccountToken != false) |
  "\(.metadata.namespace)/\(.metadata.name) sa=\(.spec.serviceAccountName // "default")"
'
```

## Herramientas

### `rbac-lookup`

```bash
# Install rbac-lookup
kubectl krew install rbac-lookup

# View RBAC for a specific user
kubectl rbac-lookup developer@company.com

# View all RBAC bindings wide format
kubectl rbac-lookup --kind user -o wide
```

### `rakkess` (Revisión de acceso)

```bash
# Install rakkess
kubectl krew install access-matrix

# Show access matrix for current user
kubectl access-matrix

# Show access for a specific service account
kubectl access-matrix --sa payments:payment-processor
```

## Referencias

- [Documentación de RBAC en Kubernetes](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [CIS Kubernetes Benchmark - Controles RBAC](https://www.cisecurity.org/benchmark/kubernetes)
- [Guía de endurecimiento de seguridad en Kubernetes 2025](https://sealos.io/blog/a-practical-guide-to-kubernetes-security-hardening-your-cluster-in-2025/)
- [Hoja de referencia de seguridad de Kubernetes de OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)