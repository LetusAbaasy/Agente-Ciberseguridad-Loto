---
name: implementando-controlador-de-admision-pod-security
description: >-
  Configura y opera el controlador Pod Security Admission (PSA) de Kubernetes que hace cumplir
  los estándares de seguridad de pods: etiquetas de espacio de nombres enforce/audit/warn,
  valores predeterminados en todo el clúster mediante AdmissionConfiguration, exenciones para
  usuarios, clases de entorno de ejecución y espacios de nombres, fijación de versiones y solución
  de problemas en pods rechazados. Úsalo al habilitar PSA en un clúster, configurar valores
  predeterminados globales, eximir espacios de nombres del sistema, depurar por qué un pod fue
  rechazado o revisar salidas de auditoría y advertencias de PSA. Palabras clave: Pod Security Admission,
  PSA, admission controller, AdmissionConfiguration, pod-security.kubernetes.io labels, enforce audit warn,
  exemptions, kube-apiserver. No utilizar para elegir qué perfil de seguridad necesita una carga:
  usar implementing-kubernetes-pod-security-standards.
domain: cybersecurity
subdomain: container-security
tags:
- kubernetes
- pod-security-admission
- psa
- pod-security-standards
- admission-controller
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

# Implementación del controlador Pod Security Admission

## Descripción general

Pod Security Admission (PSA) es un controlador de admisión integrado en Kubernetes (estable desde la v1.25) que hace cumplir los estándares de seguridad de pods a nivel de espacio de nombres. Sustituye a la obsoleta `PodSecurityPolicy` (PSP) y proporciona tres perfiles de seguridad (`Privileged`, `Baseline` y `Restricted`) con tres modos de aplicación: `enforce`, `audit` y `warn`.


## Cuándo utilizarlo

- Al habilitar PSA en un clúster por primera vez
- Al establecer una aplicación predeterminada en todo el clúster mediante `AdmissionConfiguration`
- Al eximir espacios de nombres del sistema, cuentas de servicio o clases de tiempo de ejecución
- Al depurar por qué un pod fue rechazado o por qué la política no se está aplicando
- Al escalonar un despliegue seguro: primero `warn` y `audit`, y `enforce` cuando las infracciones lleguen a cero
- Al extraer infracciones de PSA desde el registro de auditoría de `kube-apiserver`

**No es para esta habilidad:** decidir bajo qué perfil debe ejecutarse una carga de trabajo o qué cambios en `securityContext` exige `Restricted`. Usa `implementing-kubernetes-pod-security-standards`.

## Requisitos previos

- Kubernetes v1.25+ (PSA es estable/GA)
- `kubectl` con acceso `cluster-admin`
- Sin dependencia de herramientas externas: PSA está integrado en `kube-apiserver`

## Estándares de seguridad de pods

### Perfil `Privileged`
- **Sin restricciones**: no aplica bloqueos
- Caso de uso: pods a nivel de sistema (`kube-system`, monitoreo)

### Perfil `Baseline`
- **Mínimamente restrictivo**: evita escaladas de privilegios conocidas
- Bloquea: contenedores privilegiados, `hostPID`, `hostIPC`, `hostNetwork`, `hostPorts`, ciertos tipos de volumen y añadir capacidades más allá de los valores predeterminados del runtime

### Perfil `Restricted`
- **Altamente restrictivo**: sigue las mejores prácticas de seguridad
- Requiere: ejecución no root, eliminar todas las capacidades (`drop: ALL`), perfil seccomp `RuntimeDefault` y consideraciones de sistema de archivos raíz de solo lectura
- Bloquea: todo lo de `Baseline` más ejecución como root, escalada de privilegios y tipos de volumen no aprobados

## Modos de aplicación

| Modo | Comportamiento | Caso de uso |
|------|----------|----------|
| `enforce` | Rechaza pods que infrinjan la política | Aplicación en producción |
| `audit` | Registra infracciones en el log de auditoría | Evaluación previa a la aplicación |
| `warn` | Muestra advertencias al usuario | Retroalimentación para desarrolladores |

## Implementación

### Aplicar al espacio de nombres mediante etiquetas

```yaml
# Restricted enforcement with audit and warn
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: v1.28
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.28
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.28
```

```yaml
# Baseline enforcement for staging
apiVersion: v1
kind: Namespace
metadata:
  name: staging
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/enforce-version: v1.28
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: v1.28
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: v1.28
```

```yaml
# Privileged for system namespaces
apiVersion: v1
kind: Namespace
metadata:
  name: kube-system
  labels:
    pod-security.kubernetes.io/enforce: privileged
```

### Aplicar etiquetas con `kubectl`

```bash
# Set restricted enforcement
kubectl label namespace production \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.28 \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted

# Set baseline enforcement
kubectl label namespace staging \
  pod-security.kubernetes.io/enforce=baseline \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted

# Check current labels
kubectl get namespace production -o jsonpath='{.metadata.labels}' | jq .
```

## Pruebas en seco (`dry-run`)

```bash
# Test what would happen with restricted policy on a namespace
kubectl label --dry-run=server --overwrite namespace staging \
  pod-security.kubernetes.io/enforce=restricted

# Output shows existing pods that would violate the policy
# Warning: existing pods in namespace "staging" violate the new PodSecurity enforce level "restricted:latest"
```

## Valores predeterminados globales (`AdmissionConfiguration`)

```yaml
# /etc/kubernetes/psa-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: PodSecurity
    configuration:
      apiVersion: pod-security.admission.config.k8s.io/v1
      kind: PodSecurityConfiguration
      defaults:
        enforce: baseline
        enforce-version: latest
        audit: restricted
        audit-version: latest
        warn: restricted
        warn-version: latest
      exemptions:
        usernames: []
        runtimeClasses: []
        namespaces:
          - kube-system
          - kube-public
          - kube-node-lease
          - calico-system
          - gatekeeper-system
          - monitoring
          - falco
```

### Aplicar al servidor de API

```bash
# Add to kube-apiserver manifests
# /etc/kubernetes/manifests/kube-apiserver.yaml
spec:
  containers:
  - command:
    - kube-apiserver
    - --admission-control-config-file=/etc/kubernetes/psa-config.yaml
    volumeMounts:
    - name: psa-config
      mountPath: /etc/kubernetes/psa-config.yaml
      readOnly: true
  volumes:
  - name: psa-config
    hostPath:
      path: /etc/kubernetes/psa-config.yaml
      type: File
```

## Ejemplos de pods conformes

### Pod conforme con `Restricted`

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: restricted-pod
  namespace: production
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 3000
    fsGroup: 2000
    seccompProfile:
      type: RuntimeDefault
  automountServiceAccountToken: false
  containers:
    - name: app
      image: myregistry/myapp:v1.0.0
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
      resources:
        limits:
          cpu: 500m
          memory: 256Mi
        requests:
          cpu: 100m
          memory: 128Mi
      volumeMounts:
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: tmp
      emptyDir: {}
```

### Pod conforme con `Baseline`

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: baseline-pod
  namespace: staging
spec:
  containers:
    - name: app
      image: myregistry/myapp:v1.0.0
      securityContext:
        allowPrivilegeEscalation: false
      resources:
        limits:
          cpu: 500m
          memory: 256Mi
```

## Migración desde `PodSecurityPolicy`

### Paso 1: Auditar estado actual
```bash
# Check existing PSPs
kubectl get psp

# Check which service accounts use which PSP
kubectl get clusterrolebinding -o json | \
  jq '.items[] | select(.roleRef.name | startswith("psp-")) | {name: .metadata.name, subjects: .subjects}'
```

### Paso 2: Mapear PSP a perfiles PSA
```bash
# For each namespace, determine required PSA level
for ns in $(kubectl get ns -o jsonpath='{.items[*].metadata.name}'); do
  echo "Namespace: $ns"
  kubectl label --dry-run=server namespace $ns \
    pod-security.kubernetes.io/enforce=restricted 2>&1 | head -5
done
```

### Paso 3: Aplicar etiquetas PSA (primero auditoría)
```bash
# Start with audit mode
kubectl label namespace production \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted
```

### Paso 4: Revisar y corregir infracciones
```bash
# Check audit logs for violations
kubectl get events --field-selector reason=FailedCreate -A
```

### Paso 5: Habilitar aplicación (`enforce`)
```bash
kubectl label namespace production \
  pod-security.kubernetes.io/enforce=restricted
```

## Supervisión

```bash
# Check PSA violations in events
kubectl get events --all-namespaces --field-selector reason=FailedCreate

# Check audit logs
kubectl logs -n kube-system kube-apiserver-* | grep "pod-security.kubernetes.io"

# List namespace PSA labels
kubectl get namespaces -L pod-security.kubernetes.io/enforce
```

## Prácticas recomendadas

1. **Comienza con `audit` y `warn`** antes de `enforce` para evaluar el impacto
2. **Usa `dry-run`** para probar la aplicación antes de guardar cambios
3. **Exime espacios de nombres del sistema** (`kube-system`, monitoreo) en los valores predeterminados del clúster
4. **Fija la versión** (`enforce-version`) para obtener un comportamiento predecible entre actualizaciones
5. **Establece `baseline` global** como valor predeterminado y restringe espacios de nombres específicos
6. **Combina con Gatekeeper** para políticas personalizadas adicionales más allá de PSA
7. **Utiliza el perfil `restricted`** para todas las cargas de trabajo en producción
8. **Documenta las exenciones** con una justificación clara