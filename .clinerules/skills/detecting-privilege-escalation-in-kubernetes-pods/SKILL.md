---
name: detección-de-escalada-de-privilegios-en-pods-de-kubernetes
description: >-
  Detecta y previene la escalada de privilegios dentro de pods de Kubernetes combinando
  control de admisión (políticas OPA), monitoreo en tiempo de ejecución (Falco) y análisis
  de registros de auditoría de contextos de seguridad, capacidades de Linux y patrones de
  syscalls. Úsalo al investigar un pod ejecutándose como root o con privilegios, endurecer
  cargas de trabajo contra escalada dentro del pod o cazar contenedores que excedan su
  alcance previsto. Palabras clave: allowPrivilegeEscalation, runAsRoot, capabilities,
  securityContext, OPA, Falco, registro de auditoría. No usar para escalada mediante RBAC
  y permisos de cuenta de servicio: usa auditing-kubernetes-rbac-privilege-escalation.
domain: ciberseguridad
subdomain: seguridad-de-contenedores
tags:
- kubernetes
- escalada-de-privilegios
- contexto-de-seguridad
- capacidades
- detección
- seguridad-de-pods
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Restore Access
- Password Authentication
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
- T1068
---

# Detección de Escalada de Privilegios en Pods de Kubernetes

## Visión General

La escalada de privilegios en Kubernetes ocurre cuando un pod o contenedor obtiene permisos elevados más allá de su alcance previsto. Esto incluye ejecutarse como root, usar modo privilegiado, montar sistemas de archivos del host, habilitar capacidades peligrosas de Linux o explotar vulnerabilidades del kernel. La detección combina control de admisión (prevención), monitoreo en tiempo de ejecución (detección) y registros de auditoría (investigación).


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar escalada de privilegios en pods de Kubernetes
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Clúster de Kubernetes v1.25+ (soporte para Pod Security Admission)
- kubectl con acceso cluster-admin
- Falco o herramienta similar de seguridad en tiempo de ejecución
- OPA Gatekeeper o Kyverno para políticas de admisión

## Vectores de Escalada de Privilegios en Kubernetes

| Vector | Riesgo | Método de Detección |
|--------|--------|---------------------|
| privileged: true | Acceso completo al host | Control de admisión + auditoría |
| hostPID: true | Acceso a procesos del host | Control de admisión |
| hostNetwork: true | Acceso a la pila de red del host | Control de admisión |
| Volúmenes hostPath | Lectura/escritura del sistema de archivos del host | Control de admisión |
| Capacidad SYS_ADMIN | Acceso casi privilegiado | Admisión + tiempo de ejecución |
| allowPrivilegeEscalation: true | Explotación de setuid/setgid | Control de admisión |
| runAsUser: 0 | Root dentro del contenedor | Control de admisión |
| automountServiceAccountToken | Robo de token para acceso a la API | Control de admisión |
| /proc o /sys escribibles | Manipulación de parámetros del kernel | Monitoreo en tiempo de ejecución |

## Detección con Control de Admisión

### Pod Security Admission (Integrado)

```yaml
# Enforce restricted policy on namespace
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

### Políticas de OPA Gatekeeper

```yaml
# Block dangerous capabilities
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sdangerouspriv
spec:
  crd:
    spec:
      names:
        kind: K8sDangerousPriv
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8sdangerouspriv

        dangerous_caps := {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "NET_ADMIN", "NET_RAW"}

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          cap := container.securityContext.capabilities.add[_]
          dangerous_caps[cap]
          msg := sprintf("Container %v adds dangerous capability: %v", [container.name, cap])
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          container.securityContext.privileged == true
          msg := sprintf("Container %v runs in privileged mode", [container.name])
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          container.securityContext.allowPrivilegeEscalation == true
          msg := sprintf("Container %v allows privilege escalation", [container.name])
        }

        violation[{"msg": msg}] {
          input.review.object.spec.hostPID == true
          msg := "Pod uses host PID namespace"
        }

        violation[{"msg": msg}] {
          input.review.object.spec.hostNetwork == true
          msg := "Pod uses host network"
        }
```

## Detección en Tiempo de Ejecución con Falco

```yaml
# /etc/falco/rules.d/privesc-detection.yaml
- rule: Setuid Binary Execution in Container
  desc: Detect execution of setuid/setgid binaries in a container
  condition: >
    spawned_process and container and
    (proc.name in (su, sudo, newgrp, chsh, passwd) or
     proc.is_exe_upper_layer=true)
  output: >
    Setuid/setgid binary executed in container
    (user=%user.name container=%container.name image=%container.image.repository
     command=%proc.cmdline parent=%proc.pname)
  priority: WARNING
  tags: [container, privilege-escalation, T1548]

- rule: Capability Gained in Container
  desc: Detect when a process gains elevated capabilities
  condition: >
    evt.type = capset and container and
    evt.arg.cap != ""
  output: >
    Process gained capabilities in container
    (container=%container.name image=%container.image.repository
     capabilities=%evt.arg.cap command=%proc.cmdline)
  priority: WARNING
  tags: [container, privilege-escalation, T1548.001]

- rule: Container with Dangerous Capabilities Started
  desc: Detect container launched with dangerous capabilities
  condition: >
    container_started and container and
    (container.image.repository != "registry.k8s.io/pause") and
    (container.cap_effective contains SYS_ADMIN or
     container.cap_effective contains SYS_PTRACE or
     container.cap_effective contains SYS_MODULE)
  output: >
    Container with dangerous capabilities
    (container=%container.name image=%container.image.repository
     caps=%container.cap_effective)
  priority: CRITICAL
  tags: [container, privilege-escalation, T1068]

- rule: Write to /etc/passwd in Container
  desc: Detect writes to /etc/passwd inside container
  condition: >
    open_write and container and fd.name = /etc/passwd
  output: >
    Write to /etc/passwd in container
    (container=%container.name image=%container.image.repository
     command=%proc.cmdline user=%user.name)
  priority: CRITICAL
  tags: [container, privilege-escalation, T1136]
```

## Detección en Registros de Auditoría de Kubernetes

```yaml
# audit-policy.yaml - Capture privilege escalation events
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  # Log pod creation with security context details
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["pods"]
    verbs: ["create", "update", "patch"]

  # Log privilege escalation attempts
  - level: RequestResponse
    resources:
      - group: "rbac.authorization.k8s.io"
        resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]
    verbs: ["create", "update", "patch", "bind", "escalate"]

  # Log service account token requests
  - level: Metadata
    resources:
      - group: ""
        resources: ["serviceaccounts/token"]
    verbs: ["create"]
```

### Consultar Registros de Auditoría para Escalada de Privilegios

```bash
# Find pods created with privileged security context
kubectl logs -n kube-system kube-apiserver-* | \
  jq 'select(.verb == "create" and .objectRef.resource == "pods") |
  select(.requestObject.spec.containers[].securityContext.privileged == true)'

# Find RBAC escalation attempts
kubectl logs -n kube-system kube-apiserver-* | \
  jq 'select(.objectRef.resource == "clusterrolebindings" and .verb == "create")'
```

## Playbook de Investigación

```bash
# Check pod security context
kubectl get pod <pod-name> -n <ns> -o jsonpath='{.spec.containers[*].securityContext}'

# Check effective capabilities
kubectl exec <pod-name> -n <ns> -- cat /proc/1/status | grep -i cap

# List pods running as root
kubectl get pods --all-namespaces -o json | \
  jq '.items[] | select(.spec.containers[].securityContext.runAsUser == 0 or .spec.containers[].securityContext.privileged == true) | {name: .metadata.name, ns: .metadata.namespace}'

# Check for hostPath volumes
kubectl get pods --all-namespaces -o json | \
  jq '.items[] | select(.spec.volumes[]?.hostPath != null) | {name: .metadata.name, ns: .metadata.namespace, paths: [.spec.volumes[].hostPath.path]}'
```

## Mejores Prácticas

1. **Habilitar Pod Security Admission** en nivel `restricted` para namespaces de producción
2. **Eliminar TODAS las capacidades** y volver a agregar únicamente las necesarias
3. **Establecer allowPrivilegeEscalation: false** en todos los contenedores
4. **Ejecutar como no-root** (runAsNonRoot: true, runAsUser > 0)
5. **Deshabilitar automountServiceAccountToken** a menos que se requiera acceso a la API
6. **Monitorear con Falco** intentos de escalada de privilegios en tiempo de ejecución
7. **Auditar cambios de RBAC** con los registros de auditoría de Kubernetes
8. **Usar perfiles seccomp** para restringir syscalls
