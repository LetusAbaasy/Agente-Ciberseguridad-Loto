---
name: implementando-politica-como-codigo-con-open-policy-agent
description: 'Implementa aplicación de políticas como código con Open Policy Agent (OPA)
  y Gatekeeper para Kubernetes y pipelines CI/CD, cubriendo escritura de políticas en Rego,
  despliegue de OPA Gatekeeper como controlador de admisión en Kubernetes, pruebas de políticas
  en desarrollo e integración de evaluación de políticas en pipelines de despliegue. Úsalo al escribir
  políticas Rego, desplegar control de admisión Gatekeeper o establecer compuertas de política como código
  en pipelines CI/CD.

  '
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- opa
- gatekeeper
- policy-as-code
- kubernetes
- secure-sdlc
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
nist_csf:
- PR.PS-01
- GV.SC-07
- ID.IM-04
- PR.PS-04
mitre_attack:
- T1195
- T1554
- T1059.004
- T1610
- T1611
---

# Implementación de política como código con Open Policy Agent

## Cuándo utilizarlo

- Al hacer cumplir políticas organizacionales de seguridad de forma programática en clústeres de Kubernetes
- Al requerir control de admisión que bloquee la creación de recursos no conformes
- Al implementar gobernanza de políticas con control de versiones, pruebas y auditoría
- Al estandarizar reglas de seguridad en múltiples clústeres y entornos
- Al necesitar un motor de políticas flexible que se extienda más allá de Kubernetes hacia API y CI/CD

**No utilizar** para escaneo de vulnerabilidades (usa Trivy o Checkov), detección de amenazas en tiempo de ejecución (usa Falco) ni aplicación de políticas de red (usa Kubernetes NetworkPolicy o Calico).

## Requisitos previos

- Clúster de Kubernetes con acceso administrativo para la instalación de Gatekeeper
- Helm para el despliegue de Gatekeeper
- CLI de OPA o `conftest` para pruebas locales de políticas
- Conocimientos de Rego para redacción de políticas

## Flujo de trabajo

### Paso 1: Instalar OPA Gatekeeper

```bash
# Install Gatekeeper via Helm
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm install gatekeeper gatekeeper/gatekeeper \
  --namespace gatekeeper-system --create-namespace \
  --set replicas=3 \
  --set audit.replicas=1 \
  --set audit.writeToRAMDisk=true
```

### Paso 2: Crear plantillas de restricción (`ConstraintTemplates`)

```yaml
# templates/k8s-required-labels.yaml
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequiredlabels
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredLabels
      validation:
        openAPIV3Schema:
          type: object
          properties:
            labels:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredlabels
        violation[{"msg": msg}] {
          provided := {label | input.review.object.metadata.labels[label]}
          required := {label | label := input.parameters.labels[_]}
          missing := required - provided
          count(missing) > 0
          msg := sprintf("Missing required labels: %v", [missing])
        }

---
# templates/k8s-container-limits.yaml
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8scontainerlimits
spec:
  crd:
    spec:
      names:
        kind: K8sContainerLimits
      validation:
        openAPIV3Schema:
          type: object
          properties:
            cpu:
              type: string
            memory:
              type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8scontainerlimits
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.resources.limits.cpu
          msg := sprintf("Container %v has no CPU limit", [container.name])
        }
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.resources.limits.memory
          msg := sprintf("Container %v has no memory limit", [container.name])
        }

---
# templates/k8s-block-privileged.yaml
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sblockprivileged
spec:
  crd:
    spec:
      names:
        kind: K8sBlockPrivileged
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8sblockprivileged
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          container.securityContext.privileged == true
          msg := sprintf("Privileged container not allowed: %v", [container.name])
        }
        violation[{"msg": msg}] {
          container := input.review.object.spec.initContainers[_]
          container.securityContext.privileged == true
          msg := sprintf("Privileged init container not allowed: %v", [container.name])
        }
```

### Paso 3: Aplicar restricciones (`Constraints`)

```yaml
# constraints/require-labels.yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredLabels
metadata:
  name: require-team-labels
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Namespace"]
      - apiGroups: ["apps"]
        kinds: ["Deployment", "StatefulSet"]
    excludedNamespaces:
      - kube-system
      - gatekeeper-system
  parameters:
    labels:
      - "team"
      - "environment"
      - "cost-center"

---
# constraints/block-privileged.yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sBlockPrivileged
metadata:
  name: block-privileged-containers
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
      - apiGroups: ["apps"]
        kinds: ["Deployment", "DaemonSet", "StatefulSet"]
    excludedNamespaces:
      - kube-system
```

### Paso 4: Probar políticas con `conftest`

```bash
# Install conftest
brew install conftest

# Test Kubernetes manifests against OPA policies locally
conftest test deployment.yaml --policy policies/ --output json

# Test Terraform against OPA policies
conftest test terraform/main.tf --policy policies/terraform/ --parser hcl2

# Test Dockerfiles
conftest test Dockerfile --policy policies/docker/
```

```rego
# policies/kubernetes/deny_latest_tag.rego
package kubernetes

deny[msg] {
  input.kind == "Deployment"
  container := input.spec.template.spec.containers[_]
  endswith(container.image, ":latest")
  msg := sprintf("Container %v uses :latest tag. Pin to specific version.", [container.name])
}

deny[msg] {
  input.kind == "Deployment"
  container := input.spec.template.spec.containers[_]
  not contains(container.image, ":")
  msg := sprintf("Container %v has no tag. Pin to specific version.", [container.name])
}
```

### Paso 5: Integrar pruebas de políticas en CI/CD

```yaml
# .github/workflows/policy-test.yml
name: Policy Validation

on:
  pull_request:
    paths: ['k8s/**', 'terraform/**', 'policies/**']

jobs:
  conftest:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install conftest
        run: |
          wget -q https://github.com/open-policy-agent/conftest/releases/download/v0.50.0/conftest_0.50.0_Linux_x86_64.tar.gz
          tar xzf conftest_0.50.0_Linux_x86_64.tar.gz
          sudo mv conftest /usr/local/bin/
      - name: Test K8s manifests
        run: conftest test k8s/**/*.yaml --policy policies/kubernetes/ --output json
      - name: Test Terraform
        run: conftest test terraform/*.tf --policy policies/terraform/ --parser hcl2
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **OPA** | Open Policy Agent: motor de políticas de propósito general que utiliza el lenguaje Rego para tomar decisiones |
| **Rego** | Lenguaje declarativo de consultas de OPA para escribir reglas de políticas |
| **Gatekeeper** | Integración nativa de OPA en Kubernetes que implementa control de admisión mediante `ConstraintTemplates` |
| **ConstraintTemplate** | CRD que define la lógica Rego de la política y el esquema de parámetros para una clase de restricciones |
| **Constraint** | Instancia de un `ConstraintTemplate` con parámetros específicos y alcance (qué recursos verificar) |
| **Controlador de admisión** | Componente de Kubernetes que intercepta solicitudes a la API antes de persistirlas y puede permitirlas o denegarlas |
| **conftest** | Herramienta CLI para probar datos estructurados (YAML, JSON, HCL) frente a políticas OPA |

## Herramientas y sistemas

- **Open Policy Agent (OPA)**: Motor de políticas de propósito general para aplicación unificada
- **Gatekeeper**: Controlador de admisión de Kubernetes construido sobre OPA con configuración basada en CRD
- **conftest**: Marco de pruebas para políticas OPA frente a archivos de configuración
- **Kyverno**: Motor alternativo de políticas para Kubernetes basado en YAML (no requiere Rego)
- **Styra DAS**: Plataforma comercial de gestión OPA con redacción, pruebas y distribución de políticas

## Escenarios comunes

### Escenario: Aplicar estándares de seguridad de contenedores entre clústeres

**Contexto**: Varios equipos de desarrollo despliegan en clústeres compartidos de Kubernetes. Algunos ejecutan contenedores privilegiados e imágenes sin límites de recursos, generando problemas de seguridad y estabilidad.

**Enfoque**:
1. Despliega Gatekeeper en todos los clústeres mediante GitOps (chart Helm en un repositorio FluxCD)
2. Crea `ConstraintTemplates` para: prohibir contenedores privilegiados, exigir límites de recursos, exigir etiquetas obligatorias y prohibir la etiqueta `:latest`
3. Inicia con `enforcementAction: warn` para identificar infracciones sin bloquear despliegues
4. Notifica a los equipos sobre las infracciones y ofrece una ventana de remediación de 2 semanas
5. Cambia a `enforcementAction: deny` tras finalizar el periodo de remediación
6. Agrega `excludedNamespaces` para `kube-system` y espacios de nombres de monitoreo

**Errores frecuentes**: Desplegar Gatekeeper directamente en modo `deny` puede interrumpir cargas de trabajo existentes. Comienza siempre en modo `warn`. Políticas demasiado restrictivas sin exenciones para espacios de nombres del sistema pueden impedir el funcionamiento de componentes críticos del clúster.

## Formato de salida

```
OPA Policy Evaluation Report
==============================
Cluster: production-east
Date: 2026-02-23
Gatekeeper Version: 3.16.0

CONSTRAINT SUMMARY:
  K8sRequiredLabels:        12 violations (warn)
  K8sBlockPrivileged:        0 violations (deny)
  K8sContainerLimits:        8 violations (deny)
  K8sBlockLatestTag:         3 violations (deny)

BLOCKED DEPLOYMENTS (deny):
  [K8sContainerLimits] deployment/api-server in ns/payments
    - Container 'api' has no memory limit
  [K8sBlockLatestTag] deployment/frontend in ns/web
    - Container 'nginx' uses :latest tag

AUDIT VIOLATIONS (warn):
  [K8sRequiredLabels] namespace/staging
    - Missing labels: {cost-center}
```