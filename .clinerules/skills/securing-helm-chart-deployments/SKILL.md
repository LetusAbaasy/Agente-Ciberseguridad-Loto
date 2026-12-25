---
name: aseguramiento-de-despliegues-de-helm-charts
description: >-
  Asegura despliegues de Helm charts verificando firmas y procedencia del chart, renderizando y
  analizando plantillas en busca de configuraciones incorrectas, imponiendo contextos de seguridad de pods a través de values.yaml,
  moviendo secretos a un almacén externo en lugar de valores de Helm y limitando el RBAC para operaciones
  de Helm en CI/CD. Úsese al desplegar charts en Kubernetes o al revisar procedencia de charts,
  plantillas o RBAC de lanzamientos. Palabras clave: Helm, provenance file, helm verify, helm lint,
  values.yaml, Tiller-less, release RBAC, external secrets. No usar para escanear los
  manifiestos renderizados en sí; use scanning-kubernetes-manifests-with-kubesec.
domain: cybersecurity
subdomain: container-security
tags:
- helm
- kubernetes
- seguridad-de-charts
- cadena-de-suministro
- seguridad-de-configuracion
- despliegue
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
- T1195
---

# Aseguramiento de Despliegues de Helm Charts

## Descripción General

Helm es el gestor de paquetes de Kubernetes. Asegurar despliegues de Helm requiere validar la procedencia de los charts, escanear plantillas en busca de configuraciones de seguridad incorrectas, imponer contextos de seguridad de pods, gestionar secretos de forma segura y controlar RBAC para las operaciones de Helm.


## Cuándo Usar

- Al desplegar o configurar capacidades de aseguramiento de despliegues de Helm charts en su entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Helm 3.12+ instalado
- `kubectl` con acceso al clúster
- GnuPG para firma y verificación de charts
- `kubesec` o `checkov` para escaneo de plantillas

## Procedencia e Integridad del Chart

### Firmar un Helm Chart

```bash
# Generate GPG key for signing
gpg --full-generate-key

# Package and sign chart
helm package ./mychart --sign --key "helm-signing@example.com" --keyring ~/.gnupg/pubring.gpg

# Verify chart signature
helm verify mychart-0.1.0.tgz --keyring ~/.gnupg/pubring.gpg
```

### Verificar el Chart Antes de Instalar

```bash
# Verify chart from repository
helm pull myrepo/mychart --verify --keyring /path/to/keyring.gpg

# Check chart provenance file
cat mychart-0.1.0.tgz.prov
```

## Escaneo de Seguridad de Plantillas

### Renderizar y Escanear Plantillas

```bash
# Render templates without deploying
helm template myrelease ./mychart --values values-prod.yaml > rendered.yaml

# Scan with kubesec
kubesec scan rendered.yaml

# Scan with checkov
checkov -f rendered.yaml --framework kubernetes

# Scan with trivy
trivy config rendered.yaml

# Scan with kube-linter
kube-linter lint rendered.yaml
```

### Helm Lint para Configuraciones Incorrectas

```bash
# Lint chart
helm lint ./mychart --values values-prod.yaml --strict

# Lint with debug output
helm lint ./mychart --debug
```

## Aplicación de Contextos de Seguridad en values.yaml

```yaml
# values.yaml - Security hardened defaults
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  runAsGroup: 3000
  fsGroup: 2000
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop:
      - ALL

podSecurityContext:
  seccompProfile:
    type: RuntimeDefault

resources:
  limits:
    cpu: 500m
    memory: 512Mi
  requests:
    cpu: 100m
    memory: 128Mi

networkPolicy:
  enabled: true

serviceAccount:
  create: true
  automountServiceAccountToken: false

image:
  pullPolicy: Always
  # Use digest instead of tag for immutability
  # tag: "1.0.0"
  # digest: "sha256:abc123..."
```

### Plantilla con Contextos de Seguridad

```yaml
# templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "mychart.fullname" . }}
spec:
  template:
    spec:
      automountServiceAccountToken: {{ .Values.serviceAccount.automountServiceAccountToken }}
      securityContext:
        {{- toYaml .Values.podSecurityContext | nindent 8 }}
      containers:
        - name: {{ .Chart.Name }}
          securityContext:
            {{- toYaml .Values.securityContext | nindent 12 }}
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
```

## Gestión de Secretos

### Usar Secretos Externos (No Valores de Helm)

```yaml
# templates/external-secret.yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {{ include "mychart.fullname" . }}-secrets
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: aws-secretsmanager
    kind: ClusterSecretStore
  target:
    name: {{ include "mychart.fullname" . }}-secrets
  data:
    - secretKey: db-password
      remoteRef:
        key: production/database
        property: password
```

### Complemento helm-secrets

```bash
# Install helm-secrets plugin
helm plugin install https://github.com/jkroepke/helm-secrets

# Encrypt values file
helm secrets encrypt values-secrets.yaml

# Deploy with encrypted secrets
helm secrets install myrelease ./mychart -f values.yaml -f values-secrets.yaml

# Decrypt for editing
helm secrets edit values-secrets.yaml
```

## RBAC para Operaciones de Helm

```yaml
# helm-deployer-role.yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: helm-deployer
  namespace: production
rules:
  - apiGroups: ["", "apps", "batch", "networking.k8s.io"]
    resources: ["deployments", "services", "configmaps", "secrets", "ingresses", "jobs"]
    verbs: ["get", "list", "create", "update", "patch", "delete"]
  - apiGroups: [""]
    resources: ["pods", "pods/log"]
    verbs: ["get", "list"]

---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: helm-deployer-binding
  namespace: production
subjects:
  - kind: ServiceAccount
    name: helm-deployer
    namespace: production
roleRef:
  kind: Role
  name: helm-deployer
  apiGroup: rbac.authorization.k8s.io
```

## Pipeline de Seguridad de Helm en CI/CD

```yaml
# .github/workflows/helm-security.yaml
name: Helm Chart Security
on:
  pull_request:
    paths: ['charts/**']

jobs:
  lint-and-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Helm lint
        run: helm lint ./charts/mychart --strict

      - name: Render templates
        run: helm template test ./charts/mychart -f charts/mychart/values.yaml > rendered.yaml

      - name: Scan with kube-linter
        uses: stackrox/kube-linter-action@v1
        with:
          directory: rendered.yaml

      - name: Scan with trivy
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: config
          scan-ref: rendered.yaml

      - name: Scan with checkov
        uses: bridgecrewio/checkov-action@master
        with:
          file: rendered.yaml
          framework: kubernetes
```

## Mejores Prácticas

1. **Firmar charts** con GPG y verificarlos antes de la instalación
2. **Renderizar y escanear** plantillas antes de desplegar para detectar configuraciones incorrectas
3. **Imponer contextos de seguridad** en los valores predeterminados de `values.yaml`
4. **Nunca almacenar secretos** en valores de Helm; utilice secretos externos o el complemento `helm-secrets`
5. **Usar digests de imagen** en lugar de etiquetas para referencias inmutables
6. **Restringir el RBAC de Helm** al privilegio mínimo por espacio de nombres
7. **Fijar versiones de charts** en requisitos; nunca use `latest`
8. **Ejecutar lint estrictamente** en CI con la bandera `--strict`
9. **Revisar charts de terceros** antes de desplegarlos en producción
10. **Usar hooks de prueba de Helm** para validar despliegues tras la instalación
