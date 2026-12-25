---
name: aseguramiento-de-kubernetes-en-la-nube
description: 'Refuerza clústeres administrados de Kubernetes en EKS, AKS y GKE implementando
  Pod Security Standards, políticas de red, identidad de carga de trabajo (IRSA para EKS, Workload
  Identity para GKE, Managed Identities para AKS), alcance de RBAC, controles de admisión de imágenes
  y monitoreo de seguridad en tiempo de ejecución. Úsese al desplegar un nuevo clúster administrado de Kubernetes
  con requisitos de seguridad o al reforzar un clúster existente de EKS, AKS o GKE después de
  una auditoría o hallazgo de pentest.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-de-kubernetes
- eks
- aks
- gke
- pod-security-standards
- entorno-de-ejecucion-de-contenedores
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
- T1610
---

# Aseguramiento de Kubernetes en la Nube

## Cuándo Usar

- Al desplegar nuevos clústeres administrados de Kubernetes en producción con requisitos de seguridad
- Al reforzar clústeres existentes de EKS, AKS o GKE después de una auditoría de seguridad o un hallazgo de pentest
- Al implementar identidad de carga de trabajo para eliminar credenciales estáticas en la nube dentro de los pods
- Al aplicar políticas de seguridad de pods en los espacios de nombres para prevenir escapes de contenedores
- Al integrar monitoreo de seguridad en tiempo de ejecución para detectar amenazas a nivel de contenedor

**No usar** para despliegues de contenedores que no sean de Kubernetes como ECS Fargate o Azure Container Instances, para seguridad a nivel de aplicación dentro de contenedores (consulte `securing-serverless-functions`) ni para seguridad de pipelines CI/CD (consulte `implementing-cloud-devsecops`).

## Requisitos Previos

- Clúster administrado de Kubernetes aprovisionado en EKS, AKS o GKE con acceso de administrador
- `kubectl` configurado con credenciales de administrador del clúster
- Familiaridad con RBAC de Kubernetes, espacios de nombres y contextos de seguridad
- Complemento de interfaz de red de contenedores compatible con políticas de red (Calico, Cilium)

## Flujo de Trabajo

### Paso 1: Aplicar Pod Security Standards

Aplique etiquetas de Pod Security Admission a nivel de espacio de nombres para imponer el perfil `Restricted` en los espacios de nombres de producción. Pod Security Policies se eliminaron en Kubernetes v1.25 y se reemplazaron por Pod Security Admission.

```yaml
# Production namespace with restricted Pod Security Standard
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
---
# Staging namespace with baseline enforcement
apiVersion: v1
kind: Namespace
metadata:
  name: staging
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

```yaml
# Pod spec compliant with restricted profile
apiVersion: v1
kind: Pod
metadata:
  name: secure-app
  namespace: production
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    fsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: company/app:v2.1@sha256:abc123...
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: "500m"
          memory: "256Mi"
        requests:
          cpu: "100m"
          memory: "128Mi"
```

### Paso 2: Configurar Identidad de Carga de Trabajo Nativa de la Nube

Elimine credenciales estáticas en la nube dentro de los pods vinculando cuentas de servicio de Kubernetes a roles IAM de la nube.

```bash
# EKS: IAM Roles for Service Accounts (IRSA)
eksctl create iamserviceaccount \
  --cluster production-cluster \
  --namespace production \
  --name web-app-sa \
  --attach-policy-arn arn:aws:iam::123456789012:policy/WebAppS3ReadOnly \
  --approve

# GKE: Workload Identity
gcloud iam service-accounts create web-app-sa \
  --project=my-gcp-project

gcloud iam service-accounts add-iam-policy-binding \
  web-app-sa@my-gcp-project.iam.gserviceaccount.com \
  --role roles/storage.objectViewer \
  --member "serviceAccount:my-gcp-project.svc.id.goog[production/web-app-sa]"

kubectl annotate serviceaccount web-app-sa \
  --namespace production \
  iam.gke.io/gcp-service-account=web-app-sa@my-gcp-project.iam.gserviceaccount.com

# AKS: Azure AD Workload Identity
az identity create --name web-app-identity --resource-group production-rg
az identity federated-credential create \
  --name web-app-federation \
  --identity-name web-app-identity \
  --resource-group production-rg \
  --issuer "$(az aks show -n production-cluster -g production-rg --query oidcIssuerProfile.issuerUrl -o tsv)" \
  --subject system:serviceaccount:production:web-app-sa
```

### Paso 3: Implementar Políticas de Red

Despliegue políticas de red para restringir la comunicación pod a pod siguiendo el principio de privilegio mínimo. De forma predeterminada, Kubernetes permite que todos los pods se comuniquen entre sí.

```yaml
# Default deny all ingress and egress in production namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
# Allow web-app to receive traffic from ingress controller only
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-ingress-to-web
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: web-app
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              name: ingress-nginx
      ports:
        - protocol: TCP
          port: 8080
---
# Allow web-app to connect to database only
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web-to-db
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: web-app
  policyTypes:
    - Egress
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: postgres
      ports:
        - protocol: TCP
          port: 5432
    - to:
        - namespaceSelector: {}
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
```

### Paso 4: Configurar RBAC con Privilegio Mínimo

Limite los roles RBAC de Kubernetes a espacios de nombres y recursos específicos. Evite `ClusterRoleBindings` para usuarios no administrativos.

```yaml
# Developer role scoped to specific namespace
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: developer-role
  namespace: staging
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log", "services", "configmaps"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list", "watch", "update", "patch"]
  # Explicitly deny secrets access
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: developer-binding
  namespace: staging
subjects:
  - kind: Group
    name: developers
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: Role
  name: developer-role
  apiGroup: rbac.authorization.k8s.io
```

### Paso 5: Desplegar Controles de Admisión de Imágenes

Utilice controladores de admisión para garantizar que solo se desplieguen imágenes firmadas de registros de confianza. Implemente OPA/Gatekeeper o Kyverno para la aplicación de políticas.

```yaml
# Kyverno policy: require images from approved registries
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-registries
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: "Images must come from approved registries"
        pattern:
          spec:
            containers:
              - image: "123456789012.dkr.ecr.us-east-1.amazonaws.com/* | gcr.io/my-gcp-project/*"
---
# Kyverno policy: require image digest (no mutable tags)
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-image-digest
spec:
  validationFailureAction: Enforce
  rules:
    - name: require-digest
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: "Images must use digest references, not tags"
        pattern:
          spec:
            containers:
              - image: "*@sha256:*"
```

### Paso 6: Habilitar Monitoreo de Seguridad en Tiempo de Ejecución

Despliegue herramientas de seguridad en tiempo de ejecución para detectar comportamientos anómalos dentro de los contenedores, incluyendo ejecución de procesos, modificaciones del sistema de archivos y conexiones de red.

```bash
# Deploy Falco for runtime threat detection
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco \
  --namespace falco-system --create-namespace \
  --set falcosidekick.enabled=true \
  --set falcosidekick.config.slack.webhookurl="https://hooks.slack.com/services/xxx"

# Run kube-bench for CIS Kubernetes Benchmark assessment
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job-eks.yaml
kubectl logs -l app=kube-bench
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Pod Security Standards | Tres perfiles (`Privileged`, `Baseline`, `Restricted`) aplicados mediante Pod Security Admission que controlan las capacidades del contexto de seguridad de los pods |
| Identidad de Carga de Trabajo | Mecanismo nativo de la nube que vincula cuentas de servicio de Kubernetes a roles IAM de la nube para acceso a API sin credenciales (IRSA, GKE WI, AKS MI) |
| Política de Red | Recurso de Kubernetes que define los flujos de tráfico de entrada y salida permitidos entre pods, aplicado por el complemento CNI |
| Controlador de Admisión | Complemento de Kubernetes que intercepta solicitudes de API antes de la persistencia para validar o mutar recursos según políticas de seguridad |
| RBAC | Control de acceso basado en roles en Kubernetes, que define qué acciones (verbos) pueden realizar las identidades sobre qué recursos en qué espacios de nombres |
| Perfil Seccomp | Función del kernel de Linux que restringe las llamadas al sistema que puede realizar un proceso de contenedor, reduciendo la superficie de ataque del kernel |
| Service Mesh | Capa de infraestructura (Istio, Linkerd) que proporciona TLS mutuo, políticas de tráfico y observabilidad para la comunicación entre servicios |

## Herramientas y Sistemas

- **Falco**: Motor de seguridad en tiempo de ejecución de código abierto que detecta comportamientos anómalos en contenedores mediante monitoreo de llamadas al sistema a nivel de kernel
- **Kyverno**: Motor de políticas nativo de Kubernetes para control de admisión, mutación y generación de recursos basados en políticas de seguridad
- **kube-bench**: Herramienta de evaluación CIS Kubernetes Benchmark que verifica la configuración del clúster frente a mejores prácticas de seguridad
- **Trivy**: Escáner de vulnerabilidades para imágenes de contenedores, sistemas de archivos y recursos de Kubernetes con generación de SBOM
- **Calico/Cilium**: Complementos CNI que proporcionan aplicación de políticas de red y funciones avanzadas de seguridad de red incluyendo monitoreo basado en eBPF

## Escenarios Comunes

### Escenario: Criptominero Desplegado mediante Imagen de Contenedor Comprometida

**Contexto**: GuardDuty Extended Threat Detection genera un hallazgo `AttackSequence:EKS/CompromisedCluster`. Un desarrollador descargó una imagen pública de Docker que contenía un criptominero XMRig incrustado que se ejecuta al iniciar el contenedor.

**Enfoque**:
1. Aislar el pod afectado aplicando una política de red de denegación total dirigida a sus etiquetas
2. Capturar el digest de la imagen del contenedor y escanearlo con Trivy para identificar el binario incrustado
3. Revisar los registros de auditoría de Kubernetes para identificar quién desplegó la imagen comprometida y cuándo
4. Desplegar una `ClusterPolicy` de Kyverno que requiera imágenes únicamente de registros privados aprobados
5. Habilitar la fijación de digest de imagen para prevenir ataques de mutación de etiquetas
6. Desplegar Falco con reglas que detecten firmas de procesos de criptominería (`/usr/bin/xmrig`, conexiones `stratum+tcp`)

**Errores Comunes**: Eliminar el pod antes de capturar el digest de la imagen y los registros de auditoría destruye la evidencia forense. Bloquear únicamente la etiqueta específica de la imagen permite al atacante volver a subirla con una etiqueta diferente.

## Formato de Salida

```
Kubernetes Security Assessment Report
=======================================
Cluster: production-cluster (EKS 1.29)
Provider: AWS (us-east-1)
Assessment Date: 2025-02-23
Tool: kube-bench v0.8.0 + manual review

CIS KUBERNETES BENCHMARK RESULTS:
  Total Controls: 124
  Passed: 98 (79%)
  Failed: 18 (15%)
  Warnings: 8 (6%)

CRITICAL FINDINGS:
  [K8S-001] 3 namespaces lack Pod Security Standards enforcement
    Namespaces: monitoring, logging, default
    Remediation: Apply restricted PSA labels

  [K8S-002] Default service account tokens auto-mounted in 12 deployments
    Risk: Credential theft if container is compromised
    Remediation: Set automountServiceAccountToken: false

  [K8S-003] No network policies in production namespace
    Risk: Unrestricted lateral movement between all pods
    Remediation: Deploy default-deny policy with explicit allow rules

HIGH FINDINGS:
  [K8S-004] 5 pods running as root with privileged security context
  [K8S-005] Images deployed using mutable tags (:latest) in 8 deployments
  [K8S-006] RBAC ClusterRoleBinding grants cluster-admin to developers group
```
