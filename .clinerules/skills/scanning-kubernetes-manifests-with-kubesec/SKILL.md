---
name: escaneo-manifiestos-kubernetes-con-kubesec
description: >-
  Puntúa manifiestos de recursos de Kubernetes con Kubesec para detectar configuraciones
  incorrectas y riesgos de escalada de privilegios antes del despliegue, mapeando cada
  hallazgo al cambio de securityContext que lo corrige. Úsese al validar manifiestos en
  CI, revisar YAML o un chart renderizado antes de que llegue al clúster, o explicar por
  qué un manifiesto obtuvo una puntuación negativa. Palabras clave: Kubesec, puntuación de
  manifiesto, securityContext, readOnlyRootFilesystem, runAsNonRoot, compuerta CI. No usar
  para escanear imágenes compiladas en busca de CVE — usar scanning-docker-images-with-trivy;
  para aplicación en tiempo de admisión usar implementing-opa-gatekeeper-for-policy-enforcement.
domain: cybersecurity
subdomain: container-security
tags:
- kubesec
- kubernetes
- escaneo-manifiestos
- escaneo-seguridad
- devsecops
- configuracion-incorrecta
- analisis-estatico
- ci-cd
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

# Escaneo de manifiestos de Kubernetes con Kubesec

## Resumen

Kubesec es una herramienta de código abierto para análisis de riesgos de seguridad desarrollada por ControlPlane que inspecciona manifiestos de recursos de Kubernetes en busca de riesgos comunes explotables como escalada de privilegios, montajes grabables del host y capacidades excesivas. Asigna una puntuación de seguridad numérica a cada recurso y ofrece recomendaciones accionables para su endurecimiento. Kubesec puede utilizarse como binario CLI, contenedor Docker, complemento de kubectl, webhook de admisión o punto de enlace de API REST.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren el escaneo de manifiestos de Kubernetes con Kubesec
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos

- Archivos de manifiesto de Kubernetes (YAML/JSON) para Deployments, Pods, DaemonSets, StatefulSets
- Docker o entorno de ejecución de Go para instalación local
- Acceso a kubectl para escanear recursos en clústeres activos
- Acceso al pipeline de CI/CD para integración de escaneo automatizado

## Conceptos fundamentales

### Sistema de puntuación de seguridad

Kubesec asigna una puntuación a cada recurso de Kubernetes en función de comprobaciones de seguridad:

- **Puntuaciones positivas**: Otorgadas por configuraciones que mejoran la seguridad (readOnlyRootFilesystem, runAsNonRoot)
- **Puntuación cero o negativa**: Indican controles de seguridad ausentes o configuraciones peligrosas
- **Avisos críticos**: Configuraciones marcadas que representan riesgos de seguridad inmediatos

### Categorías de comprobación

1. **Controles de privilegios**: Verifica contenedores privilegiados, acceso a PID/red del host y ejecución como root
2. **Capacidades**: Identifica capacidades excesivas de Linux (SYS_ADMIN, NET_RAW)
3. **Montajes de volúmenes**: Detecta montajes peligrosos de rutas del host y rutas sensibles grabables
4. **Límites de recursos**: Valida la presencia de restricciones de CPU/memoria
5. **Contexto de seguridad**: Verifica perfiles seccomp, anotaciones AppArmor y contextos SELinux

## Instalación

### Instalación mediante binario

```bash
# Linux/macOS
curl -sSL https://github.com/controlplaneio/kubesec/releases/latest/download/kubesec_linux_amd64.tar.gz | \
  tar xz -C /usr/local/bin/ kubesec

# Verify installation
kubesec version
```

### Instalación mediante Docker

```bash
docker pull kubesec/kubesec:v2

# Scan a manifest file
docker run -i kubesec/kubesec:v2 scan /dev/stdin < deployment.yaml
```

### Complemento de kubectl

```bash
kubectl krew install kubesec-scan
kubectl kubesec-scan pod mypod -n default
```

## Escaneo práctico

### Escaneo de un solo manifiesto

```bash
# Scan a deployment manifest
kubesec scan deployment.yaml

# Scan with JSON output
kubesec scan -o json deployment.yaml

# Scan from stdin
cat pod.yaml | kubesec scan -
```

### Salida de ejemplo

```json
[
  {
    "object": "Pod/web-app.default",
    "valid": true,
    "fileName": "pod.yaml",
    "message": "Passed with a score of 3 points",
    "score": 3,
    "scoring": {
      "passed": [
        {
          "id": "ReadOnlyRootFilesystem",
          "selector": "containers[] .securityContext .readOnlyRootFilesystem == true",
          "reason": "An immutable root filesystem prevents applications from writing to their local disk",
          "points": 1
        },
        {
          "id": "RunAsNonRoot",
          "selector": "containers[] .securityContext .runAsNonRoot == true",
          "reason": "Force the running image to run as a non-root user",
          "points": 1
        },
        {
          "id": "LimitsCPU",
          "selector": "containers[] .resources .limits .cpu",
          "reason": "Enforcing CPU limits prevents DOS via resource exhaustion",
          "points": 1
        }
      ],
      "advise": [
        {
          "id": "ApparmorAny",
          "selector": "metadata .annotations .\"container.apparmor.security.beta.kubernetes.io/nginx\"",
          "reason": "Well defined AppArmor policies reduce the attack surface of the container",
          "points": 3
        },
        {
          "id": "ServiceAccountName",
          "selector": ".spec .serviceAccountName",
          "reason": "Service accounts restrict Kubernetes API access and should be configured",
          "points": 3
        }
      ]
    }
  }
]
```

### Escaneo de múltiples recursos

```bash
# Scan all YAML files in a directory
for file in manifests/*.yaml; do
  echo "=== Scanning $file ==="
  kubesec scan "$file"
done

# Scan multi-document YAML
kubesec scan multi-resource.yaml
```

### Uso de la API HTTP

```bash
# Scan via the public API
curl -sSX POST --data-binary @deployment.yaml \
  https://v2.kubesec.io/scan

# Run a local API server
kubesec http --port 8080 &

# Scan against local server
curl -sSX POST --data-binary @deployment.yaml \
  http://localhost:8080/scan
```

## Integración con CI/CD

### GitHub Actions

```yaml
name: Kubesec Scan
on: [pull_request]
jobs:
  kubesec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Kubesec
        run: |
          curl -sSL https://github.com/controlplaneio/kubesec/releases/latest/download/kubesec_linux_amd64.tar.gz | \
            tar xz -C /usr/local/bin/ kubesec
      - name: Scan Manifests
        run: |
          FAIL=0
          for file in k8s/*.yaml; do
            SCORE=$(kubesec scan "$file" | jq '.[0].score')
            echo "$file: score=$SCORE"
            if [ "$SCORE" -lt 0 ]; then
              echo "FAIL: $file has critical issues (score: $SCORE)"
              FAIL=1
            fi
          done
          exit $FAIL
```

### GitLab CI

```yaml
kubesec-scan:
  stage: security
  image: kubesec/kubesec:v2
  script:
    - |
      for file in k8s/*.yaml; do
        kubesec scan "$file" > /tmp/result.json
        SCORE=$(cat /tmp/result.json | jq '.[0].score')
        if [ "$SCORE" -lt 0 ]; then
          echo "CRITICAL: $file scored $SCORE"
          cat /tmp/result.json | jq '.[0].scoring.critical'
          exit 1
        fi
      done
  artifacts:
    paths:
      - kubesec-results/
```

### Webhook de admisión

Despliegue Kubesec como un `ValidatingWebhookConfiguration` para rechazar manifiestos inseguros en el momento del despliegue:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: kubesec-webhook
webhooks:
  - name: kubesec.controlplane.io
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
      - apiGroups: ["apps"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["deployments", "daemonsets", "statefulsets"]
    clientConfig:
      service:
        name: kubesec-webhook
        namespace: kube-system
        path: /scan
    failurePolicy: Fail
    sideEffects: None
    admissionReviewVersions: ["v1"]
```

## Referencia de comprobaciones de seguridad

### Comprobaciones críticas (puntuación negativa)

| Comprobación | Selector | Riesgo |
|--------------|----------|--------|
| Privileged | `securityContext.privileged == true` | Acceso completo al host |
| HostPID | `spec.hostPID == true` | Escape del espacio de nombres de procesos |
| HostNetwork | `spec.hostNetwork == true` | Escape del espacio de nombres de red |
| SYS_ADMIN | `capabilities.add contains SYS_ADMIN` | Capacidad cercana a root |

### Comprobaciones de buenas prácticas (puntuación positiva)

| Comprobación | Puntos | Descripción |
|--------------|--------|-------------|
| ReadOnlyRootFilesystem | +1 | Impide escrituras en el sistema de archivos |
| RunAsNonRoot | +1 | Ejecución del proceso como usuario no root |
| RunAsUser > 10000 | +1 | Un UID alto reduce el riesgo de colisiones |
| LimitsCPU | +1 | Impide el agotamiento de recursos de CPU |
| LimitsMemory | +1 | Impide el agotamiento de recursos de memoria |
| RequestsCPU | +1 | Asegura que el planificador conozca el consumo de recursos |
| ServiceAccountName | +3 | Cuenta de servicio explícita |
| Anotación AppArmor | +3 | Aplicación de MAC a nivel de kernel |
| Perfil Seccomp | +4 | Filtrado de llamadas al sistema (syscalls) |

## Referencias

- [Repositorio GitHub de Kubesec](https://github.com/controlplaneio/kubesec)
- [Escáner en línea de Kubesec](https://kubesec.io/)
- [Herramientas de seguridad de ControlPlane](https://controlplane.io/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [Estándares de seguridad de Pods en Kubernetes](https://kubernetes.io/docs/concepts/security/pod-security-standards/)