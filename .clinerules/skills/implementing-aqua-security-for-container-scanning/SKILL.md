---
name: implementing-aqua-security-for-container-scanning
description: Despliega el escáner Trivy de Aqua Security para detectar vulnerabilidades,
  errores de configuración, secretos y problemas de licencias en imágenes de contenedores
  a lo largo de tuberías CI/CD y registros.
domain: cybersecurity
subdomain: devsecops
tags:
- aqua-security
- trivy
- container-scanning
- vulnerability-scanning
- sbom
- image-security
- supply-chain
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

# Implementación de Aqua Security para Escaneo de Contenedores

## Descripción General

Aqua Security ofrece Trivy, el escáner de seguridad universal de código abierto más popular del mundo, diseñado para detectar vulnerabilidades, errores de configuración, secretos, datos SBOM y problemas de licencias en contenedores, Kubernetes, repositorios de código y entornos en la nube. Trivy cubre paquetes de sistema operativo (Alpine, Debian, Ubuntu, RHEL, etc.) y dependencias específicas de lenguajes (npm, pip, Maven, Go modules, Cargo, etc.) con bases de datos de vulnerabilidades procedentes de NVD, avisos de proveedores y GitHub Security Advisories. La plataforma empresarial Aqua Platform amplía Trivy con gestión centralizada de políticas, protección en tiempo de ejecución e informes de cumplimiento.


## Cuándo Usar

- Al desplegar o configurar capacidades de escaneo de contenedores con Aqua Security en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Prerrequisitos

- Docker instalado para escaneo local de imágenes
- Plataforma CI/CD (GitHub Actions, GitLab CI, Jenkins, etc.)
- Acceso al registro de contenedores (Docker Hub, ECR, GCR, ACR, Harbor)
- Trivy CLI (`trivy`) o Trivy Operator para Kubernetes
- Licencia de Aqua Platform para funciones empresariales (opcional)

## Capacidades Principales de Escaneo

### Escaneo de Vulnerabilidades de Imágenes

Trivy escanea imágenes de contenedores capa por capa, identificando CVE en paquetes del sistema operativo y dependencias de la aplicación. Admite el escaneo de imágenes locales, imágenes en registros remotos y archivos tar.

```bash
# Scan a remote image
trivy image python:3.11-slim

# Scan with severity filter
trivy image --severity HIGH,CRITICAL nginx:latest

# Scan and fail CI if critical CVEs found
trivy image --exit-code 1 --severity CRITICAL myapp:latest

# Generate SBOM in CycloneDX format
trivy image --format cyclonedx --output sbom.json myapp:latest
```

### Escaneo de Sistemas de Archivos y Repositorios

```bash
# Scan project directory for vulnerabilities in dependencies
trivy fs --scanners vuln,secret,misconfig .

# Scan a specific lockfile
trivy fs --scanners vuln package-lock.json

# Scan git repository
trivy repo https://github.com/org/project
```

### Escaneo de Kubernetes con Trivy Operator

Trivy Operator se ejecuta dentro de un clúster de Kubernetes y escanea continuamente las cargas de trabajo:

```bash
# Install Trivy Operator via Helm
helm repo add aqua https://aquasecurity.github.io/helm-charts/
helm repo update
helm install trivy-operator aqua/trivy-operator \
  --namespace trivy-system \
  --create-namespace \
  --set trivy.severity="HIGH,CRITICAL" \
  --set operator.scanJobTimeout="5m"
```

El operador crea recursos personalizados VulnerabilityReport y ConfigAuditReport para cada carga de trabajo.

### Escaneo de Errores de Configuración en IaC

```bash
# Scan Terraform files
trivy config --severity HIGH,CRITICAL ./terraform/

# Scan Dockerfile for misconfigurations
trivy config Dockerfile

# Scan Kubernetes manifests
trivy config ./k8s-manifests/
```

## Integración con CI/CD

### GitHub Actions

```yaml
name: Container Security Scan
on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build Docker image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Run Trivy vulnerability scanner
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: 'myapp:${{ github.sha }}'
          format: 'sarif'
          output: 'trivy-results.sarif'
          severity: 'CRITICAL,HIGH'
          exit-code: '1'

      - name: Upload Trivy scan results to GitHub Security tab
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'trivy-results.sarif'
```

### GitLab CI

```yaml
container_scanning:
  stage: security
  image:
    name: aquasec/trivy:latest
    entrypoint: [""]
  variables:
    FULL_IMAGE_NAME: $CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA
  script:
    - trivy image --exit-code 0 --format template --template "@/contrib/gitlab.tpl"
      --output gl-container-scanning-report.json $FULL_IMAGE_NAME
    - trivy image --exit-code 1 --severity CRITICAL $FULL_IMAGE_NAME
  artifacts:
    reports:
      container_scanning: gl-container-scanning-report.json
```

### Jenkins Pipeline

```groovy
pipeline {
    agent any
    stages {
        stage('Build') {
            steps {
                sh 'docker build -t myapp:${BUILD_NUMBER} .'
            }
        }
        stage('Security Scan') {
            steps {
                sh '''
                    trivy image --exit-code 1 \
                      --severity HIGH,CRITICAL \
                      --format json \
                      --output trivy-report.json \
                      myapp:${BUILD_NUMBER}
                '''
            }
            post {
                always {
                    archiveArtifacts artifacts: 'trivy-report.json'
                }
            }
        }
    }
}
```

## Configuración de Políticas

### Política de Trivy con OPA/Rego

Crea `.trivy/policy.rego` para aplicar políticas personalizadas:

```rego
package trivy

deny[msg] {
    input.Results[_].Vulnerabilities[_].Severity == "CRITICAL"
    msg := "Critical vulnerabilities found in image"
}

deny[msg] {
    input.Results[_].Vulnerabilities[vuln]
    vuln.FixedVersion != ""
    vuln.Severity == "HIGH"
    msg := sprintf("Fixable HIGH vulnerability: %s", [vuln.VulnerabilityID])
}
```

### Configuración de Archivo de Exclusiones

Crea `.trivyignore` para riesgos aceptados:

```
# Accepted risk: vulnerability in test dependency only
CVE-2023-12345

# Accepted until expiry date
CVE-2024-67890 exp:2025-06-01
```

## Generación y Gestión de SBOM

```bash
# Generate CycloneDX SBOM
trivy image --format cyclonedx --output sbom-cyclonedx.json myapp:latest

# Generate SPDX SBOM
trivy image --format spdx-json --output sbom-spdx.json myapp:latest

# Scan an existing SBOM for new vulnerabilities
trivy sbom sbom-cyclonedx.json
```

## Monitoreo e Informes

| Métrica | Descripción | Objetivo |
|---------|-------------|----------|
| Imágenes escaneadas por día | Total de imágenes que pasan por la tubería de escaneo | Todas las imágenes de producción |
| Conteo de CVE críticos | Vulnerabilidades críticas abiertas en todas las imágenes | 0 en producción |
| Tiempo medio de parcheo | Días promedio desde la publicación del CVE hasta la imagen parcheada | < 7 días |
| Cobertura de SBOM | Porcentaje de imágenes de producción con SBOM generado | 100% |
| Duración del escaneo | Tiempo promedio por escaneo de imagen | < 2 minutos |

## Referencias

- [Documentación de Trivy](https://aquasecurity.github.io/trivy/)
- [Repositorio GitHub de Trivy](https://github.com/aquasecurity/trivy)
- [Trivy Operator para Kubernetes](https://aquasecurity.github.io/trivy-operator/)
- [Plataforma Aqua Security](https://www.aquasec.com/products/)
- [Especificación SBOM CycloneDX](https://cyclonedx.org/specification/overview/)
