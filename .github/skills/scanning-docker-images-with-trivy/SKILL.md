---
name: escaneo-imagenes-docker-con-trivy
description: >-
  Escanea una imagen de Docker con Trivy en busca de vulnerabilidades en paquetes del SO
  y dependencias de lenguaje, configuraciones incorrectas, secretos expuestos e infracciones
  de licencias, generando salida en formato SARIF, CycloneDX o SPDX. Úsese al escanear o
  controlar una imagen específica, integrar un escaneo de imágenes en CI/CD o verificar una
  imagen durante la investigación de un incidente. Palabras clave: Trivy, escaneo de imagen,
  --severity, --exit-code, SARIF, archivo de exclusión, .trivyignore. No usar para escaneo
  de todo el clúster ni objetivos que no sean imágenes — usar
  performing-container-security-scanning-with-trivy; cuando la cadena de herramientas sea
  Grype, usar scanning-container-images-with-grype.
domain: cybersecurity
subdomain: container-security
tags:
- contenedores
- docker
- seguridad
- trivy
- escaneo-vulnerabilidades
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
- T1190
---
# Escaneo de imágenes Docker con Trivy

## Resumen

Trivy es un escáner de vulnerabilidades integral de código abierto desarrollado por Aqua Security que detecta vulnerabilidades en paquetes del sistema operativo, dependencias específicas de lenguaje, configuraciones incorrectas, secretos e infracciones de licencias dentro de imágenes de contenedores. Se integra en pipelines de CI/CD y admite múltiples formatos de salida, incluidos SARIF, CycloneDX y SPDX.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren el escaneo de imágenes Docker con Trivy
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos

- Docker Engine 20.10+
- Trivy v0.50+ instalado
- Acceso a internet para actualizaciones de la base de datos de vulnerabilidades
- Credenciales de registro de contenedores (para registros privados)

## Conceptos fundamentales

### Tipos de escáner

| Escáner | Indicador | Detecta |
|---------|-----------|---------|
| Vulnerabilidad | `--scanners vuln` | CVE en paquetes del SO y librerías |
| Configuración incorrecta | `--scanners misconfig` | Errores de configuración en Dockerfile o manifiestos K8s |
| Secretos | `--scanners secret` | Contraseñas, claves API y tokens codificados de forma rígida |
| Licencias | `--scanners license` | Problemas de cumplimiento de licencias de software |

### Niveles de severidad

- **CRITICAL**: CVSS 9.0-10.0 - Acción inmediata requerida
- **HIGH**: CVSS 7.0-8.9 - Corregir antes del despliegue en producción
- **MEDIUM**: CVSS 4.0-6.9 - Planificar remediación
- **LOW**: CVSS 0.1-3.9 - Aceptar o corregir oportunamente
- **UNKNOWN**: Sin puntuación - Evaluar manualmente

### Base de datos de vulnerabilidades

Trivy utiliza múltiples bases de datos de vulnerabilidades:
- NVD (National Vulnerability Database)
- Red Hat Security Data
- Alpine SecDB
- Debian Security Tracker
- Ubuntu CVE Tracker
- Amazon Linux Security Center
- GitHub Advisory Database

## Flujo de trabajo

### Paso 1: Instalar Trivy

```bash
# Linux (apt)
sudo apt-get install wget apt-transport-https gnupg lsb-release
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | sudo tee -a /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install trivy

# macOS
brew install trivy

# Docker
docker pull aquasecurity/trivy:latest
```

### Paso 2: Escaneo básico de imágenes

```bash
# Scan a public image
trivy image python:3.12-slim

# Scan with severity filter
trivy image --severity CRITICAL,HIGH nginx:latest

# Ignore unfixed vulnerabilities
trivy image --ignore-unfixed alpine:3.19

# Scan local image
docker build -t myapp:latest .
trivy image myapp:latest

# Scan from tar archive
docker save myapp:latest -o myapp.tar
trivy image --input myapp.tar
```

### Paso 3: Opciones avanzadas de escaneo

```bash
# All scanners (vuln + misconfig + secret + license)
trivy image --scanners vuln,misconfig,secret,license myapp:latest

# Generate SBOM in CycloneDX format
trivy image --format cyclonedx --output sbom.cdx.json myapp:latest

# Generate SBOM in SPDX format
trivy image --format spdx-json --output sbom.spdx.json myapp:latest

# JSON output for programmatic processing
trivy image --format json --output results.json myapp:latest

# SARIF output for GitHub Security tab
trivy image --format sarif --output results.sarif myapp:latest

# Template-based output
trivy image --format template --template "@contrib/html.tpl" --output report.html myapp:latest

# Scan specific layers only
trivy image --list-all-pkgs myapp:latest
```

### Paso 4: Escaneo de manifiestos de Kubernetes

```bash
# Scan Dockerfile for misconfigurations
trivy config Dockerfile

# Scan Kubernetes manifests
trivy config k8s-deployment.yaml

# Scan Helm charts
trivy config ./helm-chart/

# Scan Terraform files
trivy config ./terraform/
```

### Paso 5: Integración con CI/CD

```yaml
# GitHub Actions
name: Trivy Container Scan
on: push

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Run Trivy vulnerability scanner
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          format: sarif
          output: trivy-results.sarif
          severity: CRITICAL,HIGH
          exit-code: 1

      - name: Upload Trivy scan results
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: trivy-results.sarif

      - name: Generate SBOM
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          format: cyclonedx
          output: sbom.cdx.json
```

```yaml
# GitLab CI
trivy-scan:
  stage: security
  image:
    name: aquasecurity/trivy:latest
    entrypoint: [""]
  script:
    - trivy image --exit-code 1 --severity CRITICAL,HIGH
        --format json --output gl-container-scanning-report.json
        $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
  artifacts:
    reports:
      container_scanning: gl-container-scanning-report.json
```

### Paso 6: Aplicación de políticas con .trivyignore

```bash
# .trivyignore - Ignore specific CVEs with expiry
# Accepted risk: low-impact vulnerability in dev dependency
CVE-2023-12345 exp:2025-06-01

# False positive: not exploitable in our configuration
CVE-2024-67890

# Vendor will not fix
CVE-2023-11111
```

### Paso 7: Escanear imágenes en registros privados

```bash
# Docker Hub (uses ~/.docker/config.json)
trivy image myregistry.azurecr.io/myapp:latest

# ECR
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin <account>.dkr.ecr.us-east-1.amazonaws.com
trivy image <account>.dkr.ecr.us-east-1.amazonaws.com/myapp:latest

# GCR
trivy image gcr.io/my-project/myapp:latest

# With explicit credentials
TRIVY_USERNAME=user TRIVY_PASSWORD=pass trivy image registry.example.com/myapp:latest
```

## Comandos de validación

```bash
# Verify Trivy installation
trivy version

# Update vulnerability database
trivy image --download-db-only

# Quick scan with table output
trivy image --severity CRITICAL python:3.12

# Verify no CRITICAL vulnerabilities
trivy image --exit-code 1 --severity CRITICAL myapp:latest
echo "Exit code: $?"  # 0 = no vulns, 1 = vulns found
```

## Referencias

- [Documentación de Trivy](https://trivy.dev/docs/)
- [Repositorio GitHub de Trivy](https://github.com/aquasecurity/trivy)
- [Acción de GitHub de Trivy](https://github.com/aquasecurity/trivy-action)
- [Aqua Security - Guía del escáner Trivy](https://www.aquasec.com/products/trivy/)