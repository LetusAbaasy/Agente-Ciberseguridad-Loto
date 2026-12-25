---
name: escaneo-contenedores-con-trivy-en-cicd
description: 'Integra el escáner Trivy de Aqua Security en pipelines de CI/CD para detectar
  CVE en paquetes del SO y dependencias de aplicaciones, configuraciones incorrectas en
  Dockerfile y problemas en sistemas de archivos o repositorios Git, además de aplicar
  compuertas de calidad basadas en severidad que bloqueen el despliegue de imágenes
  vulnerables. Úsese al compilar imágenes Docker en CI/CD y requerir escaneo automatizado
  de vulnerabilidades y compuertas de aprobación/rechazo antes de subir al registro o
  desplegar en producción.

  '
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- trivy
- seguridad-contenedores
- escaneo-vulnerabilidades
- sdlc-seguro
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

# Escaneo de contenedores con Trivy en CI/CD

## Cuándo usar

- Al compilar imágenes de contenedores Docker en CI/CD y requerir escaneo automatizado de vulnerabilidades antes de publicarlas en el registro
- Al establecer compuertas de calidad que impidan que imágenes con CVE críticos o altos lleguen a producción
- Cuando los requisitos de cumplimiento exijan escaneo de vulnerabilidades de todas las imágenes de contenedores antes del despliegue
- Al escanear archivos IaC (Dockerfiles, manifiestos de Kubernetes) junto con el escaneo de imágenes de contenedores
- Cuando se necesite una única herramienta para escanear paquetes del SO, dependencias específicas de lenguaje y configuraciones incorrectas

**No usar** para monitoreo de seguridad de contenedores en tiempo de ejecución (use Falco), para escanear contenedores en ejecución en producción (use agentes en tiempo de ejecución) ni cuando solo se escanee código fuente de aplicaciones sin contenerización (use herramientas SAST).

## Prerrequisitos

- CLI de Trivy instalado (v0.50+) o acceso a la GitHub Action `aquasecurity/trivy-action`
- Demonio de Docker disponible en CI/CD para compilar y escanear imágenes
- Credenciales de registro de contenedores para descargar imágenes base y publicar imágenes escaneadas
- Base de datos de vulnerabilidades de Trivy accesible (descargada automáticamente o en caché)

## Flujo de trabajo

### Paso 1: Configurar el escaneo con Trivy en GitHub Actions

Configure un flujo de trabajo de GitHub Actions que compile una imagen Docker y la escanee con Trivy antes de publicarla en un registro de contenedores.

```yaml
# .github/workflows/container-security.yml
name: Container Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
    paths:
      - 'Dockerfile'
      - 'docker-compose*.yml'
      - 'src/**'
      - 'requirements*.txt'
      - 'package*.json'

jobs:
  build-and-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read

    steps:
      - uses: actions/checkout@v4

      - name: Build Docker image
        run: docker build -t app:${{ github.sha }} .

      - name: Run Trivy vulnerability scanner
        uses: aquasecurity/trivy-action@0.28.0
        with:
          image-ref: 'app:${{ github.sha }}'
          format: 'sarif'
          output: 'trivy-results.sarif'
          severity: 'CRITICAL,HIGH'
          exit-code: '1'
          ignore-unfixed: true

      - name: Upload Trivy scan results
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'trivy-results.sarif'
          category: 'trivy-container'

      - name: Run Trivy misconfiguration scanner
        uses: aquasecurity/trivy-action@0.28.0
        with:
          scan-type: 'config'
          scan-ref: '.'
          format: 'table'
          exit-code: '1'
          severity: 'CRITICAL,HIGH'
```

### Paso 2: Escanear Dockerfiles en busca de configuraciones incorrectas

Trivy detecta problemas comunes de seguridad en Dockerfile, como ejecutarse como root, usar etiquetas `:latest` y exponer puertos innecesarios.

```bash
# Scan Dockerfile for misconfigurations
trivy config --severity HIGH,CRITICAL ./Dockerfile

# Scan with custom policy directory
trivy config --policy ./security-policies --severity MEDIUM,HIGH,CRITICAL .

# Example secure Dockerfile practices Trivy checks for:
# - USER instruction present (not running as root)
# - HEALTHCHECK instruction defined
# - Base image uses specific tag, not :latest
# - No secrets in ENV or ARG instructions
# - COPY preferred over ADD
```

### Paso 3: Integrar con GitLab CI/CD

```yaml
# .gitlab-ci.yml
stages:
  - build
  - scan
  - push

variables:
  TRIVY_CACHE_DIR: .trivycache/

build:
  stage: build
  script:
    - docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA .
    - docker save $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA -o image.tar
  artifacts:
    paths:
      - image.tar

trivy-scan:
  stage: scan
  image:
    name: aquasec/trivy:latest
    entrypoint: [""]
  cache:
    paths:
      - .trivycache/
  script:
    - trivy image
        --input image.tar
        --exit-code 1
        --severity CRITICAL,HIGH
        --ignore-unfixed
        --format json
        --output trivy-report.json
    - trivy image
        --input image.tar
        --severity CRITICAL,HIGH,MEDIUM
        --format table
  artifacts:
    reports:
      container_scanning: trivy-report.json
    paths:
      - trivy-report.json
  allow_failure: false

push:
  stage: push
  needs: [trivy-scan]
  script:
    - docker load -i image.tar
    - docker push $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
```

### Paso 4: Configurar exclusiones de Trivy y gestión de excepciones

Gestione falsos positivos y riesgos aceptados mediante el archivo de exclusión de Trivy y declaraciones VEX.

```yaml
# .trivyignore.yaml
vulnerabilities:
  - id: CVE-2023-44487    # HTTP/2 rapid reset - mitigated at load balancer
    statement: "Mitigated by WAF rate limiting at ingress layer"
    expires: 2026-06-01

  - id: CVE-2024-21626    # runc container escape - patched in base image update
    statement: "Tracked in JIRA-SEC-1234, base image update scheduled"
    expires: 2026-03-15

misconfigurations:
  - id: DS002             # User not set - required for init containers
    paths:
      - "docker/init-container/Dockerfile"
    statement: "Init container requires root for volume permission setup"
```

### Paso 5: Implementar caché de base de datos y escaneo sin conexión

Almacene en caché la base de datos de vulnerabilidades de Trivy en CI/CD para reducir los tiempos de escaneo y habilitar entornos aislados (*air-gapped*).

```yaml
# GitHub Actions with database caching
- name: Cache Trivy DB
  uses: actions/cache@v4
  with:
    path: /tmp/trivy-db
    key: trivy-db-${{ hashFiles('.github/workflows/container-security.yml') }}
    restore-keys: trivy-db-

- name: Run Trivy with cached DB
  uses: aquasecurity/trivy-action@0.28.0
  with:
    image-ref: 'app:${{ github.sha }}'
    cache-dir: /tmp/trivy-db
    format: 'json'
    output: 'trivy-results.json'
    severity: 'CRITICAL,HIGH'
    exit-code: '1'
```

```bash
# Air-gapped: Download DB manually and mount
trivy image --download-db-only --cache-dir /path/to/cache
# Transfer cache to air-gapped system
trivy image --skip-db-update --cache-dir /path/to/cache myimage:tag
```

### Paso 6: Generar SBOM y escanear cumplimiento de licencias

Utilice Trivy para generar una lista de materiales de software (SBOM) junto con el escaneo de vulnerabilidades.

```bash
# Generate SBOM in CycloneDX format
trivy image --format cyclonedx --output sbom.cdx.json app:latest

# Generate SPDX format
trivy image --format spdx-json --output sbom.spdx.json app:latest

# Scan SBOM for vulnerabilities (decouple generation from scanning)
trivy sbom sbom.cdx.json --severity CRITICAL,HIGH

# Scan with license detection
trivy image --scanners vuln,license --severity HIGH,CRITICAL app:latest
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| CVE | Common Vulnerabilities and Exposures: identificadores estandarizados para vulnerabilidades de seguridad conocidas públicamente |
| Base de datos de vulnerabilidades | Base de datos de Trivy actualizada periódicamente que agrega datos CVE de NVD, avisos de proveedores y fuentes específicas de lenguaje |
| Configuración incorrecta | Problema de configuración relevante para la seguridad en Dockerfiles, manifiestos de Kubernetes o plantillas IaC |
| SBOM | Software Bill of Materials: inventario completo de todos los componentes y dependencias en una imagen de contenedor |
| Ignorar sin corrección (Ignore Unfixed) | Indicador para omitir CVE sin parches disponibles, reduciendo el ruido de vulnerabilidades sin solución accionable |
| VEX | Vulnerability Exploitability eXchange: declaraciones legibles por máquina sobre si una vulnerabilidad es explotable en contexto |
| Código de salida (Exit Code) | Código de retorno distinto de cero de Trivy cuando los hallazgos superan el umbral de severidad, utilizado para hacer fallar pipelines de CI/CD |

## Herramientas y sistemas

- **Trivy**: Escáner de vulnerabilidades de código abierto de Aqua Security compatible con imágenes, sistemas de archivos, repositorios e IaC
- **trivy-action**: GitHub Action oficial para ejecutar escaneos de Trivy en flujos de trabajo de GitHub Actions
- **Trivy Operator**: Operador de Kubernetes que escanea continuamente las cargas de trabajo del clúster con Trivy
- **Grype**: Escáner de imágenes alternativo de Anchore para comparación y validación de resultados de escaneo
- **Harbor**: Registro de contenedores con integración nativa de Trivy para escaneo automático de imágenes al publicar

## Escenarios comunes

### Escenario: Compilación multietapa con escaneo y publicación separados

**Contexto**: Un equipo compila imágenes Docker multietapa y necesita escanear la imagen final de producción antes de subirla a ECR, escaneando también la etapa de compilación en busca de riesgos en la cadena de suministro.

**Enfoque**:
1. Compilar la imagen Docker con `--target production` para la etapa final
2. Ejecutar Trivy con `--severity CRITICAL,HIGH --exit-code 1 --ignore-unfixed` para bloquear ante problemas explotables
3. Generar un SBOM en formato CycloneDX y almacenarlo como artefacto de compilación
4. Subir los resultados SARIF a la pestaña de Seguridad de GitHub para visibilidad
5. Publicar en ECR únicamente si el escaneo de Trivy finaliza con código de salida 0
6. Etiquetar la imagen publicada con la marca de tiempo del escaneo y la versión de la base de datos de Trivy para trazabilidad de auditoría

**Errores frecuentes**: Escanear únicamente la etapa final pasa por alto paquetes vulnerables presentes en etapas de compilación que pudieron haber influido en el resultado. Ejecute `trivy fs` sobre el contexto de compilación por separado. Almacenar en caché la base de datos de Trivy de forma demasiado agresiva (semanalmente) implica que los CVE recién publicados tardan días en aparecer en los escaneos.

## Formato de salida

```
Trivy Container Scan Report
=============================
Image: app:a1b2c3d4
Base Image: python:3.12-slim-bookworm
Scan Date: 2026-02-23
DB Version: 2026-02-23T00:15:00Z

VULNERABILITY SUMMARY:
  Total: 47
  Critical: 2
  High: 5
  Medium: 18
  Low: 22
  Unfixed: 8 (excluded from gate)

CRITICAL FINDINGS:
  CVE-2025-12345  libssl3    3.0.11-1  3.0.13-1  OpenSSL buffer overflow
  CVE-2025-67890  curl       7.88.1-10 7.88.1-12 curl HSTS bypass

HIGH FINDINGS:
  CVE-2025-11111  zlib1g     1.2.13    1.2.13.1  zlib heap buffer overflow
  CVE-2025-22222  python3.12 3.12.1    3.12.3    CPython path traversal
  CVE-2025-33333  requests   2.31.0    2.32.0    requests SSRF in redirects

MISCONFIGURATION:
  DS002  [HIGH]   Dockerfile: USER instruction not set (running as root)
  DS026  [MEDIUM] Dockerfile: No HEALTHCHECK defined

QUALITY GATE: FAILED (2 Critical, 5 High findings)
```