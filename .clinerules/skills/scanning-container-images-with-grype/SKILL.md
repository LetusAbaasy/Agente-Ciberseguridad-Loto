---
name: escaneo-imagenes-contenedores-con-grype
description: >-
  Escanea imágenes de contenedores, sistemas de archivos y SBOM en busca de CVE conocidos
  con Anchore Grype, contrastando los paquetes de SBOM generados con Syft contra NVD,
  GitHub Advisories y fuentes específicas del SO con umbrales de severidad y compuertas de
  fallo configurables. Úsese cuando Grype o Syft sea la cadena de herramientas elegida,
  al escanear un SBOM existente en lugar de una imagen o al bloquear una compilación por
  severidad. Palabras clave: Grype, Syft, SBOM, NVD, GitHub Advisory, --fail-on, umbral de
  severidad. No usar cuando la cadena de herramientas sea Trivy — usar
  scanning-docker-images-with-trivy.
domain: cybersecurity
subdomain: container-security
tags:
- grype
- escaneo-vulnerabilidades
- seguridad-contenedores
- sbom
- anchore
- cadena-suministro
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

# Escaneo de imágenes de contenedores con Grype

## Resumen

Grype es un escáner de vulnerabilidades de código abierto de Anchore que inspecciona imágenes de contenedores, sistemas de archivos y SBOM en busca de CVE conocidos. Aprovecha los SBOM generados por Syft para comparar paquetes contra múltiples bases de datos de vulnerabilidades, incluidas NVD, GitHub Advisories y fuentes específicas del sistema operativo.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren el escaneo de imágenes de contenedores con Grype
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos

- Docker o Podman instalado
- CLI de Grype instalado (`curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin`)
- CLI de Syft (opcional, para generación de SBOM)
- Acceso de red para descargar bases de datos de vulnerabilidades

## Comandos principales

### Instalar Grype

```bash
# Install via script
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Verify installation
grype version

# Install via Homebrew (macOS/Linux)
brew install grype
```

### Escanear imágenes de contenedores

```bash
# Scan a Docker Hub image
grype nginx:latest

# Scan from Docker daemon
grype docker:myapp:1.0

# Scan a local archive
grype docker-archive:image.tar

# Scan an OCI directory
grype oci-dir:path/to/oci/

# Scan a Singularity image
grype sif:image.sif

# Scan a local directory / filesystem
grype dir:/path/to/project
```

### Formatos de salida

```bash
# Default table output
grype alpine:3.18

# JSON output for pipeline processing
grype alpine:3.18 -o json > results.json

# CycloneDX SBOM output
grype alpine:3.18 -o cyclonedx

# SARIF output for GitHub Security tab
grype alpine:3.18 -o sarif > grype.sarif

# Template-based custom output
grype alpine:3.18 -o template -t /path/to/template.tmpl
```

### Filtrado y umbrales

```bash
# Fail if vulnerabilities meet or exceed a severity
grype nginx:latest --fail-on critical

# Show only fixed vulnerabilities
grype nginx:latest --only-fixed

# Show only non-fixed vulnerabilities
grype nginx:latest --only-notfixed

# Filter by severity
grype nginx:latest --only-fixed -o json | jq '[.matches[] | select(.vulnerability.severity == "High")]'

# Explain a specific CVE
grype nginx:latest --explain --id CVE-2024-1234
```

### Trabajo con SBOM

```bash
# Generate SBOM with Syft then scan
syft nginx:latest -o spdx-json > nginx-sbom.json
grype sbom:nginx-sbom.json

# Scan CycloneDX SBOM
grype sbom:bom.json
```

### Archivo de configuración (.grype.yaml)

```yaml
# .grype.yaml
check-for-app-update: false
fail-on-severity: "high"
output: "json"
scope: "squashed"  # or "all-layers"
quiet: false

ignore:
  - vulnerability: CVE-2023-12345
    reason: "False positive - not exploitable in our context"
  - vulnerability: CVE-2023-67890
    fix-state: unknown

db:
  auto-update: true
  cache-dir: "/tmp/grype-db"
  max-allowed-built-age: 120h  # 5 days

match:
  java:
    using-cpes: true
  python:
    using-cpes: true
  javascript:
    using-cpes: false
```

### Integración con CI/CD

```yaml
# GitHub Actions
- name: Scan image with Grype
  uses: anchore/scan-action@v4
  with:
    image: "myregistry/myapp:${{ github.sha }}"
    fail-build: true
    severity-cutoff: high
    output-format: sarif
  id: scan

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.scan.outputs.sarif }}
```

```yaml
# GitLab CI
container_scan:
  stage: test
  image: anchore/grype:latest
  script:
    - grype ${CI_REGISTRY_IMAGE}:${CI_COMMIT_SHA} --fail-on high -o json > grype-report.json
  artifacts:
    reports:
      container_scanning: grype-report.json
```

## Gestión de la base de datos

```bash
# Check database status
grype db status

# Manually update vulnerability database
grype db update

# Delete cached database
grype db delete

# List supported database providers
grype db list
```

## Fuentes principales de vulnerabilidades

| Fuente | Cobertura |
|--------|-----------|
| NVD | CVE en todos los ecosistemas |
| GitHub Advisories | Vulnerabilidades en paquetes de código abierto |
| Alpine SecDB | Paquetes de Alpine Linux |
| Amazon Linux ALAS | Amazon Linux AMI |
| Debian Security Tracker | Paquetes de Debian |
| Red Hat OVAL | RHEL, CentOS |
| Ubuntu Security | Paquetes de Ubuntu |
| Wolfi SecDB | Imágenes de Wolfi/Chainguard |

## Mejores prácticas

1. **Fijar etiquetas de imagen** - Escanee siempre resúmenes (digests) específicos, no `latest`
2. **Fallar por severidad** - Configure `--fail-on high` o `critical` en las compuertas de CI
3. **Usar SBOM** - Genere SBOM con Syft para un escaneo reproducible
4. **Suprimir falsos positivos** - Use reglas de exclusión en `.grype.yaml` con motivos documentados
5. **Escanear todas las capas** - Use `--scope all-layers` para detectar vulnerabilidades en capas intermedias
6. **Automatizar actualizaciones de la base de datos** - Mantenga al día la base de datos de vulnerabilidades en los runners de CI
7. **Comparar escaneos** - Realice seguimiento del recuento de vulnerabilidades a lo largo del tiempo para detectar regresiones