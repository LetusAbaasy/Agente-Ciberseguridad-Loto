---
name: aseguramiento-de-imagenes-de-registro-de-contenedores
description: 'Asegura imágenes en registros de contenedores (ECR, ACR, GCR, Docker Hub) escaneando
  con Trivy y Grype, firmando con Cosign y Sigstore, configurando controles de acceso
  al registro y construyendo pipelines CI/CD que bloqueen imágenes sin escanear o sin firmar.
  Úsese al establecer controles de seguridad en registros o al imponer verificaciones de escaneo/firma
  antes de la promoción de imágenes.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- contenedores
- registro
- escaneo-de-imagenes
- trivy
- cosign
- cadena-de-suministro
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

# Aseguramiento de Imágenes de Registro de Contenedores

## Cuándo Usar

- Al establecer controles de seguridad para registros de imágenes de contenedores (ECR, ACR, GCR, Docker Hub)
- Al construir pipelines CI/CD que impongan escaneo de vulnerabilidades antes de la promoción de imágenes
- Al implementar firma y verificación de imágenes para prevenir ataques a la cadena de suministro
- Al auditar registros existentes en busca de imágenes vulnerables, sin escanear o sin firmar
- Cuando el cumplimiento exige listas de materiales de software (SBOM) para las imágenes de contenedores desplegadas

**No usar** para seguridad de contenedores en tiempo de ejecución (use Falco o Sysdig), para control de admisión de Kubernetes (use OPA Gatekeeper o Kyverno después de establecer los controles del registro) ni para escaneo de vulnerabilidades a nivel de host (use Amazon Inspector o Qualys).

## Requisitos Previos

- Trivy instalado (`brew install trivy` o `apt install trivy`)
- Grype instalado (`curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh`)
- Cosign instalado para firma de imágenes (`go install github.com/sigstore/cosign/v2/cmd/cosign@latest`)
- Syft instalado para generación de SBOM (`curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh`)
- Acceso al registro de contenedores (ECR, ACR, GCR o registro privado)

## Flujo de Trabajo

### Paso 1: Escanear Imágenes en Busca de Vulnerabilidades con Trivy

Ejecute escaneos exhaustivos de vulnerabilidades en imágenes de contenedores antes y después de enviarlas al registro.

```bash
# Scan a local image for vulnerabilities
trivy image --severity HIGH,CRITICAL myapp:latest

# Scan a remote registry image
trivy image --severity HIGH,CRITICAL 123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp:latest

# Scan with JSON output for CI/CD processing
trivy image --format json --output trivy-results.json myapp:latest

# Scan for vulnerabilities AND misconfigurations
trivy image --scanners vuln,misconfig,secret myapp:latest

# Scan a specific image with SBOM output
trivy image --format spdx-json --output sbom.json myapp:latest

# Fail CI/CD if critical vulnerabilities found
trivy image --exit-code 1 --severity CRITICAL myapp:latest
```

### Paso 2: Escanear con Grype para Cobertura Adicional

Utilice Grype como escáner complementario para una mayor cobertura de bases de datos de vulnerabilidades.

```bash
# Scan image with Grype
grype myapp:latest

# Scan with severity threshold
grype myapp:latest --fail-on critical

# Output in JSON for processing
grype myapp:latest -o json > grype-results.json

# Scan an SBOM instead of the image directly
syft myapp:latest -o spdx-json > sbom.json
grype sbom:sbom.json

# Scan a directory-based image export
grype dir:/path/to/image-rootfs
```

### Paso 3: Generar Lista de Materiales de Software (SBOM)

Cree SBOM para todas las imágenes a fin de mantener un inventario de componentes y dependencias de software.

```bash
# Generate SBOM with Syft in SPDX format
syft myapp:latest -o spdx-json > sbom-spdx.json

# Generate SBOM in CycloneDX format
syft myapp:latest -o cyclonedx-json > sbom-cyclonedx.json

# Attach SBOM to the image as an OCI artifact
cosign attach sbom --sbom sbom-spdx.json \
  123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp:latest

# Verify SBOM contents
syft myapp:latest -o table | head -50
```

### Paso 4: Firmar Imágenes con Cosign y Sigstore

Implemente la firma de imágenes para garantizar la integridad y autenticidad de las imágenes en la cadena de suministro.

```bash
# Generate a key pair for signing
cosign generate-key-pair

# Sign an image in the registry
cosign sign --key cosign.key \
  123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp:latest

# Sign using keyless signing with Sigstore (OIDC-based)
cosign sign --yes \
  123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp:latest

# Verify image signature
cosign verify --key cosign.pub \
  123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp:latest

# Verify keyless signature
cosign verify \
  --certificate-identity developer@company.com \
  --certificate-oidc-issuer https://accounts.google.com \
  123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp:latest

# Add attestation with scan results
cosign attest --predicate trivy-results.json \
  --key cosign.key \
  123456789012.dkr.ecr.us-east-1.amazonaws.com/myapp:latest
```

### Paso 5: Configurar Controles de Seguridad a Nivel de Registro

Configure funciones de seguridad específicas del registro para ECR, ACR y GCR.

```bash
# AWS ECR: Enable image scanning on push
aws ecr put-image-scanning-configuration \
  --repository-name myapp \
  --image-scanning-configuration scanOnPush=true

# ECR: Set image tag immutability (prevent tag overwrites)
aws ecr put-image-tag-mutability \
  --repository-name myapp \
  --image-tag-mutability IMMUTABLE

# ECR: Set lifecycle policy to clean up untagged images
aws ecr put-lifecycle-policy \
  --repository-name myapp \
  --lifecycle-policy-text '{
    "rules": [{
      "rulePriority": 1,
      "description": "Remove untagged images after 7 days",
      "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed", "countUnit": "days", "countNumber": 7},
      "action": {"type": "expire"}
    }]
  }'

# ECR: Get scan findings for an image
aws ecr describe-image-scan-findings \
  --repository-name myapp \
  --image-id imageTag=latest \
  --query 'imageScanFindings.findingSeverityCounts'

# Azure ACR: Enable Defender for container registries
az security pricing create --name ContainerRegistry --tier standard

# GCR: Enable Container Analysis
gcloud services enable containeranalysis.googleapis.com
gcloud artifacts docker images list-vulnerabilities \
  LOCATION-docker.pkg.dev/PROJECT/REPO/IMAGE@sha256:DIGEST
```

### Paso 6: Construir Pipeline CI/CD con Compuertas de Seguridad

Integre el escaneo y la firma en el pipeline CI/CD como compuertas obligatorias.

```yaml
# GitHub Actions: Scan, sign, and push image
name: Container Security Pipeline
on: push

jobs:
  build-scan-sign:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Trivy vulnerability scan
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          format: json
          output: trivy-results.json
          severity: CRITICAL,HIGH
          exit-code: 1

      - name: Generate SBOM
        run: syft myapp:${{ github.sha }} -o spdx-json > sbom.json

      - name: Push to ECR
        run: |
          aws ecr get-login-password | docker login --username AWS --password-stdin $ECR_REGISTRY
          docker tag myapp:${{ github.sha }} $ECR_REGISTRY/myapp:${{ github.sha }}
          docker push $ECR_REGISTRY/myapp:${{ github.sha }}

      - name: Sign image with Cosign
        run: |
          cosign sign --key env://COSIGN_PRIVATE_KEY \
            $ECR_REGISTRY/myapp:${{ github.sha }}

      - name: Attach SBOM
        run: |
          cosign attach sbom --sbom sbom.json \
            $ECR_REGISTRY/myapp:${{ github.sha }}
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Escaneo de Imágenes de Contenedores | Análisis automatizado de las capas de una imagen de contenedor para identificar vulnerabilidades conocidas en paquetes del sistema operativo y dependencias de aplicaciones |
| Firma de Imágenes | Atestación criptográfica que verifica la autenticidad e integridad de una imagen de contenedor mediante Cosign o Notation |
| SBOM | Lista de materiales de software: inventario completo de componentes de software, bibliotecas y dependencias en una imagen de contenedor |
| Inmutabilidad de Etiquetas | Configuración del registro que impide sobrescribir etiquetas de imagen existentes, garantizando que una etiqueta siempre haga referencia al mismo digest de imagen |
| Sigstore | Proyecto de código abierto que proporciona firma sin claves, registros de transparencia y herramientas de verificación para la seguridad de la cadena de suministro de software |
| Atestación de Imágenes | Metadatos firmados criptográficamente adjuntos a una imagen (resultados de escaneo, SBOM, procedencia de compilación) que pueden verificarse antes del despliegue |

## Herramientas y Sistemas

- **Trivy**: Escáner integral de vulnerabilidades para imágenes de contenedores, sistemas de archivos, repositorios git y recursos de Kubernetes
- **Grype**: Escáner de vulnerabilidades de Anchore con amplia cobertura de bases de datos de vulnerabilidades para imágenes de contenedores y SBOM
- **Cosign**: Herramienta de Sigstore para firmar, verificar y atestar imágenes de contenedores con flujos de trabajo basados en claves o sin claves
- **Syft**: Herramienta de generación de SBOM compatible con formatos SPDX y CycloneDX para imágenes de contenedores y sistemas de archivos
- **AWS ECR**: Registro de contenedores con escaneo integrado, inmutabilidad de etiquetas y políticas de ciclo de vida

## Escenarios Comunes

### Escenario: Implementación de un Pipeline Seguro de Promoción de Imágenes

**Contexto**: Un equipo de desarrollo sube imágenes a un registro de desarrollo sin controles de seguridad. El equipo de seguridad necesita implementar un pipeline de promoción que escanee, firme y promueva únicamente imágenes aprobadas al registro de producción.

**Enfoque**:
1. Configurar el escaneo al subir en ECR para el repositorio de desarrollo
2. Agregar el escaneo de Trivy como compuerta CI/CD que bloquee imágenes con vulnerabilidades `CRITICAL`
3. Generar SBOM con Syft y almacenarlos junto con los resultados del escaneo de imágenes
4. Firmar las imágenes aprobadas con Cosign después de superar el escaneo
5. Configurar el registro de producción para exigir firmas de imagen en todos los envíos
6. Configurar Kyverno u OPA Gatekeeper en Kubernetes de producción para verificar las firmas antes de la creación de pods
7. Implementar políticas de ciclo de vida para limpiar imágenes sin etiquetar y antiguas en ambos registros

**Errores Comunes**: Las bases de datos de vulnerabilidades se actualizan constantemente. Una imagen que pasa el escaneo hoy puede tener nuevas vulnerabilidades `CRITICAL` descubiertas mañana. Implemente escaneo continuo de imágenes ya desplegadas, no solo en el momento de la compilación. Las claves de firma de imágenes deben almacenarse de forma segura en KMS o Vault, no en variables de entorno de CI/CD.

## Formato de Salida

```
Container Registry Security Report
=====================================
Registry: 123456789012.dkr.ecr.us-east-1.amazonaws.com
Repositories: 24
Report Date: 2026-02-23

IMAGE INVENTORY:
  Total images: 342
  Images scanned: 298 (87%)
  Images signed: 156 (46%)
  Images with SBOM: 134 (39%)

VULNERABILITY SUMMARY:
  Critical vulnerabilities:    23 (across 8 images)
  High vulnerabilities:       145 (across 34 images)
  Medium vulnerabilities:     456 (across 67 images)
  Images with no vulns:       89

CRITICAL IMAGES REQUIRING REMEDIATION:
  myapp:1.2.3           - 5 CRITICAL (CVE-2026-xxxx in openssl)
  api-gateway:2.0.1     - 3 CRITICAL (CVE-2026-yyyy in log4j)
  worker:latest         - 4 CRITICAL (CVE-2026-zzzz in glibc)

REGISTRY CONFIGURATION:
  Scan on push enabled:     18 / 24 repositories
  Tag immutability:         12 / 24 repositories
  Lifecycle policies:       20 / 24 repositories
  Image signing enforced:    8 / 24 repositories
```
