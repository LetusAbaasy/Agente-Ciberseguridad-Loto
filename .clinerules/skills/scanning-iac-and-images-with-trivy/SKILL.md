---
name: escaneo-iac-e-imagenes-con-trivy
description: Escanea imágenes de contenedores, infraestructura como código (Terraform,
  CloudFormation, manifiestos de Kubernetes, Dockerfile, Helm), sistemas de archivos,
  repositorios Git y SBOM con los escáneres vuln, misconfig, secret y license de Trivy.
  Úsese al construir una compuerta de seguridad CI/CD que escanee imágenes antes de
  subirlas, IaC antes de aplicar cambios o SBOM en busca de debilidades en la cadena
  de suministro, haciendo fallar la compilación ante violaciones de políticas.
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- trivy
- seguridad-contenedores
- escaneo-vulnerabilidades
- seguridad-iac
- sbom
- ci-cd
- configuracion-incorrecta
nist_csf:
- ID.RA-01
mitre_attack:
- T1525
---
# Escaneo de IaC e imágenes con Trivy

## Resumen

Trivy (de Aqua Security) es un escáner de seguridad integral y de código abierto que encuentra vulnerabilidades (CVE), configuraciones incorrectas (IaC), secretos, licencias de software y debilidades en la cadena de suministro de software en una amplia gama de objetivos: imágenes de contenedores, sistemas de archivos, repositorios Git, imágenes de máquinas virtuales, clústeres de Kubernetes y documentos SBOM. Se adopta ampliamente como compuerta *shift-left* en pipelines de CI/CD porque es rápido, se ejecuta como un único binario estático, no requiere agente y admite formatos de salida legibles por máquina (JSON, SARIF, CycloneDX, SPDX) para su integración con paneles de análisis de código.

Trivy agrupa cuatro escáneres principales que se pueden alternar mediante `--scanners`:

- **vuln** — Detección de vulnerabilidades en paquetes del sistema operativo y dependencias de lenguaje (coincidencia de CVE contra la base de datos de vulnerabilidades de Trivy).
- **misconfig** — Detección de configuraciones incorrectas en infraestructura como código y configuración (Terraform, CloudFormation, manifiestos de Kubernetes, Dockerfile, Helm) usando políticas Rego integradas y personalizadas.
- **secret** — Detección de secretos y credenciales codificados de forma rígida (claves API, tokens, claves privadas).
- **license** — Identificación de licencias de software y aplicación de políticas.

Esta habilidad cubre la creación de un flujo de trabajo de escaneo basado en Trivy que actúa como compuerta en un pipeline de CI/CD: escaneo de imágenes antes del push, escaneo de IaC antes de `apply`, generación y reescaneo de SBOM y fallo de compilaciones ante infracciones de políticas. Detectar estas debilidades defiende contra la técnica MITRE ATT&CK **T1525 (Implant Internal Image)**, en la que los adversarios implantan imágenes maliciosas o vulnerables en un registro para su despliegue en todo el entorno.

## Cuándo usar

- Al integrar escaneo de vulnerabilidades y configuraciones incorrectas en un pipeline de CI/CD como compuerta de calidad/seguridad antes de publicar imágenes o aplicar infraestructura.
- Al auditar imágenes de contenedores en un registro en busca de CVE conocidos antes del despliegue.
- Al validar IaC de Terraform, CloudFormation, Kubernetes, Dockerfile o Helm en busca de configuraciones de seguridad incorrectas.
- Al generar un SBOM (CycloneDX/SPDX) para transparencia en la cadena de suministro y volver a escanearlo posteriormente ante nuevos CVE divulgados.
- Al escanear un clúster de Kubernetes en ejecución en busca de cargas de trabajo vulnerables y RBAC/recursos mal configurados.
- Al hacer cumplir políticas de cumplimiento de licencias sobre las dependencias.

## Prerrequisitos

- Un host Linux/macOS/Windows o runner de CI con acceso de red para descargar la base de datos de vulnerabilidades de Trivy.
- Docker (opcional) si se escanean imágenes locales por nombre o se utiliza Trivy en contenedor.
- Instalar Trivy (métodos oficiales de Aqua Security):

```bash
# Debian/Ubuntu (APT repository)
sudo apt-get install -y wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update
sudo apt-get install -y trivy

# RHEL/CentOS (YUM repository), macOS (Homebrew), and install script
brew install trivy
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin

# Containerized usage (no install)
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image python:3.10-alpine

# Verify
trivy --version
```

- Para entornos aislados (*air-gapped*) o con límite de tasa, descargue previamente la base de datos con `trivy image --download-db-only` y los paquetes de Java o políticas según sea necesario.

## Objetivos

- Escanear una imagen de contenedor en busca de vulnerabilidades del SO y del lenguaje, y hacer fallar la compilación por encima de un umbral de severidad.
- Escanear IaC (Terraform/Kubernetes/Dockerfile) en busca de configuraciones incorrectas.
- Detectar secretos codificados de forma rígida en un repositorio o sistema de archivos.
- Generar un SBOM CycloneDX o SPDX y volver a escanearlo en busca de vulnerabilidades.
- Emitir SARIF para el escaneo de código de GitHub y JSON para compuertas programáticas.
- Conectar Trivy en un pipeline de CI/CD con `--exit-code` para hacer cumplir la política.

## Mapeo MITRE ATT&CK

| ID de técnica | Nombre | Táctica | Relevancia |
|---------------|--------|---------|------------|
| T1525 | Implant Internal Image | Persistence | Trivy detecta imágenes/capas vulnerables o maliciosas y secretos incrustados antes de que se implanten en un registro y se propaguen a las cargas de trabajo en ejecución. |

## Flujo de trabajo

### 1. Escanear una imagen de contenedor en busca de vulnerabilidades

Ejecute un escaneo solo de vulnerabilidades sobre una imagen de registro, restringiendo los hallazgos a severidad alta/crítica e ignorando CVE sin corrección disponible:

```bash
trivy image \
  --scanners vuln \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  --format table \
  python:3.10-alpine
```

Escanee una imagen guardada como archivo tarball (útil cuando la imagen ya se compiló pero aún no se ha publicado):

```bash
docker save myorg/app:1.4.0 -o app.tar
trivy image --input app.tar --severity CRITICAL --format json --output app-vulns.json
```

### 2. Habilitar múltiples escáneres en una imagen

Ejecute conjuntamente los escáneres de vulnerabilidades, configuraciones incorrectas, secretos y licencias:

```bash
trivy image \
  --scanners vuln,misconfig,secret,license \
  --severity MEDIUM,HIGH,CRITICAL \
  myorg/app:1.4.0
```

Escanee la configuración incrustada de la imagen (historial de compilación equivalente a Dockerfile y secretos en el historial):

```bash
trivy image --image-config-scanners misconfig,secret myorg/app:1.4.0
```

### 3. Escanear infraestructura como código (configuración incorrecta)

Escanee un directorio de Terraform / Kubernetes / Dockerfile / Helm / CloudFormation en busca de configuraciones incorrectas usando el objetivo `config`:

```bash
# Scan a Terraform / IaC directory
trivy config \
  --severity HIGH,CRITICAL \
  --format table \
  ./infra

# Scan with custom Rego policies and a specific policy namespace
trivy config \
  --config-policy ./policies \
  --policy-namespaces user \
  ./infra
```

De forma alternativa, utilice el objetivo `fs` (sistema de archivos) especificando explícitamente el escáner `misconfig`:

```bash
trivy fs --scanners misconfig,secret --severity HIGH,CRITICAL ./infra
```

### 4. Escanear un repositorio y detectar secretos

Escanee un árbol de trabajo local (o un repositorio remoto) en busca de vulnerabilidades en archivos de bloqueo (*lockfiles*) y secretos codificados:

```bash
# Local filesystem (dependencies + secrets)
trivy fs --scanners vuln,secret --severity HIGH,CRITICAL .

# Remote Git repository
trivy repository --scanners vuln,secret https://github.com/myorg/myrepo
```

### 5. Generar y volver a escanear un SBOM

Produzca un SBOM CycloneDX a partir de una imagen y luego escanee el propio SBOM en busca de vulnerabilidades (para que un SBOM almacenado pueda reevaluarse a medida que se divulgan nuevos CVE):

```bash
# Generate CycloneDX SBOM
trivy image --format cyclonedx --output sbom.cdx.json myorg/app:1.4.0

# Generate SPDX SBOM
trivy image --format spdx-json --output sbom.spdx.json myorg/app:1.4.0

# Re-scan the SBOM for vulnerabilities later
trivy sbom --severity HIGH,CRITICAL sbom.cdx.json
```

### 6. Emitir SARIF para paneles de análisis de código

Produzca SARIF para su ingestión en GitHub Advanced Security / análisis de código:

```bash
trivy image \
  --format sarif \
  --output trivy-results.sarif \
  --severity HIGH,CRITICAL \
  myorg/app:1.4.0
```

### 7. Controlar el pipeline de CI/CD con códigos de salida

Use `--exit-code 1` para que el paso del pipeline falle cuando haya hallazgos iguales o superiores a la severidad elegida. Separe la ejecución de "informar todo" (código de salida 0) de la ejecución de "aplicación obligatoria" (código de salida 1):

```bash
# 1) Informational report (never fails the build)
trivy image --severity LOW,MEDIUM,HIGH,CRITICAL --exit-code 0 --format table myorg/app:1.4.0

# 2) Enforcement gate (fails build on HIGH/CRITICAL with a fix available)
trivy image \
  --severity HIGH,CRITICAL \
  --ignore-unfixed \
  --exit-code 1 \
  --format json --output gate.json \
  myorg/app:1.4.0
```

Ejemplo de paso de GitHub Actions utilizando la acción oficial:

```yaml
- name: Run Trivy image scan (gate)
  uses: aquasecurity/trivy-action@master
  with:
    image-ref: 'myorg/app:1.4.0'
    format: 'sarif'
    output: 'trivy-results.sarif'
    severity: 'HIGH,CRITICAL'
    ignore-unfixed: true
    exit-code: '1'
```

### 8. Gestionar falsos positivos y la base de datos

Suprima hallazgos de riesgo aceptado con un archivo `.trivyignore` y mantenga la base de datos actualizada:

```bash
# .trivyignore — one CVE/AVD/secret rule ID per line
echo "CVE-2023-12345" >> .trivyignore
echo "AVD-AWS-0089"   >> .trivyignore

# Refresh DBs explicitly (useful for caching layers in CI)
trivy image --download-db-only
trivy image --download-java-db-only

# Scan a Kubernetes cluster (summary report)
trivy k8s --report summary --severity HIGH,CRITICAL cluster
```

## Herramientas y recursos

| Herramienta / Recurso | Propósito | Enlace |
|-----------------------|-----------|--------|
| Trivy | Escáner CLI principal | https://github.com/aquasecurity/trivy |
| Documentación de Trivy | Documentación oficial (objetivos, escáneres, indicadores) | https://trivy.dev/latest/docs/ |
| trivy-action | Integración con GitHub Actions | https://github.com/aquasecurity/trivy-action |
| Trivy Operator | Escaneo continuo de Kubernetes dentro del clúster | https://github.com/aquasecurity/trivy-operator |
| Base de datos de vulnerabilidades de Trivy | Fuente de datos de vulnerabilidades OSS | https://github.com/aquasecurity/trivy-db |
| CycloneDX | Estándar SBOM emitido por Trivy | https://cyclonedx.org/ |

## Criterios de validación

- [ ] Trivy instalado y `trivy --version` informa una versión válida.
- [ ] Imagen de contenedor escaneada en busca de vulnerabilidades con filtro de severidad aplicado.
- [ ] Imagen escaneada con múltiples escáneres (vuln, misconfig, secret, license).
- [ ] Directorio IaC escaneado con `trivy config` y configuraciones incorrectas revisadas.
- [ ] Escaneo de secretos ejecutado contra el repositorio.
- [ ] SBOM CycloneDX/SPDX generado y vuelto a escanear correctamente con `trivy sbom`.
- [ ] Salida SARIF generada para el panel de análisis de código.
- [ ] Compuerta de CI/CD falla la compilación ante hallazgos HIGH/CRITICAL mediante `--exit-code 1`.
- [ ] `.trivyignore` configurado para hallazgos de riesgo aceptado con justificación documentada.