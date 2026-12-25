---
name: generating-and-analyzing-sboms
description: 'Genera SBOMs en formato CycloneDX y SPDX a partir de imágenes de contenedores y sistemas de archivos con Syft, los correlaciona con CVEs usando Grype y los firma/atestigua con Cosign. Usar cuando se necesite un inventario de dependencias legible por máquina para riesgo de cadena de suministro, se desee escanear imágenes o SBOMs en busca de vulnerabilidades conocidas o se integre la generación de SBOMs y el bloqueo por vulnerabilidades en CI/CD.'
domain: cybersecurity
subdomain: supply-chain-security
tags:
- supply-chain-security
- sbom
- cyclonedx
- spdx
- syft
- grype
- vulnerability-management
- devsecops
nist_csf:
- ID.AM-08
mitre_attack:
- T1195.001
---
# Generación y Análisis de SBOMs

> **Uso Autorizado Únicamente:** Genera y escanea SBOMs solo para software e imágenes que poseas o estés autorizado a evaluar. Trata los SBOMs como datos de inventario sensibles, ya que revelan tu superficie de ataque de dependencias.

## Descripción General

Una Lista de Materiales de Software (SBOM) es un inventario formal y legible por máquina de cada componente, biblioteca y dependencia en un software: el equivalente en la cadena de suministro a una etiqueta de ingredientes. Los SBOMs son fundamentales para defenderse contra compromisos de la cadena de suministro (iniciativa SBOM de CISA, Orden Ejecutiva 14028 de EE. UU.) porque no se puede parchear lo que no se puede ver. Los dos estándares dominantes de SBOM son:

- **CycloneDX**: estándar OWASP optimizado para casos de uso de seguridad (vulnerabilidades, VEX, relaciones de dependencia).
- **SPDX**: estándar de Linux Foundation / ISO (ISO/IEC 5962) sólido en licenciamiento y procedencia.

La cadena de herramientas de código abierto de referencia proviene de Anchore:

- **Syft** genera SBOMs (CycloneDX, SPDX o su formato nativo) desde imágenes de contenedores y sistemas de archivos.
- **Grype** compara un SBOM (o imagen) con bases de datos de vulnerabilidades para encontrar CVEs.
- **Cosign** (Sigstore) firma SBOMs y los adjunta a imágenes como atestaciones firmadas para procedencia a prueba de manipulaciones.

Esta habilidad cubre la generación de SBOMs conformes a estándares, su correlación con inteligencia de vulnerabilidades y la integración del flujo de trabajo en CI/CD.

## Cuándo Usar

- Establecer y mantener un inventario de componentes para aplicaciones e imágenes de contenedores.
- Detectar continuamente vulnerabilidades conocidas (incluidos CVEs recién divulgados frente a artefactos existentes).
- Cumplir requisitos de adquisición/regulatorios de SBOM (CISA, EO 14028).
- Producir atestaciones firmadas de SBOM para confianza posterior en la cadena de suministro.

## Requisitos Previos

- Instalar Syft y Grype (scripts oficiales de instalación):
  ```bash
  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
  curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin
  ```
- Instalar Cosign para firma/atestación:
  ```bash
  # via Go, or download a release from https://github.com/sigstore/cosign/releases
  go install github.com/sigstore/cosign/v2/cmd/cosign@latest
  ```
- Acceso a las imágenes/código fuente objetivo y (para firma) un registro más claves u OIDC sin claves.

## Objetivos

- Generar SBOMs CycloneDX y SPDX a partir de imágenes y directorios.
- Escanear SBOMs e imágenes en busca de vulnerabilidades con Grype.
- Bloquear compilaciones CI/CD según umbrales de severidad.
- Firmar y adjuntar atestaciones SBOM con Cosign y verificarlas.

## Mapeo a MITRE ATT&CK

| ID | Nombre Oficial de la Técnica | Relevancia para esta Habilidad |
|----|------------------------------|--------------------------------|
| T1195.001 | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | La generación de SBOM y la correlación de vulnerabilidades exponen dependencias comprometidas o vulnerables, la superficie de ataque que los adversarios abusan bajo esta técnica. |

Esta es una habilidad defensiva de cadena de suministro; el mapeo refleja la técnica adversaria que está diseñada para detectar y mitigar.

## Flujo de Trabajo

### 1. Generar un SBOM CycloneDX desde una imagen de contenedor
`-o <format>` selecciona la salida; `cyclonedx-json` está orientado a seguridad.
```bash
syft alpine:latest -o cyclonedx-json=alpine.cdx.json
```

### 2. Generar un SBOM SPDX desde un directorio de código fuente
Usar la fuente `dir:` para inventariar un repositorio descargado; `spdx-json` para el estándar SPDX.
```bash
syft dir:. -o spdx-json=app.spdx.json
```

### 3. Emitir múltiples formatos a la vez
Producir ambos estándares en una sola pasada para diferentes consumidores.
```bash
syft myorg/app:1.4.2 \
  -o cyclonedx-json=app.cdx.json \
  -o spdx-json=app.spdx.json \
  -o table
```

### 4. Escanear el SBOM en busca de vulnerabilidades con Grype
Desacoplar la generación del escaneo permite volver a escanear SBOMs almacenados a medida que surgen nuevos CVEs, sin reconstruir.
```bash
# Scan an existing SBOM
grype sbom:app.cdx.json -o table

# JSON report for automation
grype sbom:app.cdx.json -o json > app.vulns.json
```
También se puede escanear una imagen directamente (Grype genera el SBOM internamente):
```bash
grype myorg/app:1.4.2 -o table
```

### 5. Controlar CI/CD por severidad
`--fail-on` sale con código distinto de cero a partir de una severidad determinada, haciendo fallar el pipeline.
```bash
grype sbom:app.cdx.json --fail-on high
```
Filtrar ruido no corregible con una política `.grype.yaml` (`only-fixed: true`) o `--only-fixed`:
```bash
grype sbom:app.cdx.json --only-fixed --fail-on critical
```

### 6. Firmar y adjuntar el SBOM como atestación
Cosign registra el SBOM como una atestación firmada `in-toto` junto con la imagen en el registro.
```bash
# Key-based signing
cosign attest --key cosign.key \
  --predicate app.spdx.json \
  --type spdxjson \
  myorg/app:1.4.2

# Keyless (Sigstore OIDC / Fulcio + Rekor)
COSIGN_EXPERIMENTAL=1 cosign attest \
  --predicate app.cdx.json \
  --type cyclonedx \
  myorg/app:1.4.2
```

### 7. Verificar la atestación posteriormente
Los consumidores verifican la procedencia antes de confiar en una imagen.
```bash
cosign verify-attestation --key cosign.pub --type spdxjson myorg/app:1.4.2
```

### 8. Recuperar y volver a escanear SBOMs adjuntos
Descargar la atestación SBOM del registro y volver a ejecutar Grype como parte del monitoreo continuo.
```bash
cosign download attestation myorg/app:1.4.2 \
  | jq -r '.payload' | base64 -d | jq '.predicate' > pulled.spdx.json
grype sbom:pulled.spdx.json -o table
```

### 9. Correlacionar con inteligencia de vulnerabilidades
Enviar el JSON de Grype al flujo de gestión de vulnerabilidades: deduplicar por CVE, enriquecer con EPSS/KEV para priorización y realizar seguimiento de SLAs de remediación. Volver a escanear los SBOMs almacenados en cada actualización de la base de datos de Grype para detectar CVEs recién divulgados en artefactos sin cambios.

## Herramientas y Recursos

| Herramienta | Propósito | Enlace |
|-------------|-----------|--------|
| Syft | Generación de SBOM | https://github.com/anchore/syft |
| Grype | Escaneo de vulnerabilidades en SBOMs/imágenes | https://github.com/anchore/grype |
| Cosign | Firma/atestación de SBOM | https://github.com/sigstore/cosign |
| CycloneDX | Estándar SBOM enfocado en seguridad | https://cyclonedx.org/ |
| SPDX | Estándar ISO SBOM | https://spdx.dev/ |
| CISA SBOM | Guía y elementos mínimos | https://www.cisa.gov/sbom |

## Comparación de Formatos

| Aspecto | CycloneDX | SPDX |
|---------|-----------|------|
| Administrador | OWASP | Linux Foundation / ISO 5962 |
| Fortaleza | Seguridad, VEX, vulnerabilidades | Licenciamiento, procedencia |
| Valores `-o` comunes en syft | `cyclonedx-json`, `cyclonedx-xml` | `spdx-json`, `spdx` (tag-value) |

## Criterios de Validación

- [ ] SBOM CycloneDX generado desde la imagen objetivo
- [ ] SBOM SPDX generado desde código fuente cuando sea necesario
- [ ] SBOM escaneado con Grype generando un informe de CVEs
- [ ] CI/CD bloqueado con `--fail-on` en una severidad acordada
- [ ] SBOM firmado y adjuntado como atestación con Cosign
- [ ] Atestación verificada posteriormente
- [ ] SBOMs almacenados reescaneados tras actualizaciones de la BD de Grype
- [ ] Hallazgos correlacionados/priorizados (EPSS/KEV) y rastreados hasta su remediación
