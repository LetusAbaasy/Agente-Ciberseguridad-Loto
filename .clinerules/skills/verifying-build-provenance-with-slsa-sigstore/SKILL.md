---
name: verificacion-de-procedencia-de-compilacion-con-slsa-y-sigstore
description: Verifica firmas de artefactos y procedencia SLSA utilizando cosign de
  Sigstore (verify, verify-attestation, verify-blob-attestation) y slsa-verifier
  (verify-artifact), exigiendo la identidad del compilador OIDC sin clave y el repositorio
  de origen frente a los niveles de compilación SLSA. Úselo en CI/CD antes de desplegar
  artefactos, al consumir atestaciones de terceros, al establecer una canalización
  SLSA Build L3 o al confirmar la procedencia durante la respuesta a incidentes o el
  control de admisión.
domain: cybersecurity
subdomain: supply-chain-security
tags:
- cadena-de-suministro
- slsa
- sigstore
- cosign
- procedencia
- atestacion
- firma-sin-clave
- firma-de-codigo
nist_csf:
- PR.DS-01
mitre_attack:
- T1195
---
# Verificación de procedencia de compilación con SLSA y Sigstore

## Descripción general

La verificación de la procedencia de compilación responde a una pregunta que desactiva muchos ataques a la cadena de suministro: *¿este artefacto se compiló realmente a partir del código fuente que creo, por el compilador en el que confío y sin manipulaciones?* Los atacantes que comprometen un sistema de compilación, sustituyen una versión compilada o inyectan un paso malicioso (como en los incidentes de SolarWinds y 3CX) producen artefactos que parecen legítimos pero carecen de procedencia verificable. SLSA (Supply-chain Levels for Software Artifacts, https://slsa.dev) define niveles de compilación (L1–L3) que describen una integridad creciente de la procedencia, y Sigstore (https://www.sigstore.dev) proporciona la infraestructura de firma y transparencia: **cosign** para firmar y verificar artefactos y atestaciones, **Fulcio** para certificados sin clave de corta duración vinculados a una identidad OIDC y **Rekor** como registro de transparencia a prueba de manipulaciones.

Esta habilidad cubre la verificación de firmas y procedencia SLSA con **cosign** (`cosign verify`, `cosign verify-attestation`, `cosign verify-blob-attestation`) y **slsa-verifier** (`slsa-verifier verify-artifact`), exigiendo la identidad del compilador (el flujo de trabajo de GitHub Actions que produjo el artefacto) y el repositorio de origen esperado. La verificación sin clave vincula la confianza a un emisor OIDC (por ejemplo, `https://token.actions.githubusercontent.com`) y a una identidad de certificado en lugar de una clave privada de larga duración.

Esto se asigna a MITRE ATT&CK **T1195 — Compromiso de la cadena de suministro** (la verificación de procedencia detecta y bloquea artefactos manipulados) y NIST CSF **PR.DS-01** (se protege la confidencialidad, integridad y disponibilidad de los datos en reposo; CSF 2.0 absorbió aquí el resultado retirado PR.DS-06 de verificación de integridad de 1.1).

## Cuándo utilizar

- En CI/CD antes de desplegar o promover cualquier imagen de contenedor o binario de lanzamiento.
- Al consumir artefactos de terceros (imágenes base, versiones de Go/npm) que publiquen atestaciones.
- Al establecer una canalización productora SLSA Build L3 y aplicarla en el lado del consumidor.
- Durante la respuesta a incidentes para confirmar si la procedencia de un artefacto desplegado está intacta.
- En el control de admisión (por ejemplo, Kubernetes mediante policy-controller / Kyverno) para admitir únicamente imágenes verificadas.

## Requisitos previos

- **cosign** (CLI de Sigstore):
  ```bash
  go install github.com/sigstore/cosign/v2/cmd/cosign@latest
  # or download a release binary from https://github.com/sigstore/cosign/releases
  ```
- **slsa-verifier**:
  ```bash
  go install github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@latest
  # or:
  curl -sSL https://github.com/slsa-framework/slsa-verifier/releases/latest/download/slsa-verifier-linux-amd64 \
    -o /usr/local/bin/slsa-verifier && chmod +x /usr/local/bin/slsa-verifier
  ```
- Acceso de red a Rekor (`https://rekor.sigstore.dev`) y Fulcio para la verificación del registro de transparencia.
- El artefacto junto con su paquete de procedencia/atestación (`.sigstore`, `.intoto.jsonl` o atestación OCI adjunta).

## Objetivos

- Verificar una firma cosign sin clave en una imagen de contenedor, fijando el emisor OIDC y la identidad del certificado.
- Verificar una atestación de procedencia SLSA en una imagen con `cosign verify-attestation --type slsaprovenance`.
- Verificar la procedencia de un binario de lanzamiento con `slsa-verifier verify-artifact`, fijando el repositorio de origen y la etiqueta.
- Verificar atestaciones de artefactos de GitHub / paquetes blob con `cosign verify-blob-attestation`.
- Condicionar CI y el control de admisión a una verificación exitosa; comprender los niveles SLSA Build L1–L3.

## Mapeo de MITRE ATT&CK

| ID | Táctica | Nombre de la técnica | Relevancia |
|----|---------|----------------------|------------|
| T1195 | Acceso inicial | Compromiso de la cadena de suministro | La verificación de procedencia y firmas detecta artefactos manipulados o sustituidos en la cadena de compilación/distribución, evitando que un compromiso de la cadena de suministro llegue al despliegue. |

## Flujo de trabajo

### Paso 1: Verificar una firma cosign sin clave en una imagen
Fije tanto el emisor OIDC como la identidad del certificado (el flujo de trabajo exacto que firmó). Un `cosign verify` simple sin fijación de identidad no tiene sentido: cualquiera puede firmar.

```bash
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github.com/myorg/myrepo/.github/workflows/.*@refs/tags/v.*" \
  ghcr.io/myorg/myrepo:v1.2.3
```
Un código de salida distinto de cero o un resultado vacío significa que la verificación falló: no despliegue.

### Paso 2: Verificar la atestación de procedencia SLSA en la imagen
La firma demuestra *quién* firmó; la atestación de procedencia demuestra *cómo se compiló*. Verifique el tipo de predicado SLSA de in-toto.

```bash
cosign verify-attestation \
  --type slsaprovenance \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity "https://github.com/myorg/myrepo/.github/workflows/build-sign.yml@refs/heads/main" \
  ghcr.io/myorg/myrepo:v1.2.3
```
Los tipos de predicado admitidos incluyen `slsaprovenance`, `slsaprovenance02` y `slsaprovenance1`.

### Paso 3: Inspeccionar el predicado de procedencia
Decodifique la atestación verificada para confirmar que el repositorio de origen, el commit y el compilador coinciden con lo esperado.

```bash
cosign verify-attestation --type slsaprovenance \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp '.*' \
  ghcr.io/myorg/myrepo:v1.2.3 \
  | jq -r '.payload' | base64 -d | jq '.predicate.buildDefinition.externalParameters, .predicate.runDetails.builder.id'
```

### Paso 4: Verificar un binario de lanzamiento con slsa-verifier
Para binarios descargables (por ejemplo, producidos por `slsa-github-generator`), fije la URI de origen y la etiqueta. slsa-verifier comprueba la firma criptográfica sobre la procedencia y que el compilador esperado lo haya producido.

```bash
slsa-verifier verify-artifact slsa-test-linux-amd64 \
  --provenance-path slsa-test-linux-amd64.intoto.jsonl \
  --source-uri github.com/myorg/myrepo \
  --source-tag v1.2.3

# Optionally pin the builder identity (SLSA L3)
slsa-verifier verify-artifact ./mybin \
  --provenance-path ./mybin.intoto.jsonl \
  --source-uri github.com/myorg/myrepo \
  --builder-id https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0
```

### Paso 5: Verificar atestaciones de artefactos de GitHub / paquetes blob
Para artefactos firmados mediante `actions/attest-build-provenance`, el paquete utiliza el nuevo formato de paquete de Sigstore.

```bash
cosign verify-blob-attestation \
  --bundle ./myartifact.sigstore.json \
  --new-bundle-format \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp="^https://github.com/myorg/myrepo/" \
  ./myartifact

# Equivalent native GitHub CLI verification
gh attestation verify ./myartifact --repo myorg/myrepo
```

### Paso 6: Aplicar la verificación como compuerta de control
Envuelva la verificación para que la canalización falle en estado cerrado ante cualquier error.

```bash
#!/usr/bin/env bash
set -euo pipefail
IMG="ghcr.io/myorg/myrepo:v1.2.3"
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github.com/myorg/myrepo/" "$IMG" >/dev/null
cosign verify-attestation --type slsaprovenance \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github.com/myorg/myrepo/" "$IMG" >/dev/null
echo "[+] $IMG verified: signature + SLSA provenance OK"
```

### Paso 7: Asignar hallazgos a los niveles SLSA Build
Documente el nivel que alcanza cada artefacto consumido:
- **Build L1** — existe procedencia (el proceso de compilación la genera), pero puede no estar firmada o ser falsificable.
- **Build L2** — la procedencia está firmada por un servicio de compilación alojado.
- **Build L3** — la procedencia no es falsificable: se genera en un compilador aislado y reforzado donde los secretos no están disponibles para los pasos definidos por el usuario (por ejemplo, flujos de trabajo reutilizables de `slsa-github-generator`). Exija L3 para artefactos de alta confianza.

## Herramientas y recursos

| Herramienta / Recurso | Propósito | Enlace |
|-----------------------|-----------|--------|
| cosign | Firmar/verificar artefactos y atestaciones (sin clave) | https://github.com/sigstore/cosign |
| slsa-verifier | Verificar la procedencia SLSA de compiladores conformes | https://github.com/slsa-framework/slsa-verifier |
| slsa-github-generator | Producir procedencia SLSA L3 en GitHub Actions | https://github.com/slsa-framework/slsa-github-generator |
| actions/attest-build-provenance | Atestación de procedencia nativa de GitHub | https://github.com/actions/attest-build-provenance |
| Especificación SLSA | Niveles de compilación y esquema de procedencia | https://slsa.dev/spec/v1.0/ |
| Documentación de Sigstore | Verificación con Fulcio, Rekor y cosign | https://docs.sigstore.dev/cosign/verifying/verify/ |

## Referencia de identidad de verificación

| Campo | De dónde proviene | Por qué es importante |
|-------|-------------------|-----------------------|
| `--certificate-oidc-issuer` | El emisor OIDC (por ejemplo, GitHub Actions) | Restringe quién pudo haber solicitado el certificado de firma |
| `--certificate-identity[-regexp]` | La identidad exacta o patrón del flujo de trabajo (SAN) | Restringe qué flujo de trabajo firmó; evita la suplantación |
| `--source-uri` (slsa-verifier) | Repositorio de origen esperado | Confirma que el artefacto provino de su repositorio |
| `--source-tag` / `--source-versioned-tag` | Etiqueta git esperada | Evita reversiones o sustituciones |
| `--builder-id` | Referencia del flujo de trabajo compilador confiable | Exige un compilador SLSA L3 no falsificable |

## Criterios de validación

- [ ] cosign y slsa-verifier instalados e informan versiones
- [ ] Firma de imagen verificada con emisor OIDC E identidad de certificado fijados
- [ ] Atestación de procedencia SLSA verificada (`--type slsaprovenance`)
- [ ] Predicado de procedencia inspeccionado; repositorio de origen/commit/compilador coinciden
- [ ] Binario de lanzamiento verificado con slsa-verifier (source-uri + etiqueta fijados)
- [ ] Atestación de blob/paquete de GitHub verificada
- [ ] Verificación conectada como compuerta CI/admisión de fallo cerrado
- [ ] A cada artefacto consumido se le asignó un nivel SLSA Build
