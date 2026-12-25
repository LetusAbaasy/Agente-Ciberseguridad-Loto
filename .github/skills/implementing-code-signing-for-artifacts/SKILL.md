---
name: implementing-code-signing-for-artifacts
description: 'Implementa firma de código para artefactos de compilación (binarios,
  paquetes, contenedores) utilizando GPG, Sigstore y herramientas de firma específicas
  de la plataforma, estableciendo cadenas de confianza y verificando firmas en pipelines
  de despliegue. Usar al establecer verificaciones de integridad de artefactos contra
  manipulación de la cadena de suministro, demostrar autenticidad a los clientes,
  construir pipelines Zero Trust que rechacen artefactos sin firmar o cumplir requisitos
  de procedencia SLSA Nivel 2+.

  '
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- code-signing
- supply-chain
- sigstore
- secure-sdlc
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

# Implementar Firma de Código para Artefactos

## Cuándo Usar

- Al establecer la verificación de integridad de artefactos para prevenir manipulación en la cadena de suministro
- Cuando el cumplimiento requiere prueba criptográfica de que los artefactos de compilación son auténticos y no han sido modificados
- Al distribuir software a clientes que necesitan verificar la identidad del editor
- Al implementar pipelines de despliegue Zero Trust que rechacen artefactos sin firmar
- Al cumplir con los requisitos de SLSA Nivel 2+ para procedencia e integridad

**No usar** para cifrar artefactos (la firma proporciona integridad, no confidencialidad), específicamente para firma de imágenes de contenedores (usar cosign), ni para autenticación de código fuente (usar firma de commits).

## Requisitos Previos

- Par de claves GPG para firma tradicional o cuenta de Sigstore para firma sin claves (keyless)
- Certificado de firma de código de una Autoridad de Certificación para distribución pública
- Pipeline CI/CD con acceso a claves de firma o proveedor de identidad
- Infraestructura de verificación en los pipelines de despliegue

## Flujo de Trabajo

### Paso 1: Generar y Gestionar Claves de Firma

```bash
# Generate GPG key for artifact signing
gpg --full-generate-key --batch <<EOF
Key-Type: eddsa
Key-Curve: ed25519
Subkey-Type: eddsa
Subkey-Curve: ed25519
Name-Real: CI Build System
Name-Email: ci-signing@company.com
Expire-Date: 1y
%no-protection
EOF

# Export public key for distribution
gpg --armor --export ci-signing@company.com > signing-key.pub

# Export private key for CI/CD (store in secrets manager)
gpg --armor --export-secret-keys ci-signing@company.com > signing-key.priv
```

### Paso 2: Firmar Artefactos de Compilación en CI/CD

```yaml
# .github/workflows/build-sign.yml
name: Build and Sign

on:
  push:
    tags: ['v*']

jobs:
  build-sign:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      id-token: write  # For Sigstore keyless signing
    steps:
      - uses: actions/checkout@v4

      - name: Build artifacts
        run: |
          make build
          sha256sum dist/* > dist/checksums.sha256

      - name: Import GPG Key
        run: |
          echo "${{ secrets.GPG_PRIVATE_KEY }}" | gpg --batch --import
          gpg --list-secret-keys

      - name: Sign artifacts
        run: |
          for file in dist/*; do
            gpg --detach-sign --armor --local-user ci-signing@company.com "$file"
          done

      - name: Install cosign for keyless signing
        uses: sigstore/cosign-installer@v3

      - name: Keyless sign with Sigstore
        run: |
          for file in dist/*.tar.gz; do
            cosign sign-blob "$file" \
              --output-signature "${file}.sig" \
              --output-certificate "${file}.cert" \
              --yes
          done

      - name: Create Release with signed artifacts
        uses: softprops/action-gh-release@v2
        with:
          files: |
            dist/*
            dist/*.asc
            dist/*.sig
            dist/*.cert
```

### Paso 3: Verificar Firmas en el Pipeline de Despliegue

```bash
# Verify GPG signature
gpg --import signing-key.pub
gpg --verify artifact.tar.gz.asc artifact.tar.gz

# Verify Sigstore keyless signature
cosign verify-blob artifact.tar.gz \
  --signature artifact.tar.gz.sig \
  --certificate artifact.tar.gz.cert \
  --certificate-identity ci-signing@company.com \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Verify checksums
sha256sum --check checksums.sha256
```

### Paso 4: Firmar Paquetes npm con Procedencia

```json
{
  "scripts": {
    "prepublishOnly": "npm run build && npm run test"
  },
  "publishConfig": {
    "provenance": true
  }
}
```

```bash
# Publish npm package with provenance attestation
npm publish --provenance
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Firma de Código | Proceso criptográfico de firmar artefactos de software para verificar la identidad del editor y la integridad del artefacto |
| Firma Separada (Detached Signature) | Firma almacenada en un archivo separado del artefacto, permitiendo distribución independiente |
| Firma sin Claves (Keyless Signing) | Enfoque de Sigstore que usa certificados de corta duración vinculados a identidades OIDC en lugar de claves de larga duración |
| Procedencia (Provenance) | Metadatos que describen cómo, dónde y por quién fue compilado un artefacto |
| Registro de Transparencia | Registro de solo anexado (Rekor) que registra todos los eventos de firma para auditoría pública |
| Cadena de Confianza | Cadena jerárquica desde la CA raíz hasta el certificado de firma que establece la confianza en la identidad del firmante |
| SLSA | Supply-chain Levels for Software Artifacts — marco que define niveles de seguridad en la cadena de suministro |

## Herramientas y Sistemas

- **GPG/PGP**: Herramienta tradicional de criptografía asimétrica para firmar y verificar artefactos
- **Sigstore (cosign)**: Infraestructura moderna de firma sin claves que usa identidad OIDC y registros de transparencia
- **Rekor**: Registro de transparencia de Sigstore que almacena todos los eventos de firma de forma inmutable
- **Fulcio**: Autoridad de certificación de Sigstore que emite certificados de corta duración vinculados a identidades OIDC
- **notation**: Herramienta de firma de artefactos de Microsoft para registros OCI (Project Notary v2)

## Escenarios Comunes

### Escenario: Establecer un Pipeline de Lanzamientos Firmados

**Contexto**: Un proyecto de código abierto necesita firmar los artefactos de lanzamiento para que los usuarios puedan verificar su autenticidad y detectar manipulaciones.

**Enfoque**:
1. Usar firma sin claves de Sigstore en GitHub Actions (sin sobrecarga de gestión de claves)
2. Firmar todos los binarios de lanzamiento con `cosign sign-blob` usando identidad OIDC
3. Generar y firmar un archivo de sumas de verificación (checksums) para verificación masiva
4. Subir firmas, certificados y sumas de verificación junto con los artefactos de lanzamiento
5. Documentar las instrucciones de verificación en el README del proyecto
6. Agregar un paso de verificación a la fórmula de Homebrew o repositorio apt

**Errores Comunes**: El compromiso de una clave GPG requiere revocar y volver a firmar todos los artefactos. La firma sin claves de Sigstore evita esto usando claves efímeras. Las claves de firma de larga duración en secretos de CI/CD son un riesgo para la cadena de suministro si el sistema de CI resulta comprometido.

## Formato de Salida

```
Artifact Signing Report
========================
Pipeline: Build and Sign v2.3.0
Date: 2026-02-23
Signing Method: Sigstore Keyless + GPG

SIGNED ARTIFACTS:
  app-v2.3.0-linux-amd64.tar.gz
    GPG:      PASS (ci-signing@company.com, EdDSA/Ed25519)
    Sigstore: PASS (Rekor entry: 24658135, Fulcio cert issued)
    SHA256:   a1b2c3d4...

  app-v2.3.0-darwin-arm64.tar.gz
    GPG:      PASS
    Sigstore: PASS (Rekor entry: 24658136)
    SHA256:   e5f6g7h8...

  checksums.sha256
    GPG:      PASS (detached signature)

TRANSPARENCY LOG:
  Entries recorded: 3
  Log index range: 24658135-24658137
  Verification: https://search.sigstore.dev
```
