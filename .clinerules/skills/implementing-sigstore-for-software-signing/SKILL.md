---
name: implementando-sigstore-para-firma-de-software
description: 'Implementa la firma y verificación de software basada en Sigstore utilizando firma sin claves
  con Cosign, verificación del registro de transparencia Rekor e integración con la autoridad certificadora Fulcio
  para establecer procedencia criptográfica de imágenes de contenedores, binarios y artefactos de software,
  incluyendo vinculación de identidad basada en OIDC e integración en pipelines de CI/CD. Úsalo al configurar
  firma sin claves de contenedores o artefactos, verificar firmas contra el registro de transparencia Rekor
  o desplegar Sigstore en un flujo de seguridad de cadena de suministro.

  '
domain: cybersecurity
subdomain: supply-chain-security
tags:
- sigstore
- cosign
- rekor
- fulcio
- software-signing
- supply-chain
- keyless-signing
- OIDC
- transparency-log
nist_csf:
- GV.SC-01
- GV.SC-03
- GV.SC-06
- GV.SC-07
mitre_attack:
- T1078
- T1190
- T1059
- T1610
- T1611
mitre_f3:
  tactics:
  - resource-development
  - initial-access
  - stealth
  techniques:
  - id: T1195
    name: Supply Chain Compromise
    tactic: initial-access
    source: attack
  - id: T1608
    name: Stage Capabilities
    tactic: resource-development
    source: attack
  - id: T1608.006
    name: 'Stage Capabilities: SEO Poisoning'
    tactic: resource-development
    source: attack
  - id: T1586
    name: Compromise Accounts
    tactic: resource-development
    source: attack
  - id: T1070
    name: Indicator Removal
    tactic: stealth
    source: attack
---

# Implementación de Sigstore para firma de software

## Cuándo utilizarlo

- Al firmar imágenes de contenedores y artefactos de software sin gestionar claves criptográficas de larga duración
- Al establecer procedencia verificable para salidas de compilación en pipelines CI/CD mediante vinculación de identidad OIDC
- Al consultar el registro de transparencia Rekor para auditar cuándo y por quién se firmó un artefacto
- Al verificar que las imágenes de contenedores descargadas desde registros hayan sido firmadas por identidades y emisores autorizados
- Al integrar la verificación de Sigstore en controladores de admisión de Kubernetes para hacer cumplir políticas de imágenes firmadas

**No utilizar** para firmar artefactos que requieran flujos de firma aislados (air-gapped) o sin conexión donde la autenticación OIDC no esté disponible, para entornos que no puedan alcanzar la infraestructura pública de Sigstore (Fulcio, Rekor) y no tengan una instancia privada desplegada, ni como reemplazo de la firma tradicional PGP/GPG cuando el cumplimiento normativo exija procedimientos específicos de gestión de claves.

## Requisitos previos

- CLI de Cosign v2.4+ instalada (`go install github.com/sigstore/cosign/v2/cmd/cosign@latest` o binario de lanzamiento)
- Acceso a un proveedor de identidad OIDC compatible con Fulcio (Google, GitHub, Microsoft o un emisor OIDC personalizado)
- Credenciales del registro de contenedores (para firmar imágenes de contenedores) con acceso de escritura para almacenar objetos de firma
- Python 3.9+ con los paquetes `sigstore`, `requests` y `cryptography` para el agente de automatización
- Acceso de red a `fulcio.sigstore.dev`, `rekor.sigstore.dev` y `tuf-repo-cdn.sigstore.dev` (o URL de una instancia privada de Sigstore)

## Flujo de trabajo

### Paso 1: Instalar y configurar Cosign

Instala Cosign y verifica que pueda conectarse con la infraestructura de Sigstore:

- **Instalar desde lanzamiento binario**: Descarga el binario apropiado desde la página de lanzamientos de Cosign en GitHub y verifica su suma de comprobación. En Linux: `curl -LO https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64 && chmod +x cosign-linux-amd64 && sudo mv cosign-linux-amd64 /usr/local/bin/cosign`
- **Verificar la instalación**: Ejecuta `cosign version` para confirmar la versión y comprueba la conectividad con los servicios de Sigstore mediante `cosign initialize`, que obtiene la raíz de confianza TUF
- **Configurar infraestructura personalizada** (opcional): Si ejecutas una pila privada de Sigstore, establece los parámetros `--fulcio-url`, `--rekor-url` y `--oidc-issuer`, o utiliza las variables de entorno `COSIGN_REKOR_URL` y `COSIGN_FULCIO_URL`

### Paso 2: Firma sin claves con Cosign y Fulcio

Realiza firma basada en identidad donde Fulcio emite un certificado de corta duración vinculado a tu identidad OIDC:

- **Firmar una imagen de contenedor**: Ejecuta `cosign sign <IMAGE_DIGEST>`, lo que inicia un flujo de autenticación OIDC. Cosign genera un par de claves efímero, obtiene un certificado de corta duración de Fulcio que vincula la clave pública con la identidad OIDC, firma el digest de la imagen y registra el evento de firma en Rekor. La clave privada se destruye inmediatamente después de firmar.
- **Firmar un blob (archivo)**: Ejecuta `cosign sign-blob <file> --bundle artifact.sigstore.json` para firmar archivos arbitrarios. El paquete (bundle) contiene la firma, el certificado, la marca de tiempo y la prueba de inclusión en Rekor.
- **Firma no interactiva en CI**: Configura la variable de entorno `SIGSTORE_ID_TOKEN` con un token OIDC válido (por ejemplo, desde GitHub Actions OIDC o GCP Workload Identity) para omitir el flujo de autenticación en el navegador:
  ```bash
  export SIGSTORE_ID_TOKEN=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
    "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sigstore" | jq -r '.value')
  cosign sign $IMAGE_DIGEST
  ```
- **Proveedores OIDC compatibles**: Google (`https://accounts.google.com`), GitHub (`https://github.com/login/oauth`), Microsoft (`https://login.microsoftonline.com`), GitLab (`https://gitlab.com`) y proveedores personalizados registrados en una instancia privada de Fulcio

### Paso 3: Verificar artefactos firmados

Comprueba que los artefactos hayan sido firmados por las identidades esperadas desde los emisores OIDC esperados:

- **Verificar una imagen de contenedor**: Ejecuta `cosign verify <IMAGE_URI> --certificate-identity=name@example.com --certificate-oidc-issuer=https://accounts.google.com` para confirmar que la imagen fue firmada por la identidad especificada. Cosign valida la cadena de certificados, comprueba la prueba de inclusión en Rekor y verifica que la firma coincida con el digest actual de la imagen.
- **Verificar un blob firmado**: Ejecuta `cosign verify-blob <file> --bundle artifact.sigstore.json --certificate-identity=name@example.com --certificate-oidc-issuer=https://accounts.google.com`
- **Coincidencia por expresión regular para identidades CI**: Utiliza `--certificate-identity-regexp` para hacer coincidir identidades de flujos de trabajo de CI:
  ```bash
  cosign verify $IMAGE --certificate-identity-regexp="https://github.com/myorg/myrepo/.*" \
    --certificate-oidc-issuer=https://token.actions.githubusercontent.com
  ```
- **Modos de fallo en verificación**: Cosign devuelve un código de salida distinto de cero al fallar. Los fallos comunes incluyen discrepancia en la identidad del certificado, certificados vencidos sin una marca de tiempo válida en Rekor, entrada faltante en Rekor y discrepancia en el digest de la imagen (la imagen fue modificada después de firmarse).

### Paso 4: Consultar el registro de transparencia Rekor

Busca y verifica entradas en el registro de transparencia Rekor para auditar eventos de firma:

- **Buscar por identidad de correo**: Usa `rekor-cli search --email user@example.com` para encontrar todos los eventos de firma asociados a una identidad
- **Buscar por hash de artefacto**: Usa `rekor-cli search --sha sha256:<hash>` para encontrar eventos de firma de un artefacto específico
- **Recuperar y verificar una entrada**: Usa `rekor-cli get --uuid <entry_uuid>` para obtener los detalles completos de la entrada, incluyendo certificado, firma y hash del artefacto
- **Verificar inclusión en el registro**: Usa `rekor-cli verify --entry-uuid <uuid>` para verificar la prueba de inclusión de la entrada contra el encabezado de árbol firmado, confirmando que existe en el registro de solo anexado y no ha sido alterada
- **Consultas por API REST**: Consulta `https://rekor.sigstore.dev/api/v1/index/retrieve` con cuerpo POST `{"hash": "sha256:<hash>"}` para recuperar UUID de entradas y luego obtén las entradas completas desde `/api/v1/log/entries/<uuid>`
- **Supervisar consistencia**: Usa la herramienta `rekor-monitor` u Omniwitness para verificar continuamente que el registro permanezca de solo anexado y que las entradas nunca sean modificadas ni eliminadas

### Paso 5: Integrar en pipelines CI/CD

Incorpora la firma y verificación en los pipelines de compilación y despliegue:

- **GitHub Actions**: Usa la acción `sigstore/cosign-installer` para instalar Cosign y luego firma imágenes usando el token OIDC de GitHub como identidad. La identidad firmante será la URL del flujo de trabajo (por ejemplo, `https://github.com/org/repo/.github/workflows/build.yml@refs/heads/main`).
- **Cumplimiento en admisión de Kubernetes**: Despliega Sigstore Policy Controller o Kyverno con políticas de verificación de Cosign para rechazar imágenes sin firmar o mal firmadas en el momento de admisión
- **Metadatos de cadena de suministro**: Usa `cosign attest` para adjuntar atestaciones in-toto (procedencia SLSA, SBOM, resultados de escaneo de vulnerabilidades) a las imágenes, firmadas con el mismo flujo sin claves, permitiendo a los consumidores verificar tanto el artefacto como sus metadatos de compilación

## Conceptos clave

| Término | Definición |
|------|------------|
| **Firma sin claves (Keyless Signing)** | Firma basada en identidad que usa certificados de corta duración de Fulcio vinculados a identidades OIDC en lugar de claves criptográficas de larga duración, eliminando la carga de gestión de claves |
| **Fulcio** | Autoridad certificadora de Sigstore que emite certificados X.509 de corta duración tras verificar tokens OIDC, vinculando una clave pública efímera con una identidad verificada |
| **Rekor** | Registro de transparencia inmutable y de solo anexado de Sigstore que almacena eventos de firma con marcas de tiempo, permitiendo a los auditores verificar cuándo y por quién se firmó un artefacto |
| **Cosign** | Herramienta CLI principal para firmar y verificar imágenes de contenedores y blobs mediante la infraestructura de Sigstore (Fulcio + Rekor) |
| **Raíz de confianza TUF** | Mecanismo de distribución de The Update Framework para el certificado raíz de la CA de Sigstore y la clave pública de Rekor, garantizando que los clientes confíen en la infraestructura correcta de Sigstore |
| **Vinculación de identidad OIDC** | Proceso mediante el cual Fulcio verifica la identidad de un usuario a través de un token OpenID Connect y la vincula a un certificado de firma de corta duración |
| **Prueba de inclusión** | Prueba criptográfica de Rekor que demuestra que una entrada de evento de firma existe dentro del árbol de Merkle del registro de transparencia |

## Herramientas y sistemas

- **Cosign**: Herramienta CLI para firmar contenedores y blobs, verificar firmas y adjuntar atestaciones mediante firma sin claves de Sigstore o firma tradicional basada en claves
- **Fulcio**: Autoridad certificadora raíz gratuita para certificados de firma de código emitidos según verificación de identidad OIDC con una vigencia aproximada de 10 minutos
- **Rekor**: Servidor de registro de transparencia que proporciona almacenamiento con evidencia de manipulación para metadatos de firma, buscable por identidad, hash de artefacto o clave pública
- **Sigstore Policy Controller**: Webhook de admisión de Kubernetes que hace cumplir políticas de firma de imágenes verificando firmas y atestaciones de Cosign antes de permitir la creación de pods
- **rekor-cli**: Cliente de línea de comandos para consultar, cargar y verificar entradas en el registro de transparencia Rekor

## Escenarios comunes

### Escenario: Asegurar un pipeline de compilación de imágenes de contenedor con firma sin claves

**Contexto**: Un equipo de DevOps compila imágenes de contenedores en GitHub Actions y las despliega en un clúster de Kubernetes. Necesitan garantizar que solo las imágenes compiladas por su pipeline de CI puedan desplegarse, evitando ataques a la cadena de suministro desde registros comprometidos o cargas no autorizadas.

**Enfoque**:
1. Agrega `sigstore/cosign-installer@v3` al flujo de trabajo de GitHub Actions y habilita los permisos del token OIDC con `id-token: write`
2. Después de compilar y publicar la imagen, fírmala con `cosign sign $IMAGE_DIGEST` utilizando automáticamente la identidad OIDC de GitHub Actions
3. Despliega Sigstore Policy Controller en el clúster de Kubernetes con un `ClusterImagePolicy` que exija firmas de `--certificate-identity-regexp=https://github.com/myorg/myrepo/.*` y `--certificate-oidc-issuer=https://token.actions.githubusercontent.com`
4. Verifica que la entrada de firma aparezca en Rekor consultando con el hash digest de la imagen para confirmar que el registro de transparencia almacenó el evento
5. Prueba el controlador de admisión intentando desplegar una imagen sin firmar y confirmando que sea rechazada con un error de violación de política

**Errores frecuentes**:
- Firmar la etiqueta (tag) de la imagen en lugar del digest (`cosign sign myimage:latest` vs `cosign sign myimage@sha256:abc...`) hace que la verificación falle cuando la etiqueta se actualiza para apuntar a otro digest
- No fijar `--certificate-oidc-issuer` durante la verificación permite que pasen firmas desde cualquier proveedor OIDC, anulando el propósito de la vinculación de identidad
- Olvidar establecer el permiso `id-token: write` en GitHub Actions provoca fallos en la obtención del token OIDC y errores de firma
- Usar `--certificate-identity-regexp=.*` en políticas de verificación en producción desactiva de hecho la verificación de identidad

## Formato de salida

```
## Sigstore Signing Verification Report

**Artifact**: ghcr.io/myorg/myapp@sha256:a1b2c3d4...
**Verification Status**: PASSED

**Certificate Details**:
  Subject: https://github.com/myorg/myapp/.github/workflows/build.yml@refs/heads/main
  Issuer: https://token.actions.githubusercontent.com
  Valid From: 2026-03-19T10:00:00Z
  Valid To: 2026-03-19T10:10:00Z

**Rekor Entry**:
  UUID: 24296fb24b8ad77a8d52...
  Log Index: 89234567
  Integrated Time: 2026-03-19T10:00:05Z
  Inclusion Proof: VERIFIED (tree size: 92000000, root hash: e4f5a6...)

**Policy Check**: Image signed by authorized CI workflow identity
```