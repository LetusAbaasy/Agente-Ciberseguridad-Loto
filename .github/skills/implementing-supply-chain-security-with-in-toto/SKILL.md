---
name: implementacion-de-seguridad-de-la-cadena-de-suministro-con-in-toto
description: >-
  Implementa verificación de integridad de la cadena de suministro para compilaciones de
  contenedores con el marco in-toto: genera claves de firma, define un layout de cadena de
  suministro, registra pasos del pipeline como metadatos de enlace firmados, verifica antes
  del despliegue, aplica controles en admisión de Kubernetes e integra con SLSA. Úsese al
  attestar pasos de pipelines CI/CD, demostrar que una imagen siguió el proceso de
  compilación aprobado o exigir procedencia en admisión. Palabras clave: in-toto, layout,
  link metadata, step, inspection, SLSA, procedencia, admisión. No usar para firmar y
  verificar imágenes con Cosign.
domain: cybersecurity
subdomain: container-security
tags:
- in-toto
- seguridad-cadena-suministro
- atestacion
- slsa
- sigstore
- seguridad-contenedores
- cncf
- procedencia
- sbom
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


# Implementación de Seguridad de la Cadena de Suministro con in-toto

## Descripción general

in-toto es un proyecto graduado de CNCF que garantiza la integridad de las cadenas de suministro de software desde el inicio hasta la instalación por parte del usuario final. Crea un registro verificable de todo el ciclo de vida del desarrollo de software generando atestaciones firmadas criptográficamente (llamadas *link metadata*) en cada paso, demostrando qué ocurrió, quién lo realizó y qué artefactos se produjeron. Para entornos de contenedores, in-toto verifica que las imágenes desplegadas en Kubernetes siguieron procesos de compilación aprobados y no han sido alteradas.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de seguridad de la cadena de suministro con in-toto en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Entorno Python 3.8+ o Go para las librerías cliente de in-toto
- Claves GPG o Ed25519 para firmar atestaciones
- Pipeline de construcción de contenedores (Docker, Buildah o Kaniko)
- Registro de contenedores (Docker Hub, ECR, GCR o Harbor)
- Clúster de Kubernetes para verificación de despliegue

## Conceptos centrales

### Layout de la Cadena de Suministro

El *layout* es el documento central de política que define:

- **Pasos (Steps)**: Operaciones ordenadas en la cadena de suministro (clonar, compilar, probar, empaquetar, publicar)
- **Funcionarios (Functionaries)**: Entidades autorizadas (personas o sistemas CI) que ejecutan cada paso
- **Inspecciones (Inspections)**: Verificaciones ejecutadas del lado del cliente al momento de la validación
- **Artefactos esperados**: Relaciones de entrada/salida entre pasos

```python
from in_toto.models.layout import Layout, Step, Inspection
from securesystemslib.interface import import_ed25519_privatekey_from_file

# Create the supply chain layout
layout = Layout()
layout.set_relative_expiration(months=3)

# Define the code clone step
step_clone = Step(name="clone")
step_clone.expected_materials = []
step_clone.expected_products = [["CREATE", "src/*"]]
step_clone.pubkeys = [clone_functionary_keyid]
step_clone.expected_command = ["git", "clone"]
step_clone.threshold = 1

# Define the build step
step_build = Step(name="build")
step_build.expected_materials = [["MATCH", "src/*", "WITH", "PRODUCTS", "FROM", "clone"]]
step_build.expected_products = [["CREATE", "image.tar"]]
step_build.pubkeys = [build_functionary_keyid]
step_build.expected_command = ["docker", "build"]
step_build.threshold = 1

# Define the scan step
step_scan = Step(name="scan")
step_scan.expected_materials = [["MATCH", "image.tar", "WITH", "PRODUCTS", "FROM", "build"]]
step_scan.expected_products = [["CREATE", "scan-report.json"]]
step_scan.pubkeys = [scan_functionary_keyid]
step_scan.threshold = 1

layout.steps = [step_clone, step_build, step_scan]
```

### Metadatos de Enlace (Link Metadata)

Cada ejecución de un paso genera un archivo de enlace que contiene:

- Materiales consumidos (artefactos de entrada con sus hashes)
- Productos creados (artefactos de salida con sus hashes)
- Comando ejecutado
- Firma criptográfica del funcionario

### Proceso de Verificación

Al desplegar, el verificador comprueba que:
1. Todos los pasos requeridos fueron ejecutados
2. Cada paso fue firmado por un funcionario autorizado
3. Los hashes de los artefactos se encadenan correctamente entre pasos
4. No ocurrieron modificaciones no autorizadas entre pasos

## Implementación

### Paso 1: Generar Claves de Firma

```bash
# Generate Ed25519 key pairs for each functionary
mkdir -p keys

# Project owner key (signs the layout)
in-toto-keygen --type ed25519 keys/owner

# CI builder key
in-toto-keygen --type ed25519 keys/builder

# Security scanner key
in-toto-keygen --type ed25519 keys/scanner
```

### Paso 2: Crear el Layout de la Cadena de Suministro

```python
#!/usr/bin/env python3
"""Generate in-toto supply chain layout for container builds."""

from in_toto.models.layout import Layout, Step, Inspection
from in_toto.models.metadata import Envelope
from securesystemslib.signer import CryptoSigner
from securesystemslib.interface import import_ed25519_publickey_from_file

def create_container_build_layout():
    layout = Layout()
    layout.set_relative_expiration(months=6)

    # Load functionary public keys
    builder_key = import_ed25519_publickey_from_file("keys/builder.pub")
    scanner_key = import_ed25519_publickey_from_file("keys/scanner.pub")

    layout.keys = {
        builder_key["keyid"]: builder_key,
        scanner_key["keyid"]: scanner_key,
    }

    # Step 1: Source code checkout
    checkout = Step(name="checkout")
    checkout.expected_materials = []
    checkout.expected_products = [
        ["CREATE", "Dockerfile"],
        ["CREATE", "src/*"],
        ["CREATE", "requirements.txt"],
    ]
    checkout.pubkeys = [builder_key["keyid"]]
    checkout.threshold = 1

    # Step 2: Build container image
    build = Step(name="build")
    build.expected_materials = [
        ["MATCH", "Dockerfile", "WITH", "PRODUCTS", "FROM", "checkout"],
        ["MATCH", "src/*", "WITH", "PRODUCTS", "FROM", "checkout"],
    ]
    build.expected_products = [["CREATE", "image-digest.txt"]]
    build.pubkeys = [builder_key["keyid"]]
    build.threshold = 1

    # Step 3: Security scan
    scan = Step(name="scan")
    scan.expected_materials = [
        ["MATCH", "image-digest.txt", "WITH", "PRODUCTS", "FROM", "build"]
    ]
    scan.expected_products = [
        ["CREATE", "vulnerability-report.json"],
        ["CREATE", "sbom.json"],
    ]
    scan.pubkeys = [scanner_key["keyid"]]
    scan.threshold = 1

    # Inspection: Verify no critical vulnerabilities
    inspect_vulns = Inspection(name="verify-no-critical-vulns")
    inspect_vulns.expected_materials = [
        ["MATCH", "vulnerability-report.json", "WITH", "PRODUCTS", "FROM", "scan"]
    ]
    inspect_vulns.run = [
        "python", "-c",
        "import json,sys; r=json.load(open('vulnerability-report.json')); "
        "sys.exit(1) if any(v['severity']=='CRITICAL' for v in r.get('vulnerabilities',[])) else sys.exit(0)"
    ]

    layout.steps = [checkout, build, scan]
    layout.inspect = [inspect_vulns]

    return layout

if __name__ == "__main__":
    layout = create_container_build_layout()
    # Sign with owner key and save
    owner_signer = CryptoSigner.from_priv_key_uri("file:keys/owner")
    envelope = Envelope.from_signable(layout)
    envelope.create_signature(owner_signer)
    envelope.dump("root.layout")
    print("Layout created and signed: root.layout")
```

### Paso 3: Registrar los Pasos del Pipeline

```bash
# In CI/CD pipeline - record each step

# Step 1: Checkout
in-toto-run --step-name checkout \
  --key keys/builder \
  --products Dockerfile src/* requirements.txt \
  -- git clone https://github.com/org/app.git .

# Step 2: Build
in-toto-run --step-name build \
  --key keys/builder \
  --materials Dockerfile src/* \
  --products image-digest.txt \
  -- bash -c "docker build -t app:latest . && docker inspect --format='{{.Id}}' app:latest > image-digest.txt"

# Step 3: Scan
in-toto-run --step-name scan \
  --key keys/scanner \
  --materials image-digest.txt \
  --products vulnerability-report.json sbom.json \
  -- bash -c "trivy image --format json app:latest > vulnerability-report.json && syft app:latest -o json > sbom.json"
```

### Paso 4: Verificar Antes del Despliegue

```bash
# Verify the entire supply chain
in-toto-verify --layout root.layout \
  --layout-key keys/owner.pub \
  --link-dir ./link-metadata/

# If verification passes, proceed with deployment
if [ $? -eq 0 ]; then
  kubectl apply -f deployment.yaml
  echo "Supply chain verification passed - deploying"
else
  echo "SUPPLY CHAIN VERIFICATION FAILED - blocking deployment"
  exit 1
fi
```

### Paso 5: Control de Admisión en Kubernetes

Integra con un motor de políticas para verificar las atestaciones en admisión:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: in-toto-verifier
webhooks:
  - name: verify.in-toto.io
    rules:
      - apiGroups: ["apps"]
        resources: ["deployments"]
        operations: ["CREATE", "UPDATE"]
    clientConfig:
      service:
        name: in-toto-webhook
        namespace: security
        path: /verify
    failurePolicy: Fail
    sideEffects: None
    admissionReviewVersions: ["v1"]
```

## Integración con SLSA

Las atestaciones de in-toto se mapean directamente a los requisitos de SLSA (*Supply-chain Levels for Software Artifacts*):

| Nivel SLSA | Requisito en in-toto |
|------------|-------------------|
| Nivel 1 | Proceso de compilación documentado (el layout existe) |
| Nivel 2 | Atestaciones firmadas desde un servicio de compilación alojado |
| Nivel 3 | Plataforma de compilación endurecida, procedencia no falsificable |
| Nivel 4 | Revisión por dos partes y compilaciones herméticas |

## Referencias

- [Sitio Oficial de in-toto](https://in-toto.io/)
- [Repositorio GitHub de in-toto](https://github.com/in-toto/in-toto)
- [Anuncio de Graduación de in-toto en CNCF](https://www.cncf.io/announcements/2025/04/23/cncf-announces-graduation-of-in-toto-security-framework-enhancing-software-supply-chain-integrity-across-industries/)
- [Marco SLSA](https://slsa.dev/)
- [Integración con Sigstore](https://www.sigstore.dev/)
