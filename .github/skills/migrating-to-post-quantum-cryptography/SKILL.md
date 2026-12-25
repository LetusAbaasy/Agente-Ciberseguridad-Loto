---
name: migrar-a-criptografia-poscuantica
description: Construye un inventario criptográfico/CBOM con OpenSSL 3.5+, despliega
  intercambio de claves híbrido poscuántico (X25519MLKEM768) en endpoints TLS/VPN/SSH,
  genera claves ML-KEM/ML-DSA y certificados PQC/híbridos, y prioriza la migración
  según la exposición de captura ahora y descifrado posterior (HNDL) conforme a NIST
  SP 1800-38. Úsalo al inventariar la criptografía empresarial para preparación cuántica,
  habilitar intercambio de claves híbrido PQC o emitir y verificar certificados PQC/híbridos.
domain: cybersecurity
subdomain: cryptography
tags:
- poscuantica
- criptografia
- ml-kem
- ml-dsa
- agilidad-criptografica
- cbom
- tls
- preparacion-cuantica
nist_csf:
- PR.DS-02
mitre_attack:
- T1573
---

# Migración a criptografía poscuántica

> **Alcance y autorización:** Esta habilidad describe ingeniería defensiva de migración criptográfica en sistemas que posees u operas. El escaneo de descubrimiento criptográfico puede interactuar con material de claves sensible y tráfico de producción: ejecuta herramientas de inventario únicamente con autorización y conforme a las políticas de gestión de cambios y manejo de datos de tu organización.

## Descripción general

Una computadora cuántica criptográficamente relevante (CRQC) que ejecute el algoritmo de Shor permitirá romper la criptografía de clave pública que protege casi todas las comunicaciones y firmas actuales: RSA, Diffie-Hellman de campo finito y de curva elíptica (DH/ECDH) y ECDSA. Las primitivas simétricas (AES) y las funciones hash (SHA-2/3) solo se ven debilitadas (Grover otorga una aceleración cuadrática, mitigable con claves/salidas más grandes), pero los algoritmos asimétricos quedan completamente comprometidos. La amenaza más urgente es **capturar ahora y descifrar después (HNDL)**: adversarios que capturan tráfico cifrado hoy para descifrarlo cuando exista una CRQC, lo que pone en riesgo *desde ahora* secretos de larga vida (historiales médicos, secretos de Estado, propiedad intelectual, claves raíz de confianza).

El 13 de agosto de 2024, el NIST finalizó los primeros estándares poscuánticos: **FIPS 203 (ML-KEM**, anteriormente CRYSTALS-Kyber) para el establecimiento de claves, **FIPS 204 (ML-DSA**, anteriormente CRYSTALS-Dilithium) para firmas digitales y **FIPS 205 (SLH-DSA**, el esquema sin estado basado en hash SPHINCS+). La guía de migración (NIST SP 1800-38, *Migration to Post-Quantum Cryptography*) propone: (1) construir un **inventario criptográfico / CBOM**, (2) priorizar según la exposición HNDL y la agilidad criptográfica, (3) desplegar esquemas **híbridos** (un algoritmo clásico Y un algoritmo PQC combinados, p. ej. `X25519MLKEM768`) de modo que una ruptura en cualquiera de las dos ramas no comprometa la sesión, y (4) renovar y rotar las claves.

Esta habilidad se mapea a ATT&CK **T1573 – Encrypted Channel** y al resultado de NIST CSF **PR.DS-02 (protección de datos en tránsito)**, y por extensión a datos en reposo para almacenes sensibles a HNDL.

## Cuándo utilizarlo

- Al construir un inventario criptográfico empresarial / Cryptography Bill of Materials (CBOM) para preparación cuántica.
- Al priorizar qué sistemas deben migrar primero en función de la vida útil de los datos y la exposición HNDL.
- Al habilitar intercambio de claves híbrido poscuántico (`X25519MLKEM768`) en endpoints TLS, VPN o SSH.
- Al emitir certificados PQC o híbridos y probar la verificación de firmas PQC.
- Al evaluar la agilidad criptográfica: la capacidad de cambiar algoritmos sin rediseñar las aplicaciones.

## Requisitos previos

- OpenSSL **3.5.0 o posterior**, que incluye soporte nativo para ML-KEM, ML-DSA y SLH-DSA:
  ```bash
  openssl version            # expect 3.5.0+
  openssl list -kem-algorithms | grep -i mlkem
  openssl list -signature-algorithms | grep -i mldsa
  ```
- Para OpenSSL 3.0–3.4, el **oqs-provider** de Open Quantum Safe más **liboqs**:
  ```bash
  git clone https://github.com/open-quantum-safe/liboqs && \
    cmake -S liboqs -B liboqs/build && cmake --build liboqs/build && \
    sudo cmake --install liboqs/build
  git clone https://github.com/open-quantum-safe/oqs-provider && \
    cmake -S oqs-provider -B oqs-provider/_build && \
    cmake --build oqs-provider/_build && \
    sudo cmake --install oqs-provider/_build
  ```
- Python 3.8+ para el asistente de inventario:
  ```bash
  python3 -m pip install cryptography
  ```
- (Opcional) Un generador de CBOM: CycloneDX `cdxgen` o `cbomkit-theia` para descubrimiento criptográfico en contenedores y directorios.

## Objetivos

- Generar un inventario criptográfico (CBOM) de algoritmos, tamaños de clave, certificados y protocolos en uso.
- Clasificar los activos por vulnerabilidad cuántica y exposición HNDL y priorizar la migración.
- Configurar y verificar el intercambio de claves híbrido `X25519MLKEM768` en un endpoint TLS.
- Generar claves ML-KEM y ML-DSA y un certificado PQC/híbrido, y verificar firmas.
- Establecer una línea base de agilidad criptográfica y un plan de renovación/rotación de claves.

## Mapeo a MITRE ATT&CK

| ID | Nombre oficial de la técnica | Relevancia |
|----|------------------------|-----------|
| T1573 | Encrypted Channel | La migración protege los canales cifrados (TLS/VPN/SSH) que resguardan los datos en tránsito; su inventario también sustenta la detección de C2 cifrado controlado por adversarios. |
| T1573.002 | Encrypted Channel: Asymmetric Cryptography | Intercambio de claves RSA/ECDH: exactamente las primitivas asimétricas rotas por una CRQC y reemplazadas por híbridos ML-KEM. |
| T1573.001 | Encrypted Channel: Symmetric Cryptography | AES y otros cifrados simétricos; debilitados por Grover, mitigados con claves de 256 bits en lugar de reemplazo. |

## Flujo de trabajo

### 1. Confirmar la disponibilidad de algoritmos PQC

```bash
openssl version
# List quantum-safe KEMs and signatures available in this OpenSSL build
openssl list -kem-algorithms | grep -Ei 'mlkem|kyber'
openssl list -signature-algorithms | grep -Ei 'mldsa|dilithium|slhdsa|sphincs'
openssl list -tls-groups 2>/dev/null | grep -Ei 'mlkem'
```

Si usas `oqs-provider` en OpenSSL 3.0–3.4, actívalo en `openssl.cnf`:

```ini
[provider_sect]
default = default_sect
oqsprovider = oqsprovider_sect
[default_sect]
activate = 1
[oqsprovider_sect]
activate = 1
```

### 2. Construir un inventario criptográfico (CBOM)

Genera un CBOM CycloneDX desde un repositorio de código o contenedor con `cbomkit-theia` / `cdxgen`:

```bash
# Directory / container image crypto discovery
cbomkit-theia dir ./myapp --output cbom.json
# or with cdxgen (Java keystores, certs, source-level algorithms)
cdxgen -t java --include-crypto -o cbom.json ./myapp
```

Enumera algoritmos TLS y esquemas de firma en endpoints activos y verifica la fortaleza de clave pública de cualquier certificado:

```bash
openssl x509 -in server.crt -noout -text | grep -E 'Signature Algorithm|Public Key'
```

### 3. Clasificar y priorizar por exposición HNDL

Para cada activo inventariado registra: algoritmo, tamaño de clave, dónde vive la clave, sensibilidad de los datos y **vida útil de los datos**. Prioriza la migración donde `data_lifetime_years + migration_time > years_until_CRQC` (desigualdad de Mosca). Los datos confidenciales de larga vida en redes públicas ocupan la mayor prioridad; el tráfico interno efímero tiene menor prioridad. Las raíces de confianza con firma basada en hash (firma de firmware) también son de alta prioridad.

### 4. Generar material de claves ML-KEM y ML-DSA

```bash
# ML-KEM-768 (key establishment) keypair
openssl genpkey -algorithm ML-KEM-768 -out mlkem768.key
# OpenSSL 3.0-3.4 + oqs-provider uses lowercase 'mlkem768'
# openssl genpkey -algorithm mlkem768 -out mlkem768.key

# ML-DSA-65 (signature) keypair
openssl genpkey -algorithm ML-DSA-65 -out mldsa65.key
openssl pkey -in mldsa65.key -pubout -out mldsa65.pub
```

### 5. Emitir un certificado PQC (ML-DSA)

```bash
# Self-signed ML-DSA-65 certificate for testing
openssl req -new -x509 -key mldsa65.key -out mldsa65.crt -days 365 \
  -subj "/CN=pqc-test.example.com"
openssl x509 -in mldsa65.crt -noout -text | grep -A1 'Signature Algorithm'
```

### 6. Firmar y verificar con ML-DSA

```bash
echo "firmware-image-v2.bin" > artifact.txt
openssl dgst -sign mldsa65.key -out artifact.sig artifact.txt
openssl dgst -verify mldsa65.pub -signature artifact.sig artifact.txt
# -> "Verified OK"
```

### 7. Desplegar y probar el intercambio de claves TLS híbrido

Ejecuta un servidor TLS 1.3 y fuerza el grupo híbrido `X25519MLKEM768` (X25519 clásico + ML-KEM-768):

```bash
# Server (use a classical or ML-DSA cert/key)
openssl s_server -accept 4433 -www -tls1_3 \
  -cert mldsa65.crt -key mldsa65.key -groups X25519MLKEM768

# Client — negotiate the hybrid group and confirm it was used
openssl s_client -connect localhost:4433 -tls1_3 -groups X25519MLKEM768 \
  </dev/null 2>/dev/null | grep -E 'Negotiated|Server Temp Key|Cipher'
```

Para endpoints externos, confirma el soporte contra un servidor público de pruebas PQC:

```bash
openssl s_client -groups X25519MLKEM768 -tls1_3 -connect pq.cloudflareresearch.com:443 </dev/null
```

### 8. Habilitar PQC híbrido en terminadores TLS de producción

Configura el servidor web o balanceador de carga para ofrecer el grupo híbrido manteniendo el respaldo clásico para clientes antiguos. NGINX con OpenSSL 3.5+:

```nginx
server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;   # hybrid first, classical fallback
    ssl_certificate     /etc/nginx/certs/server.crt;
    ssl_certificate_key /etc/nginx/certs/server.key;
}
```

Recarga y verifica con el comando `s_client` del paso 7 contra el host activo.

### 9. Establecer agilidad criptográfica y un plan de rotación

Centraliza la selección de algoritmos (configuración, no código), registra el vencimiento de claves y certificados y programa la renovación. Reejecuta el inventario (paso 2) periódicamente para confirmar que no queden algoritmos vulnerables únicamente a computación cuántica en los activos prioritarios.

## Herramientas y recursos

| Herramienta / Recurso | Propósito | Enlace |
|-----------------|---------|------|
| FIPS 203 (ML-KEM) | Estándar KEM | https://csrc.nist.gov/pubs/fips/203/final |
| FIPS 204 (ML-DSA) | Estándar de firma | https://csrc.nist.gov/pubs/fips/204/final |
| FIPS 205 (SLH-DSA) | Estándar de firma basada en hash | https://csrc.nist.gov/pubs/fips/205/final |
| NIST SP 1800-38 | Guía de migración / descubrimiento criptográfico | https://www.nccoe.nist.gov/crypto-agility-considerations-migrating-post-quantum-cryptographic-algorithms |
| OpenSSL 3.5 | ML-KEM/ML-DSA/SLH-DSA nativos + grupos híbridos | https://www.openssl.org |
| oqs-provider / liboqs | PQC para OpenSSL 3.0–3.4 | https://github.com/open-quantum-safe/oqs-provider |
| CycloneDX CBOM | Especificación Cryptography Bill of Materials | https://cyclonedx.org/capabilities/cbom/ |
| CBOMkit / cbomkit-theia | Descubrimiento criptográfico y generación de CBOM | https://github.com/cbomkit/cbomkit-theia |

## Referencia de algoritmos

| Clásico (vulnerable/debilitado) | Reemplazo resistente a cuántica | Estándar | Uso |
|-----------------------------|--------------------------|----------|-----|
| Intercambio de claves RSA / ECDH / DH | ML-KEM-512/768/1024 (híbrido: X25519MLKEM768) | FIPS 203 | Establecimiento de claves |
| Firmas RSA / ECDSA / EdDSA | ML-DSA-44/65/87 | FIPS 204 | Firmas generales |
| (firma de respaldo) | SLH-DSA (SPHINCS+) | FIPS 205 | Firma conservadora / de firmware |
| AES-128 | AES-256 | FIPS 197 | Simétrico (reforzado frente a Grover) |
| SHA-256 | SHA-384/512, SHA-3 | FIPS 180-4/202 | Hashing |

## Criterios de validación

- [ ] OpenSSL 3.5+ (o 3.x + `oqs-provider`) confirmado exponiendo ML-KEM y ML-DSA.
- [ ] Inventario criptográfico / CBOM producido cubriendo algoritmos, claves, certificados y protocolos.
- [ ] Activos clasificados y priorizados por exposición HNDL (desigualdad de Mosca aplicada).
- [ ] Pares de claves ML-KEM-768 y ML-DSA-65 generados correctamente.
- [ ] Certificado PQC (ML-DSA) emitido y su algoritmo de firma verificado.
- [ ] Ciclo de firma y verificación con ML-DSA devuelve "Verified OK".
- [ ] Intercambio de claves híbrido `X25519MLKEM768` negociado y confirmado en un endpoint de prueba.
- [ ] El terminador TLS de producción ofrece el grupo híbrido con respaldo clásico.
- [ ] Plan de agilidad criptográfica/rotación documentado y reejecución del inventario programada.
