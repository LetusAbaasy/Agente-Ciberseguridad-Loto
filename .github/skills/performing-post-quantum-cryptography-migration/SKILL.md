---
name: migracion-a-criptografia-post-cuantica
description: 'Evalúa la preparación organizacional para la migración a criptografía post-cuántica conforme a los estándares NIST FIPS 203/204/205. Realiza escaneo de inventario criptográfico para identificar algoritmos vulnerables a la computación cuántica (RSA, ECDH, ECDSA), evalúa configuraciones TLS híbridas con X25519MLKEM768 y valida la preparación de CRYSTALS-Kyber (ML-KEM) y CRYSTALS-Dilithium (ML-DSA). Implementa evaluación de criptoagilidad utilizando oqs-provider para OpenSSL. Úsese al planificar o ejecutar la transición desde algoritmos criptográficos clásicos a post-cuánticos en toda la infraestructura empresarial.

  '
domain: cybersecurity
subdomain: cryptography
tags:
- post-cuantica
- PQC
- CRYSTALS-Kyber
- ML-KEM
- ML-DSA
- FIPS-203
- FIPS-204
- TLS-hibrido
- criptoagilidad
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
- T1040
---

# Migración a Criptografía Post-Cuántica

## Cuándo Usar

- Al evaluar la preparación organizacional para la transición a la criptografía post-cuántica del NIST
- Al construir un inventario criptográfico para identificar algoritmos vulnerables a ataques cuánticos en la infraestructura
- Al evaluar configuraciones TLS 1.3 híbridas utilizando intercambio de claves `X25519MLKEM768`
- Al probar el soporte de los algoritmos CRYSTALS-Kyber (ML-KEM) y CRYSTALS-Dilithium (ML-DSA)
- Al implementar criptoagilidad para soportar algoritmos tanto clásicos como post-cuánticos
- Al preparar hojas de ruta de migración alineadas con los plazos de obsolescencia de NIST IR 8547
- Al configurar `oqs-provider` con OpenSSL 3.x para soporte de algoritmos post-cuánticos

## Requisitos Previos

- Python 3.8+ con las librerías `cryptography`, `requests`, `pyOpenSSL`
- OpenSSL 3.0+ (se recomienda 3.5+ para soporte nativo de ML-KEM/ML-DSA)
- `oqs-provider` para OpenSSL (para pruebas TLS híbridas con versiones anteriores de OpenSSL)
- Acceso de red a los servidores objetivo para evaluación TLS
- Acceso administrativo para escaneo de infraestructura
- Familiaridad con PKI, TLS y protocolos criptográficos

## Conceptos Fundamentales

### Estándares de Criptografía Post-Cuántica de NIST

NIST publicó tres estándares PQC finalizados el 13 de agosto de 2024:

| Estándar | Algoritmo | Renombrado a | Propósito | Basado en |
|----------|-----------|--------------|-----------|-----------|
| FIPS 203 | CRYSTALS-Kyber | ML-KEM | Mecanismo de Encapsulación de Claves | Retículos modulares |
| FIPS 204 | CRYSTALS-Dilithium | ML-DSA | Firmas Digitales | Retículos modulares |
| FIPS 205 | SPHINCS+ | SLH-DSA | Firmas Digitales (respaldo) | Hash sin estado |

**ML-KEM (FIPS 203)** -- Estándar principal para intercambio de claves y cifrado. Reemplaza a RSA y ECDH en el establecimiento de claves. Tres niveles de seguridad: ML-KEM-512, ML-KEM-768, ML-KEM-1024.

**ML-DSA (FIPS 204)** -- Estándar principal para firmas digitales. Reemplaza a RSA y ECDSA para firmado. Tres niveles de seguridad: ML-DSA-44, ML-DSA-65, ML-DSA-87.

**SLH-DSA (FIPS 205)** -- Estándar de respaldo para firmas basado en hash. Previsto como alternativa si ML-DSA (basado en retículos) resulta vulnerable. Firmas más grandes pero supuestos de seguridad conservadores.

### Algoritmos Vulnerables a la Computación Cuántica

Estos algoritmos clásicos son vulnerables a ataques cuánticos mediante el algoritmo de Shor:

| Algoritmo | Uso | Amenaza Cuántica | Prioridad de Migración |
|-----------|-----|------------------|------------------------|
| RSA-2048/4096 | Intercambio de claves, firmas, cifrado | El algoritmo de Shor rompe la factorización | Crítica |
| ECDH (P-256, P-384) | Intercambio de claves TLS | El algoritmo de Shor rompe ECDLP | Crítica |
| ECDSA | Firma de código, certificados TLS | El algoritmo de Shor rompe ECDLP | Crítica |
| DSA | Firmas heredadas | El algoritmo de Shor rompe DLP | Crítica |
| DH (Diffie-Hellman) | Intercambio de claves | El algoritmo de Shor rompe DLP | Crítica |
| AES-128 | Cifrado simétrico | El algoritmo de Grover reduce a la mitad la fuerza | Media (actualizar a AES-256) |
| SHA-256 | Hashing | El algoritmo de Grover reduce a 128 bits | Baja (sigue siendo adecuado) |

### Cronograma de Migración del NIST (IR 8547)

- **2024**: Estándares publicados; debe comenzar la planificación de migración
- **2030**: Obsolescencia de algoritmos vulnerables cuánticamente para la mayoría de sistemas federales
- **2035**: Eliminación completa de algoritmos vulnerables cuánticamente en los estándares NIST
- **Ahora**: Los ataques de *"cosechar ahora, descifrar después"* hacen esencial una migración temprana para secretos de larga duración y datos que requieren confidencialidad a largo plazo

### Intercambio de Claves TLS Híbrido

Durante el período de transición, el intercambio de claves híbrido combina un algoritmo clásico con uno post-cuántico. Si cualquiera de los dos algoritmos es seguro, la conexión permanece protegida.

```
Hybrid Key Exchange: X25519MLKEM768
  = X25519 (classical ECDH) + ML-KEM-768 (post-quantum)

Client Hello:
  supported_groups: X25519MLKEM768, X25519, secp256r1
  key_share: X25519MLKEM768

Server Hello:
  selected_group: X25519MLKEM768
  key_share: X25519MLKEM768

Shared Secret = KDF(X25519_shared || MLKEM768_shared)
```

## Instrucciones

### Fase 1: Escaneo de Inventario Criptográfico

El primer paso en la migración PQC es descubrir todo uso de algoritmos criptográficos en la empresa. Esto incluye configuraciones TLS, certificados, bibliotecas de código, almacenes de claves y configuraciones de protocolos.

```python
# Scan TLS endpoints for quantum-vulnerable algorithms
python scripts/agent.py --action scan_tls \
    --targets targets.txt \
    --output tls_inventory.json
```

El escáner identifica:
- Versiones del protocolo TLS en uso
- Algoritmos de intercambio de claves (RSA, ECDH, DH -- todos vulnerables cuánticamente)
- Algoritmos de firma de certificados (RSA, ECDSA)
- Configuraciones de suites de cifrado
- Tamaños de clave y fechas de expiración de certificados

### Fase 2: Evaluación de Criptoagilidad

Evalúe la capacidad de la organización para intercambiar algoritmos criptográficos sin cambios importantes en la infraestructura:

```python
# Assess crypto-agility readiness
python scripts/agent.py --action assess_agility \
    --scan-results tls_inventory.json \
    --output agility_report.json
```

Áreas clave de evaluación:
1. **Flexibilidad de protocolos**: ¿Pueden actualizarse las configuraciones TLS sin tiempo de inactividad?
2. **Versiones de bibliotecas**: ¿Las bibliotecas criptográficas desplegadas soportan algoritmos PQC?
3. **Infraestructura de certificados**: ¿Puede la CA emitir certificados PQC?
4. **Gestión de claves**: ¿Puede el KMS manejar tamaños de clave PQC más grandes?
5. **Restricciones de hardware**: ¿Pueden los HSM soportar operaciones PQC?

### Fase 3: Pruebas de Preparación para TLS Híbrido

Pruebe si la infraestructura soporta intercambio de claves híbrido con `X25519MLKEM768`:

```python
# Test hybrid TLS support on target servers
python scripts/agent.py --action test_hybrid_tls \
    --target server.example.com:443 \
    --output hybrid_tls_report.json
```

**OpenSSL 3.5+ (soporte nativo ML-KEM):**
```bash
# Test with native PQC support
openssl s_client -connect server.example.com:443 \
    -groups X25519MLKEM768
```

**OpenSSL 3.0-3.4 con `oqs-provider`:**
```bash
# Configure oqs-provider
# /etc/ssl/openssl-oqs.cnf
[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
oqsprovider = oqsprovider_sect

[default_sect]
activate = 1

[oqsprovider_sect]
activate = 1
module = /usr/lib/oqs-provider/oqsprovider.so

# Test hybrid TLS
OPENSSL_CONF=/etc/ssl/openssl-oqs.cnf \
openssl s_client -connect server.example.com:443 \
    -groups x25519_mlkem768
```

**Configuración de Servidor Web para TLS Híbrido:**

Apache httpd:
```apache
SSLEngine on
SSLCertificateFile /etc/ssl/certs/server.crt
SSLCertificateKeyFile /etc/ssl/private/server.key
SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

NGINX:
```nginx
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers on;
```

### Fase 4: Validación de Encapsulación de Claves ML-KEM

Valide que la encapsulación de claves ML-KEM (CRYSTALS-Kyber) funcione correctamente en su entorno:

```python
# Test ML-KEM key encapsulation at all security levels
python scripts/agent.py --action test_mlkem \
    --output mlkem_validation.json
```

Comparación de parámetros ML-KEM:

| Parámetro | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|-----------|------------|------------|-------------|
| Nivel de Seguridad | NIST Nivel 1 | NIST Nivel 3 | NIST Nivel 5 |
| Tamaño de Clave Pública | 800 bytes | 1,184 bytes | 1,568 bytes |
| Tamaño de Texto Cifrado | 768 bytes | 1,088 bytes | 1,568 bytes |
| Secreto Compartido | 32 bytes | 32 bytes | 32 bytes |
| Comparable A | AES-128 | AES-192 | AES-256 |

### Fase 5: Validación de Firma Digital ML-DSA

Valide las operaciones de firma de ML-DSA (CRYSTALS-Dilithium):

```python
# Test ML-DSA digital signatures
python scripts/agent.py --action test_mldsa \
    --output mldsa_validation.json
```

Comparación de parámetros ML-DSA:

| Parámetro | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|-----------|-----------|-----------|-----------|
| Nivel de Seguridad | NIST Nivel 2 | NIST Nivel 3 | NIST Nivel 5 |
| Tamaño de Clave Pública | 1,312 bytes | 1,952 bytes | 2,592 bytes |
| Tamaño de Firma | 2,420 bytes | 3,293 bytes | 4,595 bytes |
| Tamaño de Clave Secreta | 2,560 bytes | 4,032 bytes | 4,896 bytes |

### Fase 6: Generación de Hoja de Ruta de Migración

Genere una hoja de ruta de migración priorizada según los resultados del inventario y la evaluación:

```python
# Generate complete migration roadmap
python scripts/agent.py --action roadmap \
    --scan-results tls_inventory.json \
    --agility-results agility_report.json \
    --output migration_roadmap.json
```

La hoja de ruta prioriza los sistemas según:
1. **Sensibilidad de los datos**: Los sistemas que manejan secretos de larga duración migran primero
2. **Nivel de exposición**: Servicios expuestos a Internet antes que internos
3. **Criptoagilidad**: Sistemas que pueden cambiar algoritmos fácilmente primero
4. **Requisitos de cumplimiento**: Sistemas federales/regulados según cronograma NIST IR 8547
5. **Cadenas de dependencias**: Bibliotecas y marcos de trabajo antes que aplicaciones

## Ejemplos

### Canalización Completa de Evaluación

```bash
# Step 1: Scan all TLS endpoints
python scripts/agent.py --action scan_tls --targets hosts.txt --output scan.json

# Step 2: Assess crypto-agility
python scripts/agent.py --action assess_agility --scan-results scan.json --output agility.json

# Step 3: Test hybrid TLS on critical servers
python scripts/agent.py --action test_hybrid_tls --target critical.example.com:443

# Step 4: Validate ML-KEM support
python scripts/agent.py --action test_mlkem --output mlkem.json

# Step 5: Validate ML-DSA support
python scripts/agent.py --action test_mldsa --output mldsa.json

# Step 6: Generate migration roadmap
python scripts/agent.py --action roadmap --scan-results scan.json --agility-results agility.json --output roadmap.json
```

### Evaluación Rápida de Servidor

```bash
# Single server PQC readiness check
python scripts/agent.py --action scan_tls --target server.example.com:443
```

## Lista de Verificación de Validación

- [ ] El inventario criptográfico cubre todos los endpoints TLS, certificados y almacenes de claves
- [ ] Todos los algoritmos vulnerables cuánticamente (RSA, ECDH, ECDSA, DH, DSA) están identificados
- [ ] La evaluación de criptoagilidad documenta versiones de bibliotecas y rutas de actualización
- [ ] TLS híbrido (`X25519MLKEM768`) probado en configuraciones de servidor representativas
- [ ] Encapsulación de claves ML-KEM validada al nivel de seguridad objetivo (768 recomendado)
- [ ] Verificación de firma ML-DSA validada para uso en cadena de certificados
- [ ] SLH-DSA (FIPS 205) evaluado como algoritmo de firma de respaldo
- [ ] Hoja de ruta de migración prioriza por sensibilidad de datos y cronograma de cumplimiento
- [ ] Versión de OpenSSL y compatibilidad con `oqs-provider` confirmadas
- [ ] Aumentos de tamaño de clave considerados en la planificación de capacidad de red y almacenamiento
- [ ] Compatibilidad de HSM/KMS con algoritmos PQC verificada
- [ ] Impacto en el rendimiento de algoritmos PQC medido bajo carga de producción
- [ ] Riesgo de *"cosechar ahora, descifrar después"* evaluado para canales de datos sensibles
- [ ] Preparación PQC de la Autoridad de Certificación confirmada para emisión de certificados

## Referencias

- NIST PQC Standards: https://csrc.nist.gov/projects/post-quantum-cryptography
- FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205 (SLH-DSA): https://csrc.nist.gov/pubs/fips/205/final
- NIST SP 1800-38 Migration Guide: https://www.nccoe.nist.gov/crypto-agility-considerations-migrating-post-quantum-cryptographic-algorithms
- NIST IR 8547 Transition Timeline: https://csrc.nist.gov/pubs/ir/8547/ipd
- Open Quantum Safe Project: https://openquantumsafe.org/
- oqs-provider for OpenSSL: https://github.com/open-quantum-safe/oqs-provider
- OQS TLS Integration: https://openquantumsafe.org/applications/tls.html
- CISA PQC Migration Strategy: https://www.cisa.gov/sites/default/files/2024-09/Strategy-for-Migrating-to-Automated-PQC-Discovery-and-Inventory-Tools.pdf
- IETF Hybrid Key Exchange Draft: https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/
- CycloneDX Crypto BOM: https://cyclonedx.org/use-cases/cryptographic-key/
