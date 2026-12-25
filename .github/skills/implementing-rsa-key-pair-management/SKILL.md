---
name: implementando-gestion-de-pares-de-claves-rsa
description: Genera, almacena, rota y gestiona pares de claves RSA siguiendo las directrices
  de NIST SP 800-57, cubriendo formatos de serialización (PEM, DER, PKCS#8), protección con frase de paso
  y validación de fortaleza de claves. Úsalo al crear o rotar claves RSA para firmas, intercambio de claves
  o cifrado, o al auditar claves existentes para verificar su almacenamiento adecuado y fortaleza conforme a NIST.
domain: cybersecurity
subdomain: cryptography
tags:
- cryptography
- rsa
- key-management
- pki
- asymmetric-encryption
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
- T1486
---

# Implementación de gestión de pares de claves RSA

## Descripción general

RSA (Rivest-Shamir-Adleman) es el algoritmo criptográfico asimétrico más ampliamente desplegado, utilizado para firmas digitales, intercambio de claves y cifrado. Esta habilidad cubre la generación, el almacenamiento, la rotación y la gestión de pares de claves RSA siguiendo las directrices de gestión de claves NIST SP 800-57, incluyendo formatos de serialización (PEM, DER, PKCS#8), protección con frase de paso y validación de fortaleza criptográfica.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de gestión de pares de claves RSA en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Generar pares de claves RSA con tamaños de clave apropiados (2048, 3072 y 4096 bits)
- Serializar claves en formatos PEM y DER con PKCS#8
- Proteger claves privadas mediante cifrado robusto con frase de paso
- Implementar rotación de claves con control de versiones
- Extraer componentes y huellas digitales (fingerprints) de claves públicas
- Validar la fortaleza de las claves y detectar claves débiles
- Firmar y verificar datos mediante RSA-PSS

## Conceptos clave

### Tamaños de clave RSA y nivel de seguridad

| Tamaño de clave (bits) | Fortaleza de seguridad (bits) | Recomendado hasta |
|-----------------|-------------------------|-------------------|
| 2048            | 112                     | 2030              |
| 3072            | 128                     | Más allá de 2030  |
| 4096            | ~140                    | Más allá de 2030  |

### Esquemas de relleno (padding) RSA

| Esquema | Caso de uso | Estándar |
|--------|----------|----------|
| OAEP   | Cifrado | PKCS#1 v2.2 (RFC 8017) |
| PSS    | Firmas | PKCS#1 v2.2 (RFC 8017) |
| PKCS#1 v1.5 | Solo heredado | Obsoleto para sistemas nuevos |

### Formatos de almacenamiento de claves

- **PEM**: Codificado en Base64 con encabezados, legible por humanos
- **DER**: Codificación binaria ASN.1, compacta
- **PKCS#8**: Estándar para encapsulación de claves privadas
- **PKCS#12/PFX**: Clave + certificado empaquetados, protegido con contraseña

## Consideraciones de seguridad

- Mínimo claves de 3072 bits para nuevos despliegues (recomendación de NIST)
- Protege siempre las claves privadas con cifrado de frase de paso AES-256-CBC
- Usa RSA-PSS para firmas (no PKCS#1 v1.5)
- Usa RSA-OAEP para cifrado (no PKCS#1 v1.5)
- Almacena las claves privadas con permisos de archivo restrictivos (`0600`)
- Implementa rotación de claves al menos una vez al año

## Criterios de validación

- [ ] La generación produce un par de claves RSA válido
- [ ] La clave pública puede extraerse a partir de la clave privada
- [ ] La clave privada está protegida con frase de paso
- [ ] La verificación de firma RSA-PSS es exitosa
- [ ] La verificación de una firma alterada falla
- [ ] La huella digital de la clave se calcula correctamente
- [ ] La rotación de claves mantiene acceso a la clave anterior para verificación