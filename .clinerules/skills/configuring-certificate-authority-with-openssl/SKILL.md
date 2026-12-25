---
name: configurando-autoridad-de-certificados-con-openssl
description: Construye una jerarquía de PKI de dos niveles (CA Raíz offline más CA Intermedia) usando OpenSSL y la biblioteca Python cryptography, cubriendo extensiones de certificados, puntos de distribución de CRL, configuración del responder OCSP y gestión de políticas de certificados. Utiliza cuando se implementa una CA interna, se emiten o revocan certificados X.509, o se diseña jerarquías de confianza PKI para casos de uso TLS, firma de código o autenticación de clientes.
domain: ciberseguridad
subdomain: criptografía
tags:
- criptografía
- pki
- autoridad-de-certificados
- openssl
- x509
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1649
- T1553.004
- T1557
- T1587.003
---
# Configurando Autoridad de Certificados con OpenSSL

## Visión general

Una Autoridad de Certificados (CA) es el punto de confianza en una jerarquía PKI, responsable de emitir, firmar y revocar certificados digitales. Esta habilidad cubre la construcción de una jerarquía CA de dos niveles (CA Raíz + CA Intermedia) usando OpenSSL y la biblioteca Python cryptography, incluyendo distribución de listas de revocación, configuración del responder OCSP y gestión de políticas de certificados.

## Cuándo Usar

- Cuando se implementa o configura la capacidad de autoridad de certificados con openssl en tu entorno
- Cuando se establecen controles de seguridad alineados a requisitos de cumplimiento
- Cuando se construye o mejora la arquitectura de seguridad para este dominio
- Cuando se realizan evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos

- Crear una CA Raíz con certificado autofirmado
- Crear una CA Intermedia firmada por la CA Raíz
- Emitir certificados de servidor y cliente desde la CA Intermedia
- Configurar Listas de Revocación de Certificados (CRL)
- Implementar políticas y restricciones de certificados
- Construir una jerarquía completa PKI de forma programática

## Conceptos Clave

### Jerarquía CA

```
Root CA (offline, air-gapped)
  |
  +-- Intermediate CA (online, operational)
        |
        +-- Server Certificates
        +-- Client Certificates
        +-- Code Signing Certificates
```

### Extensiones de Certificado

| Extensión | Propósito | Crítico |
|-----------|----------|---------|
| basicConstraints | CA:TRUE/FALSE, pathLenConstraint | Sí |
| keyUsage | keyCertSign, cRLSign, digitalSignature | Sí |
| extendedKeyUsage | serverAuth, clientAuth, codeSigning | No |
| subjectKeyIdentifier | Hash de la clave pública | No |
| authorityKeyIdentifier | Identificador de la clave del emisor | No |
| crlDistributionPoints | URL a la CRL | No |
| authorityInfoAccess | URL del responder OCSP | No |