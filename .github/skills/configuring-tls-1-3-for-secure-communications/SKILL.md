---
name: configurando-tls-1-3-para-comunicaciones-seguras
description: Configura TLS 1.3 (RFC 8446) en servidores, cubriendo selección de conjunto de cifrado y grupo de intercambio de claves, y valida la configuración resultante con openssl s_client y testssl.sh. Utiliza cuando se implementa o endurece TLS 1.3 para comunicaciones seguras, o al probar un servidor por configuraciones comunes de TLS malas y vulnerabilidades.
domain: ciberseguridad
subdomain: criptografía
tags:
- criptografía
- tls
- ssl
- seguridad-de-transporte
- seguridad-redes
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1557
- T1040
- T1573.002
- T1539
- T1556.004
---
# Configuración de TLS 1.3 para Comunicaciones Seguras

## Visión general

TLS 1.3 (RFC 8446) es la última versión del protocolo Transport Layer Security, que ofrece mejoras significativas respecto a TLS 1.2 en seguridad y rendimiento. Reduce el tiempo de handshake a 1-RTT (y 0-RTT para sesiones reanudadas), elimina conjuntos de cifrado obsoletos y exige perfect forward secrecy. Esta habilidad cubre la configuración de TLS 1.3 en servidores, validación de configuraciones y pruebas contra configuraciones comunes malas y vulnerabilidades.

## Cuándo Usar

- Cuando se implementa o configura TLS 1.3 para comunicaciones seguras en tu entorno
- Cuando se establecen controles de seguridad alineados con requisitos de cumplimiento
- Cuando se construye o mejora la arquitectura de seguridad en este dominio
- Cuando se realizan evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Familiaridad con conceptos de criptografía y herramientas
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos

- Configurar TLS 1.3 en servidores web nginx y Apache
- Implementar TLS 1.3 en aplicaciones Python usando el módulo ssl
- Validar configuraciones TLS con openssl y testssl.sh
- Comprender conjuntos de cifrado y mecanismos de intercambio de claves de TLS 1.3
- Configurar datos tempranos 0-RTT con protecciones adecuadas
- Deshabilitar versiones antiguas de TLS (1.0, 1.1) y conjuntos de cifrado débiles

## Conceptos Clave

### Conjuntos de Cifrado de TLS 1.3

| Conjunto de Cifrado | Intercambio de Claves | Autenticación | Encriptación | Hash |
|---------------------|-----------------------|---------------|--------------|------|
| TLS_AES_256_GCM_SHA384 | ECDHE/DHE | Certificado | AES-256-GCM | SHA-384 |
| TLS_AES_128_GCM_SHA256 | ECDHE/DHE | Certificado | AES-128-GCM | SHA-256 |
| TLS_CHACHA20_POLY1305_SHA256 | ECDHE/DHE | Certificado | ChaCha20-Poly1305 | SHA-256 |

### Mejoras de TLS 1.3 respecto a 1.2

- **Handshake en 1-RTT**: El handshake completo se completa en una sola travesía (vs 2 en TLS 1.2)
- **Resumen 0-RTT**: Conexiones reanudadas pueden enviar datos inmediatamente
- **Sin intercambio de claves RSA**: Solo Diffie-Hellman efímero (PFS obligatorio)
- **Conjuntos de cifrado simplificados**: Eliminados CBC, RC4, 3DES, RSA estático, SHA-1
- **Handshake encriptado**: El certificado del servidor se encripta después de ServerHello

### Grupos de Intercambio de Claves

- **x25519**: Curve25519 ECDH (preferido, rápido)
- **secp256r1**: NIST P-256 ECDH (ampliamente soportado)
- **secp384r1**: NIST P-384 ECDH (margen de seguridad mayor)
- **x448**: Curve448 ECDH (mayor seguridad)

## Flujo de Trabajo

1. Verificar versión de OpenSSL que soporte TLS 1.3 (1.1.1+)
2. Generar u obtener certificado y clave privada TLS
3. Configurar servidor para usar conjuntos de cifrado TLS 1.3
4. Deshabilitar TLS 1.0 y 1.1 (opcionalmente mantener 1.2 para compatibilidad)
5. Establecer grupos preferidos de intercambio de claves
6. Habilitar OCSP stapling para validación del certificado
7. Probar configuración con openssl s_client y testssl.sh
8. Configurar encabezado HSTS para HTTP Strict Transport Security

## Consideraciones de Seguridad

- Los datos 0-RTT son vulnerables a ataques de replay; limitarlos a solicitudes idempotentes
- Siempre incluir fallback TLS 1.2 si se requiere compatibilidad con clientes antiguos
- Usar certificados ECDSA para mejor rendimiento (vs RSA)
- Habilitar OCSP stapling para mejorar validación del certificado cliente
- Establecer encabezado HSTS con max-age largo e includeSubDomains
- Monitorear registros de Certificate Transparency

## Criterios de Validación

- [ ] El handshake TLS 1.3 se completa exitosamente
- [ ] Solo se ofrecen conjuntos de cifrado aprobados
- [ ] Se enmascara perfect forward secrecy
- [ ] TLS 1.0 y 1.1 son rechazados
- [ ] OCSP stapling es funcional
- [ ] La cadena de certificados es válida y completa
- [ ] testssl.sh reporta sin vulnerabilidades