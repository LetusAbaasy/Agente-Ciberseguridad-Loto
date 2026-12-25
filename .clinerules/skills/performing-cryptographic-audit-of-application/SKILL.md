---
name: performing-cryptographic-audit-of-application
description: Una auditoría criptográfica revisa sistemáticamente el uso que hace una aplicación de primitivas
  criptográficas, protocolos y gestión de claves para identificar vulnerabilidades
  como algoritmos débiles, modos inseguros y claves codificadas de forma fija.
domain: cybersecurity
subdomain: cryptography
tags:
- cryptography
- audit
- security-review
- compliance
- vulnerability-assessment
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1600
- T1573
- T1553
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  - positioning
  techniques:
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: positioning
    source: attack
  - id: T1555
    name: Credentials from Password Stores
    tactic: reconnaissance
    source: attack
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
---
# Auditoría criptográfica de una aplicación

## Descripción general

Una auditoría criptográfica revisa sistemáticamente el uso que hace una aplicación de primitivas criptográficas, protocolos y gestión de claves para identificar vulnerabilidades como algoritmos débiles, modos inseguros, claves codificadas de forma fija, entropía insuficiente y configuraciones incorrectas de protocolos. Esta habilidad abarca la creación de una herramienta automatizada de auditoría criptográfica que analiza archivos de Python y de configuración en busca de debilidades criptográficas comunes.


## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que impliquen auditar criptográficamente una aplicación
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar actividades programadas de pruebas o auditoría de seguridad
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Detectar el uso de algoritmos obsoletos (MD5, SHA-1, DES, RC4)
- Identificar modos de cifrado inseguros (ECB) y esquemas de relleno
- Encontrar claves, contraseñas y secretos codificados de forma fija en el código fuente
- Verificar la solidez de la configuración TLS/SSL
- Comprobar los parámetros de las funciones de derivación de claves
- Validar el uso del generador de números aleatorios
- Producir un informe de auditoría estructurado con hallazgos y medidas de corrección

## Conceptos clave

### Categorías de debilidades criptográficas

| Categoría | Ejemplos | Nivel de riesgo |
|----------|----------|------------|
| Hashing débil | MD5, SHA-1 para integridad o firmas | Alto |
| Cifrado inseguro | DES, 3DES, RC4, Blowfish | Alto |
| Modo de cifrado incorrecto | Modo ECB para cualquier cifrador de bloques | Alto |
| Tamaño de clave insuficiente | RSA < 2048, AES-128 para uso a largo plazo | Medio |
| Secretos codificados de forma fija | Claves o contraseñas en el código fuente | Crítico |
| KDF débil | PBKDF2 con pocas iteraciones, MD5 simple | Alto |
| Entropía deficiente | Semillas basadas en el tiempo, IV predecibles | Alto |
| Protocolos obsoletos | SSLv3, TLS 1.0, TLS 1.1 | Alto |

## Consideraciones de seguridad

- Revise tanto el código de la aplicación como los archivos de configuración
- Compruebe las dependencias de terceros en busca de vulnerabilidades criptográficas conocidas
- Verifique los certificados y las configuraciones TLS en los servidores desplegados
- Asegúrese de que los secretos se carguen desde variables de entorno o almacenes seguros
- Revise las prácticas de almacenamiento y rotación de claves

## Criterios de validación

- [ ] El escáner detecta todas las debilidades de prueba inyectadas
- [ ] Se señalan los usos de MD5/SHA-1 con fines de seguridad
- [ ] Se señala el uso del modo ECB
- [ ] Se detectan las claves y contraseñas codificadas de forma fija
- [ ] Se identifican los parámetros débiles de KDF
- [ ] El informe incluye la gravedad, la ubicación y las medidas de corrección
- [ ] La tasa de falsos positivos es inferior al 10 %
