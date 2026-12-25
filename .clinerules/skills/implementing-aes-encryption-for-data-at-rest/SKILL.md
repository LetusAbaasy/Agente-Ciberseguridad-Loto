---
name: implementing-aes-encryption-for-data-at-rest
description: Guía la implementación del cifrado AES-256 en modo GCM (FIPS 197) para archivos y almacenes de datos en reposo, cubriendo derivación de claves, gestión de IV/nonce y cifrado autenticado. Úsalo al desplegar o configurar cifrado para datos en reposo, establecer controles para cumplir requisitos normativos o revisar una implementación durante una evaluación de seguridad.
domain: cybersecurity
subdomain: cryptography
tags:
- cryptography
- encryption
- aes
- data-at-rest
- symmetric-encryption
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
# Implementación de Cifrado AES para Datos en Reposo

## Descripción General

AES (Advanced Encryption Standard) es un cifrado simétrico por bloques estandarizado por NIST (FIPS 197) que se utiliza para proteger datos clasificados y sensibles. Esta habilidad cubre la implementación del cifrado AES-256 en modo GCM para cifrar archivos y almacenes de datos en reposo, incluyendo la derivación adecuada de claves, gestión de IV/nonce y cifrado autenticado.


## Cuándo Usar

- Al desplegar o configurar capacidades de cifrado AES para datos en reposo en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Prerrequisitos

- Familiaridad con conceptos y herramientas de criptografía
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Implementar cifrado y descifrado AES-256-GCM para archivos
- Derivar claves de cifrado a partir de contraseñas usando PBKDF2 y Argon2
- Gestionar vectores de inicialización (IV) y nonces de forma segura
- Cifrar y descifrar árboles de directorios completos
- Implementar cifrado autenticado para detectar manipulaciones
- Manejar archivos grandes con cifrado en streaming

## Conceptos Clave

### Modos de Operación de AES

| Modo | Autenticación | Paralelizable | Caso de Uso |
|------|---------------|---------------|-------------|
| GCM  | Sí (AEAD)     | Sí            | Datos de red, cifrado de archivos |
| CBC  | No            | Solo descifrado | Sistemas heredados, cifrado de disco |
| CTR  | No            | Sí            | Cifrado en streaming |
| CCM  | Sí (AEAD)     | No            | IoT, entornos con recursos limitados |

### Derivación de Claves

Nunca uses contraseñas sin procesar como claves de cifrado. Deriva siempre las claves usando:
- **PBKDF2**: Aprobado por NIST, ampliamente soportado (mínimo 600.000 iteraciones desde 2024)
- **Argon2id**: Ganador de la competencia Password Hashing Competition, intensivo en memoria
- **scrypt**: Intensivo en memoria, buena alternativa a Argon2

### Gestión de Nonce/IV

- GCM requiere un nonce de 96 bits (12 bytes) que NUNCA debe reutilizarse con la misma clave
- Genera los nonces usando `os.urandom()` (CSPRNG)
- Almacena el nonce junto al texto cifrado (no es secreto)

## Flujo de Trabajo

1. Instala la biblioteca `cryptography`: `pip install cryptography`
2. Genera o deriva una clave de cifrado
3. Crea un nonce aleatorio para cada operación de cifrado
4. Cifra los datos usando AES-256-GCM con la clave y el nonce
5. Almacena juntos nonce + texto cifrado + etiqueta de autenticación
6. Para descifrar, extrae el nonce, verifica la etiqueta y descifra

## Formato de Archivo Cifrado

```
[salt: 16 bytes][nonce: 12 bytes][ciphertext: variable][tag: 16 bytes]
```

## Consideraciones de Seguridad

- Usa siempre cifrado autenticado (GCM, CCM) para prevenir manipulaciones
- Nunca reutilices un nonce con la misma clave (es catastrófico en GCM)
- Usa claves de al menos 256 bits para protección de datos a largo plazo
- Elimina de forma segura las claves de la memoria tras su uso cuando sea posible
- Rota las claves de cifrado periódicamente según la política organizacional
- Para cifrado a nivel de disco, considera el modo XTS (AES-XTS)

## Criterios de Validación

- [ ] El cifrado AES-256-GCM produce texto cifrado válido
- [ ] El descifrado recupera el texto plano original de forma exacta
- [ ] La etiqueta de autenticación detecta cualquier modificación del texto cifrado
- [ ] La derivación de claves utiliza iteraciones/parámetros suficientes
- [ ] Los nonces nunca se reutilizan con la misma clave
- [ ] Los archivos grandes (>1GB) pueden procesarse mediante streaming
- [ ] El formato de archivo cifrado incluye todos los metadatos necesarios
