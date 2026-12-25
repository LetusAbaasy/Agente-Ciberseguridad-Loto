---
name: analizando-mecanismos-de-cifrado-del-ransomware
description: 'Analizar los algoritmos de cifrado, gestión de claves y rutinas de cifrado de archivos utilizados por familias de ransomware para evaluar la factibilidad de descifrado, identificar debilidades en su implementación y apoyar esfuerzos de recuperación. Cubre AES, RSA, ChaCha20 y esquemas híbridos de cifrado. Activa para solicitudes relacionadas con criptoanálisis de ransomware, análisis de cifrado, evaluación de recuperación de claves o factibilidad de descifrado de ransomware.

  '
domain: ciberseguridad
subdomain: analisis-de-malware
tags:
- malware
- ransomware
- cifrado
- criptoanálisis
- reverse-engineering
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1486
- T1573.001
- T1573.002
- T1027
mitre_f3:
  tactics:
  - monetización
  - posicionamiento
  techniques:
  - id: F1018
    nombre: Convertir en criptomoneda
    táctica: monetización
    fuente: f3
  - id: F1047
    nombre: Transferencia de fondos
    táctica: monetización
    fuente: f3
  - id: T1219
    nombre: Herramientas de acceso remoto
    táctica: posicionamiento
    fuente: attack
---
# Análisis de Mecanismos de Cifrado del Ransomware

## Cuándo usarlo

- Ha ocurrido una infección por ransomware y se requiere comprender el esquema de cifrado utilizado para la recuperación.
- Evaluando si es posible descifrar sin pagar el rescate (debilidades en implementación, decryptores conocidos).
- Reverse engineering del ransomware para identificar el algoritmo de cifrado, derivación y almacenamiento de claves.
- Desarrollo de una herramienta de descifrado cuando se ha identificado una debilidad en la implementación criptográfica del ransomware.
- Clasificación de una muestra de ransomware por su enfoque de cifrado para atribuirlo a una familia conocida.

**No usar** para operaciones de recuperación de datos en producción sin haber verificado previamente el método de descifrado en copias de archivos cifrados.

## Requisitos previos

- Ghidra o IDA Pro para reverse engineering del binario del ransomware.
- Python 3.8+ con la biblioteca `pycryptodome` para probar rutinas de cifrado/descifrado.
- Archivos cifrados y sus versiones originales correspondientes (parejas conocidas en claro).
- Acceso al binario del ransomware (desempaquetado si es aplicable).
- Familiaridad con algoritmos criptográficos simétricos (AES, ChaCha20) y asimétricos (RSA).
- Base de datos de NoMoreRansom.org para verificar decryptores gratuitos existentes.

## Flujo de trabajo

### Paso 1: Identificar el Algoritmo de Cifrado

Determinar qué algoritmo criptográfico utiliza el ransomware:

```python
# Check for Windows Crypto API usage in imports
import pefile

pe = pefile.PE("ransomware.exe")

crypto_apis = {
    "CryptAcquireContextA": "Windows CryptoAPI",
    "CryptAcquireContextW": "Windows CryptoAPI",
    "CryptGenKey": "Windows CryptoAPI key generation",
    "CryptEncrypt": "Windows CryptoAPI encryption",
    "CryptImportKey": "Windows CryptoAPI key import",
    "BCryptOpenAlgorithmProvider": "Windows CNG (modern crypto)",
    "BCryptEncrypt": "Windows CNG encryption",
    "BCryptGenerateKeyPair": "Windows CNG asymmetric key gen",
}

print("Crypto API Imports:")
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in entry.imports:
        if imp.name and imp.name.decode() in crypto_apis:
            print(f"  {entry.dll.decode()} -> {imp.name.decode()}: {crypto_apis[imp.name.decode()]}")
```

```
Common Ransomware Encryption Schemes:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
AES-256-CBC + RSA-2048:    Most common hybrid scheme (LockBit, REvil, Conti)
AES-256-CTR + RSA-4096:    Stream cipher mode variant (BlackCat/ALPHV)
ChaCha20 + RSA-4096:       Modern stream cipher (Hive, Royal)
Salsa20 + ECDH:            Curve25519 key exchange (Babuk)
AES-128-ECB:               Weak mode - potential decryption via known-plaintext
XOR-only:                  Trivial encryption - always recoverable
Custom algorithm:          Often contains implementation flaws
```

### Paso 2: Analizar la Generación y Gestión de Claves

Reverse engineer cómo se generan y almacenan las claves de cifrado:

```
Key Management Patterns in Ransomware:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
1. STRONG (no recovery possible without key):
   - Per-file AES key generated with CryptGenRandom
   - AES key encrypted with embedded RSA public key
   - Encrypted key appended to each file or stored separately
   - RSA private key held only by attacker's C2 server

2. WEAK (potential recovery):
   - AES key derived from predictable seed (timestamp, PID)
   - Same AES key used for all files (single key compromise = full recovery)
   - Key transmitted to C2 before encryption starts (PCAP may contain key)
   - XOR with short repeating key (brute-forceable)
   - PRNG seeded with GetTickCount or time() (limited keyspace)

3. FLAWED IMPLEMENTATION:
   - ECB mode (preserves plaintext patterns)
   - Initialization vector (IV) reuse across files
   - Key stored in plaintext in memory (recoverable from memory dump)
   - Partial encryption (only first N bytes encrypted)
```

### Paso 3: Examinar la Rutina de Cifrado de Archivos

Reverse engineer la lógica de procesamiento de archivos:

```c
// Typical ransomware file encryption flow (decompiled pseudo-code from Ghidra):

void encrypt_file(char *filepath) {
    // 1. Check file extension against target list
    if (!is_target_extension(filepath)) return;

    // 2. Generate per-file AES key (32 bytes for AES-256)
    BYTE aes_key[32];
    CryptGenRandom(hProv, 32, aes_key);

    // 3. Generate random IV (16 bytes)
    BYTE iv[16];
    CryptGenRandom(hProv, 16, iv);

    // 4. Read file contents
    HANDLE hFile = CreateFile(filepath, GENERIC_READ, ...);
    BYTE *plaintext = read_entire_file(hFile);

    // 5. Encrypt with AES-256-CBC
    aes_cbc_encrypt(plaintext, file_size, aes_key, iv);

    // 6. Encrypt AES key with RSA public key
    BYTE encrypted_key[256];  // RSA-2048 output
    rsa_encrypt(aes_key, 32, rsa_pubkey, encrypted_key);

    // 7. Write: encrypted_data + encrypted_key + IV to file
    write_file(filepath, encrypted_data, encrypted_key, iv);

    // 8. Rename file with ransomware extension
    rename_file(filepath, strcat(filepath, ".locked"));
}
```

### Paso 4: Comprobar Debilidades Criptográficas

Probar la implementación en busca de fallos explotables:

```python
from Crypto.Cipher import AES
import os
import struct

# Test 1: Check if same key is used for multiple files
# Compare encrypted versions of known files
def check_key_reuse(file1_enc, file2_enc):
    with open(file1_enc, "rb") as f:
        data1 = f.read()
    with open(file2_enc, "rb") as f:
        data2 = f.read()

    # Extract IVs (location depends on ransomware family)
    # If IVs are same and files share encrypted blocks -> same key
    iv1 = data1[-16:]  # Example: IV at end
    iv2 = data2[-16:]
    if iv1 == iv2:
        print("[!] Same IV detected - key reuse likely")

# Test 2: Check for predictable key derivation
# If key is derived from timestamp, iterate possible values
def brute_force_timestamp_key(encrypted_file, known_header, timestamp_range):
    with open(encrypted_file, "rb") as f:
        encrypted_data = f.read()

    for ts in timestamp_range:
        # Derive key the same way ransomware does
        import hashlib
        key = hashlib.sha256(str(ts).encode()).digest()
        iv = encrypted_data[-16:]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted = cipher.decrypt(encrypted_data[:16])

        if decrypted[:len(known_header)] == known_header:
            print(f"[!] Key found! Timestamp: {ts}")
            return key

    return None

# Test 3: Check for ECB mode (pattern preservation)
def check_ecb_mode(encrypted_file):
    with open(encrypted_file, "rb") as f:
        data = f.read()
    # ECB produces identical ciphertext for identical plaintext blocks
    blocks = [data[i:i+16] for i in range(0, len(data), 16)]
    unique = len(set(blocks))
    total = len(blocks)
    if unique < total * 0.95:
        print(f"[!] ECB mode likely: {total-unique} duplicate blocks out of {total}")
```

### Paso 5: Intentar Recuperación de Claves

Usar las debilidades identificadas para recuperar claves:

```python
# Recovery Method 1: Extract key from memory dump
# Volatility plugin to scan for AES key schedules
# vol3 -f memory.dmp windows.yarascan --yara-rule "aes_key_schedule"

# Recovery Method 2: Known-plaintext attack (weak algorithms)
def xor_key_recovery(encrypted_file, known_plaintext):
    """Recover XOR key from known plaintext-ciphertext pair"""
    with open(encrypted_file, "rb") as f:
        ciphertext = f.read()

    key = bytes(c ^ p for c, p in zip(ciphertext, known_plaintext))
    # Find repeating key length
    for key_len in range(1, 256):
        candidate = key[:key_len]
        if all(key[i] == candidate[i % key_len] for i in range(min(len(key), key_len * 4))):
            print(f"XOR key (length {key_len}): {candidate.hex()}")
            return candidate
    return None

# Recovery Method 3: Check NoMoreRansom for existing decryptors
# https://www.nomoreransom.org/en/decryption-tools.html
```

### Paso 6: Documentar el Análisis Criptográfico

Compilar hallazgos en un informe estructurado:

```
Analysis should document:
- Algorithm identified (AES, RSA, ChaCha20, custom)
- Key size and mode of operation (CBC, CTR, ECB, GCM)
- Key generation method (CSPRNG, predictable seed, static key)
- Key storage location (appended to file, registry, C2 transmission)
- File modification pattern (full encryption, partial, header-only)
- Targeted file extensions
- Ransom note format and payment infrastructure
- Decryption feasibility assessment (possible/impossible/partial)
- Recommended recovery approach
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Cifrado Híbrido** | Combinación de cifrado simétrico (AES) para cifrar rápidamente archivos con cifrado asimétrico (RSA) para envolver claves seguras; el enfoque estándar del ransomware |
| **Envoltura de Clave** | Cifrar la clave simétrica por archivo con la clave pública RSA del atacante, de modo que solo la clave privada del atacante pueda descifrarla |
| **Modo ECB** | Modo Electronic Codebook cifra cada bloque independientemente; preserva patrones en el texto claro, una debilidad crítica que permite recuperación parcial |
| **Ataque con Texto Claro Conocido** | Mediante un archivo original conocido y su versión cifrada, derivar la clave de cifrado; efectivo contra XOR y ciphers débiles de flujo |
| **Planilla de Clave** | Forma expandida de una clave AES en memoria; escaneable en dumps de memoria para recuperar claves antes de que sean borradas |
| **CSPRNG** | Generador Pseudo-Aleatorio Criptográficamente Seguro; el ransomware utiliza CryptGenRandom para generar claves impredecibles |
| **Cifrado Parcial** | Algunos ransomwares solo cifran los primeros N bytes o cada N-ésimo bloque para mayor velocidad; porciones no cifradas pueden ayudar en la recuperación |

## Herramientas y sistemas

- **Ghidra**: Conjunto de reverse engineering para analizar rutinas de cifrado del ransomware a nivel ensamblador.
- **PyCryptodome**: Biblioteca criptográfica de Python para implementar y probar rutinas de descifrado.
- **NoMoreRansom.org**: Repositorio de herramientas de descifrado gratuitas mantenido por Europol y proveedores de seguridad para familias de ransomware conocidas.
- **Volatility**: Marco forense de memoria informática para extraer claves de cifrado de dumps de RAM de sistemas infectados.
- **CryptoTester**: Herramienta para identificar algoritmos criptográficos basado en constantes y patrones de código.

## Escenarios comunes

### Escenario: Evaluación de la Factibilidad de Descifrado en un Incidente de Ransomware

**Contexto**: Una organización ha sido afectada por ransomware que cifra archivos de servidores. La dirección necesita saber si es posible descifrar sin pagar el rescate antes de tomar una decisión de recuperación.

**Enfoque**:
1. Identificar la familia del ransomware mediante nota de rescate, extensión de archivo y hash de muestra (verificar en ID Ransomware).
2. Comprobar NoMoreRansom.org para decryptores gratuitos existentes para esta familia.
3. Reverse engineer la rutina de cifrado en Ghidra para identificar el algoritmo y gestión de claves.
4. Probar por debilidades en implementación (reutilización de claves, semillas predecibles, modo ECB).
5. Comprobar si los PCAP del incidente capturaron la transmisión de clave a C2 (si la clave fue enviada antes del cifrado).
6. Escanear dumps de memoria de máquinas afectadas para encontrar planillas de claves AES en RAM.
7. Informar hallazgos: descifrado posible/imposible con justificación técnica específica.

**Errores comunes**:
- Probar métodos de descifrado solo en una copia de archivos cifrados (siempre trabaja en copias).
- Asumir que todos los archivos usan la misma clave sin verificarlo (algunos ransomwares usan claves por archivo).
- No revisar volúmenes de copias sombra (vssadmin) que el ransomware pudo haber fallado al borrar.
- Confundir el algoritmo de cifrado de archivos con el algoritmo de envoltura de clave en informes.

## Formato de salida

```
RANSOMWARE ENCRYPTION ANALYSIS
================================
Sample:           lockbit3.exe
Family:           LockBit 3.0 / LockBit Black
SHA-256:          abc123def456...

ENCRYPTION SCHEME
File Cipher:      AES-256-CTR (per-file unique key)
Key Wrapping:     RSA-2048 (public key embedded in binary)
Key Generation:   CryptGenRandom (CSPRNG - unpredictable)
IV Generation:    Random 16 bytes per file
File Structure:   [encrypted_data][rsa_encrypted_key(256B)][iv(16B)][magic(8B)]

TARGETED EXTENSIONS
Total:            412 extensions targeted
Categories:       Documents (.doc, .xls, .pdf), Databases (.sql, .mdb),
                  Archives (.zip, .7z), Source code (.py, .java, .cs)
Excluded:         .exe, .dll, .sys, .lnk (system files preserved)

IMPLEMENTATION ANALYSIS
Key Strength:     STRONG - per-file random keys, no reuse
Mode Security:    STRONG - CTR mode with unique nonces
Key Storage:      RSA-encrypted key appended to each file
Shadow Copies:    Deleted via vssadmin and WMI

DECRYPTION FEASIBILITY
Without Key:      NOT POSSIBLE
  - No implementation flaws identified
  - RSA-2048 key wrapping prevents brute force
  - CSPRNG prevents key prediction
  - No existing free decryptor available

RECOVERY OPTIONS
1. Restore from offline backups (recommended)
2. Check for volume shadow copies (low probability - ransomware deletes them)
3. Memory forensics if machine was not rebooted (key may persist in RAM)
4. Negotiate with attacker (last resort - no guarantee of decryption)
```