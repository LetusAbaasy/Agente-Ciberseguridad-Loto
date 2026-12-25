---
name: ingenieria-inversa-rutina-cifrado-ransomware
description: Realiza ingeniería inversa de rutinas de cifrado de ransomware para
  identificar algoritmos criptográficos, fallos en la generación de claves y posibles
  oportunidades de descifrado mediante análisis estático y dinámico.
domain: cybersecurity
subdomain: malware-analysis
tags:
- ransomware
- cifrado
- ingenieria-inversa
- criptoanalisis
- aes
- rsa
- descifrado
- analisis-malware
d3fend_techniques:
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
- Platform Hardening
- File Format Verification
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1027
- T1055
- T1140
- T1497
- T1486
mitre_f3:
  tactics:
  - monetization
  - positioning
  techniques:
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1047
    name: Transfer of funds
    tactic: monetization
    source: f3
  - id: T1219
    name: Remote Access Tools
    tactic: positioning
    source: attack
---
# Ingeniería inversa de la rutina de cifrado de ransomware

## Resumen

El ransomware moderno emplea cifrado híbrido que combina algoritmos simétricos (AES-256-CBC/CTR, ChaCha20, Salsa20) para cifrar archivos con algoritmos asimétricos (RSA-2048/4096, Curve25519) para proteger las claves. La rutina de cifrado normalmente genera una clave simétrica aleatoria por archivo, cifra el contenido del archivo y luego cifra la clave simétrica con la clave pública incrustada del atacante. La ingeniería inversa de estas rutinas identifica los algoritmos específicos, los métodos de derivación de claves, los vectores de inicialización, los patrones de selección de archivos y posibles fallos de implementación que permitirían descifrar sin pagar el rescate. Entre los ejemplos destacados se incluyen Rhysida (AES-256-CTR + RSA-4096), Qilin.B (AES-256-CTR con AES-NI o respaldo ChaCha20) y Medusa (AES-256 + RSA).


## Cuándo usar

- Al realizar pruebas de seguridad autorizadas que involucren ingeniería inversa de rutinas de cifrado de ransomware
- Al analizar muestras de malware o artefactos de ataque en un entorno controlado
- Al llevar a cabo ejercicios de *red team* o pruebas de penetración
- Al construir capacidades de detección basadas en la comprensión de técnicas ofensivas

## Prerrequisitos

- IDA Pro o Ghidra para desensamblado estático
- x64dbg/WinDbg para depuración dinámica
- Python 3.9+ con `pycryptodome`, `pefile`
- Comprensión de los algoritmos AES, RSA, ChaCha20 y Curve25519
- Conocimiento de las funciones de Windows CryptoAPI y CNG (BCrypt)
- Entorno *sandbox* para ejecución segura

## Conceptos fundamentales

### Modelo de cifrado híbrido

El ransomware genera una clave AES y un IV únicos para cada archivo. El contenido del archivo se cifra con esta clave simétrica. Luego, la clave simétrica se cifra con la clave pública RSA del atacante (incrustada en el binario u obtenida desde el C2). La clave cifrada se agrega al final o al inicio del archivo cifrado. Solo el atacante que posee la clave privada RSA puede descifrar las claves simétricas por archivo.

### Identificación de API criptográficas

El ransomware de Windows normalmente utiliza CryptoAPI (`CryptAcquireContext`, `CryptGenKey`, `CryptEncrypt`) o CNG (`BCryptGenerateSymmetricKey`, `BCryptEncrypt`). Algunos usan OpenSSL o implementaciones personalizadas. Identificar estas llamadas a la API aporta información inmediata sobre el algoritmo, el tamaño de la clave y el modo de operación.

### Fallos de implementación

Las oportunidades de descifrado surgen de: claves de cifrado codificadas de forma rígida, PRNG débil para la generación de claves (usando `GetTickCount` o `time()` como semilla), reutilización de IV entre archivos, uso del modo ECB, claves que permanecen en memoria tras el cifrado y condiciones de carrera donde las claves pueden capturarse durante el cifrado.

## Flujo de trabajo

### Paso 1: Identificar funciones criptográficas

```python
#!/usr/bin/env python3
"""Identify cryptographic functions in ransomware PE files."""
import pefile
import sys

CRYPTO_APIS = {
    # Windows CryptoAPI
    "CryptAcquireContextA": "CryptoAPI context acquisition",
    "CryptAcquireContextW": "CryptoAPI context acquisition",
    "CryptGenKey": "Key generation",
    "CryptDeriveKey": "Key derivation",
    "CryptEncrypt": "Encryption operation",
    "CryptDecrypt": "Decryption operation",
    "CryptImportKey": "Key import (public key?)",
    "CryptExportKey": "Key export",
    "CryptGenRandom": "Random number generation",
    "CryptCreateHash": "Hash creation",
    "CryptHashData": "Hashing operation",
    # Windows CNG (BCrypt)
    "BCryptOpenAlgorithmProvider": "CNG algorithm initialization",
    "BCryptGenerateSymmetricKey": "CNG symmetric key generation",
    "BCryptEncrypt": "CNG encryption",
    "BCryptDecrypt": "CNG decryption",
    "BCryptGenerateKeyPair": "CNG key pair generation",
    "BCryptImportKeyPair": "CNG key import",
    # OpenSSL
    "EVP_EncryptInit_ex": "OpenSSL encrypt init",
    "EVP_EncryptUpdate": "OpenSSL encrypt update",
    "EVP_EncryptFinal_ex": "OpenSSL encrypt final",
    "RSA_public_encrypt": "OpenSSL RSA encryption",
    "AES_set_encrypt_key": "OpenSSL AES key setup",
    # File operations
    "CreateFileW": "File open (target files)",
    "ReadFile": "File read (before encryption)",
    "WriteFile": "File write (after encryption)",
    "FindFirstFileW": "File enumeration (targeting)",
    "FindNextFileW": "File enumeration",
    "MoveFileW": "File rename (extension change)",
    "DeleteFileW": "File deletion (originals)",
}

AES_SBOX = bytes([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
])

CHACHA20_CONSTANT = b"expand 32-byte k"


def analyze_imports(filepath):
    """Analyze PE imports for cryptographic APIs."""
    try:
        pe = pefile.PE(filepath)
    except pefile.PEFormatError:
        print("[-] Not a valid PE file")
        return

    print("[+] Cryptographic API Analysis")
    print("=" * 60)

    crypto_imports = []
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode('utf-8', errors='replace')
            for imp in entry.imports:
                if imp.name:
                    name = imp.name.decode('utf-8', errors='replace')
                    if name in CRYPTO_APIS:
                        desc = CRYPTO_APIS[name]
                        crypto_imports.append((dll, name, desc))
                        print(f"  [{dll}] {name}: {desc}")

    if not crypto_imports:
        print("  No known crypto APIs found in imports")
        print("  Malware may use custom implementation or dynamic loading")

    return crypto_imports


def find_crypto_constants(filepath):
    """Search for embedded cryptographic constants."""
    with open(filepath, 'rb') as f:
        data = f.read()

    print("\n[+] Cryptographic Constants Search")
    print("=" * 60)

    # AES S-Box
    offset = data.find(AES_SBOX)
    if offset != -1:
        print(f"  AES S-Box found at offset 0x{offset:x}")

    # ChaCha20/Salsa20 constant
    offset = data.find(CHACHA20_CONSTANT)
    if offset != -1:
        print(f"  ChaCha20 constant at offset 0x{offset:x}")

    # RSA public key markers
    rsa_markers = [
        b'-----BEGIN PUBLIC KEY-----',
        b'-----BEGIN RSA PUBLIC KEY-----',
        b'\x30\x82',  # ASN.1 SEQUENCE
    ]
    for marker in rsa_markers:
        offset = data.find(marker)
        if offset != -1:
            print(f"  RSA key marker at offset 0x{offset:x}")

    # Common ransomware file extension patterns
    import re
    ext_pattern = re.compile(rb'\.\w{3,10}(?=\x00)', re.IGNORECASE)
    extensions = set()
    for match in ext_pattern.finditer(data):
        ext = match.group().decode('ascii', errors='replace').lower()
        target_exts = [
            '.doc', '.docx', '.xls', '.xlsx', '.pdf', '.ppt',
            '.jpg', '.png', '.sql', '.mdb', '.bak', '.zip',
        ]
        if ext in target_exts:
            extensions.add(ext)

    if extensions:
        print(f"\n  Target file extensions: {', '.join(sorted(extensions))}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <ransomware_sample>")
        sys.exit(1)

    analyze_imports(sys.argv[1])
    find_crypto_constants(sys.argv[1])
```

### Paso 2: Analizar el flujo de cifrado

```python
def analyze_encryption_pattern(filepath):
    """Analyze file encryption patterns from ransomware artifacts."""
    import os
    import struct

    with open(filepath, 'rb') as f:
        data = f.read()

    file_size = len(data)
    print(f"\n[+] Encrypted File Analysis: {filepath}")
    print(f"  Size: {file_size:,} bytes")

    # Check for appended key material (common pattern)
    # Many ransomware families append encrypted key at end of file
    tail_sizes = [256, 512, 1024, 2048]  # Common RSA ciphertext sizes
    for size in tail_sizes:
        if file_size > size + 16:
            tail = data[-size:]
            # High entropy suggests encrypted data
            entropy = calculate_entropy(tail)
            if entropy > 7.5:
                print(f"  Possible encrypted key ({size} bytes) "
                      f"at end of file (entropy: {entropy:.2f})")

    # Check for header modifications
    # Many ransomware prepend metadata
    header = data[:64]
    print(f"  First 16 bytes: {header[:16].hex()}")

    # Check if original file header is preserved
    known_headers = {
        b'PK': 'ZIP/Office',
        b'\x89PNG': 'PNG',
        b'\xff\xd8\xff': 'JPEG',
        b'%PDF': 'PDF',
        b'\xd0\xcf\x11\xe0': 'OLE (DOC/XLS)',
    }
    for magic, ftype in known_headers.items():
        if header.startswith(magic):
            print(f"  Original format preserved: {ftype}")
            break
    else:
        print("  Original header destroyed/encrypted")


def calculate_entropy(data):
    """Calculate Shannon entropy of data."""
    from collections import Counter
    import math

    if not data:
        return 0

    freq = Counter(data)
    length = len(data)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )
    return entropy
```

## Criterios de validación

- Algoritmos criptográficos identificados (AES, RSA, ChaCha20, etc.)
- Tamaño de clave y modo de operación determinados
- Método de generación de claves analizado en busca de posibles debilidades
- Esquema de cifrado de claves por archivo documentado
- Patrones de selección de archivos y lista de extensiones extraídos
- Claves públicas incrustadas extraídas para correlación de infraestructura
- Posibles oportunidades de descifrado evaluadas

## Referencias

- [Morphisec - Desglose del cifrado de ransomware](https://www.morphisec.com/blog/breaking-down-ransomware-encryption-key-strategies-algorithms-and-implementation-trends/)
- [Emsisoft - Métodos de cifrado de ransomware](https://www.emsisoft.com/en/blog/27649/ransomware-encryption-methods/)
- [Halcyon Ransomware Power Rankings Q4-2024](https://www.halcyon.ai/raas-mq/power-rankings-ransomware-malicious-quartile-q4-2024)
- [Proyecto No More Ransom](https://www.nomoreransom.org/)
- [MITRE ATT&CK T1486 - Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)