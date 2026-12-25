---
name: realizando-extraccion-de-firmware-con-binwalk
description: 'Realiza extracción y análisis de imágenes de firmware mediante binwalk para identificar sistemas de archivos incrustados, archivos comprimidos, gestores de arranque, imágenes de kernel y material criptográfico. Cubre análisis de entropía para detectar regiones cifradas o comprimidas, extracción recursiva de archivos anidados, montaje de sistemas de archivos SquashFS/CramFS/JFFS2 y análisis de cadenas para descubrimiento de credenciales y configuraciones. Se activa para solicitudes que involucren ingeniería inversa de firmware, análisis de dispositivos IoT, evaluación de seguridad de sistemas integrados o extracción de firmware de enrutadores/cámaras.

  '
domain: cybersecurity
subdomain: firmware-analysis
tags:
- firmware
- binwalk
- extraccion
- entropia
- seguridad-IoT
- ingenieria-inversa
nist_csf:
- ID.RA-01
- PR.PS-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1003
- T1110
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  techniques:
  - id: T1555
    name: Credentials from Password Stores
    tactic: reconnaissance
    source: attack
  - id: F1029
    name: Gather Customer Information
    tactic: reconnaissance
    source: f3
  - id: T1110.001
    name: 'Brute Force: Password Guessing'
    tactic: initial-access
    source: attack
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
---

# Realización de extracción de firmware con Binwalk

## Cuándo usar

- Análisis de firmware de dispositivos IoT descargado de sitios de proveedores o extraído de chips flash
- Ingeniería inversa de firmware de enrutadores, cámaras o dispositivos integrados para investigación de vulnerabilidades
- Identificación de sistemas de archivos incrustados (SquashFS, CramFS, JFFS2, UBIFS) dentro de bloques binarios de firmware
- Detección de regiones cifradas o comprimidas mediante análisis de entropía
- Extracción de credenciales codificadas de forma rígida, claves API, certificados o archivos de configuración desde firmware
- Realización de evaluaciones de seguridad en dispositivos integrados durante pruebas de penetración autorizadas

**No utilizar** para analizar binarios de aplicaciones de escritorio estándar o muestras de malware que no sean imágenes de firmware; utilice herramientas dedicadas de análisis de malware en su lugar.

## Requisitos previos

- `binwalk` v3.x instalado (`pip install binwalk3` o desde el gestor de paquetes del sistema)
- Python 3.8+ con bibliotecas estándar (`struct`, `math`, `hashlib`, `subprocess`)
- Herramientas SquashFS (`unsquashfs`) para montar sistemas de archivos SquashFS extraídos
- Jefferson para extracción de sistemas de archivos JFFS2 (`pip install jefferson`)
- Sasquatch para variantes SquashFS no estándar usadas por proveedores como TP-Link y D-Link
- Utilidad `strings` (GNU binutils) para extracción de cadenas
- Opcional: `firmware-mod-kit` para reempaquetar imágenes de firmware modificadas

## Flujo de trabajo

### Paso 1: Reconocimiento inicial del firmware

Realice un escaneo de firmas para identificar tipos de archivos incrustados y sus desplazamientos:

```bash
# Basic signature scan - identify all recognized file types
binwalk firmware.bin

# Scan with verbose output showing confidence levels
binwalk -v firmware.bin

# Scan for specific file types only
binwalk -y "squashfs" firmware.bin
binwalk -y "gzip\|lzma\|xz" firmware.bin

# Opcode scan to identify CPU architecture
binwalk -A firmware.bin

# Scan for raw strings to find version info, URLs, credentials
binwalk -R "password" firmware.bin
binwalk -R "http://" firmware.bin
```

### Paso 2: Análisis de entropía

Analice la entropía para identificar regiones cifradas, comprimidas y en texto plano:

```bash
# Generate entropy plot
binwalk -E firmware.bin

# Entropy with specific block size for higher resolution
binwalk -E -K 256 firmware.bin

# Combined entropy and signature scan
binwalk -BE firmware.bin
```

Interpretación de valores de entropía:
- **0.0 - 1.0**: Regiones vacías o de relleno (bytes nulos, relleno `0xFF`)
- **1.0 - 5.0**: Datos en texto plano, código, cadenas ASCII, configuración
- **5.0 - 7.0**: Datos comprimidos (gzip, LZMA, zlib)
- **7.0 - 7.99**: Datos fuertemente comprimidos o cifrados
- **~8.0**: Entropía máxima, probablemente datos cifrados o aleatorios

### Paso 3: Extraer archivos incrustados

Extraiga todos los componentes identificados de la imagen de firmware:

```bash
# Automatic extraction of known file types
binwalk -e firmware.bin

# Recursive extraction (matryoshka mode) for nested archives
binwalk -Me firmware.bin

# Recursive extraction with depth limit
binwalk -Me -d 5 firmware.bin

# Extract specific file type with custom handler
binwalk -D "squashfs filesystem:squashfs:unsquashfs %e" firmware.bin

# Manual extraction of data at a known offset
dd if=firmware.bin of=extracted.squashfs bs=1 skip=327680 count=4194304
```

### Paso 4: Montar e inspeccionar sistemas de archivos extraídos

Monte los sistemas de archivos extraídos para una inspección profunda:

```bash
# Mount SquashFS filesystem
mkdir /tmp/squashfs_root
unsquashfs -d /tmp/squashfs_root extracted.squashfs

# Mount CramFS filesystem
mkdir /tmp/cramfs_root
mount -t cramfs -o loop extracted.cramfs /tmp/cramfs_root

# Extract JFFS2 filesystem
jefferson extracted.jffs2 -d /tmp/jffs2_root

# Inspect the extracted filesystem
ls -la /tmp/squashfs_root/
find /tmp/squashfs_root -name "*.conf" -o -name "*.cfg" -o -name "*.key"
find /tmp/squashfs_root -name "passwd" -o -name "shadow"
```

### Paso 5: Análisis de cadenas y descubrimiento de credenciales

Busque datos sensibles en el sistema de archivos extraído y en el firmware sin procesar:

```bash
# Extract all printable strings
strings -a firmware.bin > all_strings.txt
strings -n 12 firmware.bin | sort -u > long_strings.txt

# Search for credentials and secrets
grep -rni "password\|passwd\|secret\|api_key\|token" /tmp/squashfs_root/etc/
grep -rni "BEGIN.*PRIVATE KEY" /tmp/squashfs_root/

# Find hardcoded URLs and endpoints
grep -rnoE "https?://[a-zA-Z0-9./?=_-]+" /tmp/squashfs_root/

# Search for certificate files
find /tmp/squashfs_root -name "*.pem" -o -name "*.crt" -o -name "*.key" -o -name "*.p12"

# Identify busybox and service versions
strings /tmp/squashfs_root/bin/busybox | grep "BusyBox v"
cat /tmp/squashfs_root/etc/banner 2>/dev/null
```

### Paso 6: Generar informe de análisis de firmware

Compile hallazgos integrales de extracción y análisis:

```
Report should include:
- Firmware metadata (vendor, model, version, build date)
- Identified components with offsets and sizes (bootloader, kernel, filesystem, config)
- Entropy analysis summary with regions of interest
- Extracted filesystem structure and key contents
- Discovered credentials, keys, certificates
- Identified services, daemons, and their versions
- Known CVEs applicable to identified component versions
- Recommendations for hardening or vulnerability remediation
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **Firmware** | Software integrado en dispositivos de hardware que proporciona control de bajo nivel; típicamente contiene un gestor de arranque, kernel, sistema de archivos raíz y datos de configuración |
| **Análisis de entropía** | Medición estadística de la aleatoriedad en datos binarios; entropía alta indica cifrado o compresión, entropía baja indica texto plano o datos estructurados |
| **SquashFS** | Sistema de archivos comprimido de solo lectura comúnmente usado en dispositivos Linux integrados; soporta compresión LZMA, gzip, LZO y zstd |
| **Bytes mágicos** | Secuencias de bytes conocidas en desplazamientos fijos que identifican tipos de archivo; `binwalk` utiliza una base de datos de firmas mágicas para detectar archivos incrustados |
| **Extracción Matryoshka** | Modo de extracción recursiva donde `binwalk` vuelve a escanear los archivos extraídos en busca de contenido incrustado adicional, manejando archivos profundamente anidados |
| **CramFS** | Sistema de archivos ROM comprimido diseñado para sistemas integrados con almacenamiento flash limitado; soporta únicamente compresión zlib |
| **JFFS2** | Journalling Flash File System versión 2, diseñado para memoria flash NOR y NAND en dispositivos integrados |

## Herramientas y sistemas

- **binwalk**: Herramienta principal de análisis de firmware para escaneo de firmas, análisis de entropía y extracción automatizada de archivos incrustados
- **unsquashfs**: Utilidad de extracción SquashFS para montar sistemas de archivos comprimidos de solo lectura presentes en firmware de enrutadores e IoT
- **jefferson**: Herramienta en Python para extraer imágenes del sistema de archivos flash JFFS2 comúnmente encontradas en dispositivos integrados
- **sasquatch**: Utilidad SquashFS parcheada que soporta variantes SquashFS no estándar modificadas por proveedores
- **firmware-mod-kit**: Conjunto de herramientas para extraer, modificar y reempaquetar imágenes de firmware para pruebas de seguridad

## Escenarios comunes

### Escenario: Extracción y auditoría de firmware de enrutador en busca de credenciales codificadas de forma rígida

**Contexto**: Un investigador de seguridad realiza una evaluación autorizada de un enrutador de consumo. El archivo de actualización de firmware se descargó de la página de soporte del proveedor. El objetivo es identificar credenciales codificadas de forma rígida, configuraciones predeterminadas inseguras y componentes vulnerables conocidos.

**Enfoque**:
1. Ejecutar `binwalk -e firmware.bin` para realizar la extracción inicial
2. Usar `binwalk -E firmware.bin` para verificar la entropía e identificar regiones cifradas
3. Localizar el sistema de archivos raíz SquashFS en la salida extraída
4. Montar con `unsquashfs` e inspeccionar `/etc/passwd`, `/etc/shadow` y configuraciones del servidor web
5. Buscar credenciales codificadas de forma rígida con `grep -rni "password" /tmp/root/etc/`
6. Identificar versiones de servicios y cruzarlas con bases de datos CVE
7. Verificar interfaces de depuración (referencias a telnet, UART, JTAG) en scripts de inicio
8. Examinar el código de la aplicación web en busca de omisión de autenticación o inyección de comandos

**Errores comunes**:
- Algunos proveedores usan SquashFS no estándar con compresión personalizada; utilice `sasquatch` en lugar de `unsquashfs`
- El firmware cifrado requiere claves de descifrado que a menudo se encuentran en el gestor de arranque o en versiones anteriores sin cifrar
- Puede ser necesario eliminar los encabezados de firmware antes de que `binwalk` identifique el sistema de archivos incrustado
- Las cadenas ofuscadas pueden evadir búsquedas simples con `grep`; utilice análisis de entropía para localizar bloques de datos

## Formato de salida

```
FIRMWARE EXTRACTION REPORT
====================================
Firmware:         TP-Link TL-WR841N v14
File:             wr841nv14_en_3_16_9_up.bin
Size:             3,932,160 bytes (3.75 MB)
SHA-256:          a1b2c3d4e5f6...

SIGNATURE SCAN RESULTS
Offset       Type                          Size
------       ----                          ----
0x00000000   U-Boot bootloader header      64 bytes
0x00020000   LZMA compressed data          1,048,576 bytes
0x00120000   SquashFS filesystem v4.0      2,752,512 bytes
0x003B0000   Configuration partition       131,072 bytes

ENTROPY ANALYSIS
Region 0x000000-0x020000: 4.21 (bootloader - plaintext code)
Region 0x020000-0x120000: 7.89 (kernel - LZMA compressed)
Region 0x120000-0x3B0000: 7.45 (filesystem - SquashFS compressed)
Region 0x3B0000-0x3C0000: 1.12 (config - mostly empty)

EXTRACTED FILESYSTEM
Root filesystem: SquashFS v4.0, LZMA compression
Total files: 847
Total dirs: 112
BusyBox version: 1.19.4

SECURITY FINDINGS
[CRITICAL] Hardcoded root password in /etc/shadow (hash: $1$...)
[HIGH]     Telnet daemon enabled by default in /etc/init.d/rcS
[HIGH]     Private RSA key at /etc/ssl/private/server.key
[MEDIUM]   BusyBox 1.19.4 (CVE-2021-42373, CVE-2021-42374)
[MEDIUM]   Dropbear SSH 2014.63 (CVE-2016-3116)
[LOW]      UPnP service enabled by default
```
