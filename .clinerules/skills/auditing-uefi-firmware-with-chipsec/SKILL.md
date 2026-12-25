---
name: auditoría de firmware UEFI con CHIPSEC
description: Usa Intel CHIPSEC para evaluar la configuración del firmware de la plataforma, protección de escritura en SPI flash, bloqueo de BIOS, SMM/SMRR y estado de variables de Secure Boot, dump de SPI flash y triage de variables UEFI para amenazas de nivel de firmware.
domain: ciberseguridad
subdomain: seguridad-hardware-firmware
tags:
- seguridad-hardware-firmware
- uefi
- chipsec
- spi-flash
- protección-de-escritura-bios
- secure-boot
- evaluación-de-firmware
- seguridad-plataforma
nist_csf:
- ID.AM-02
mitre_attack:
- T1542.001
---
# Auditoría de firmware UEFI con CHIPSEC

> **Solo para uso autorizado:** CHIPSEC carga un driver kernel y lee/escribe registros de hardware a bajo nivel, SPI flash y SMM. Ejecútalo solo en sistemas que tú poseas o estén explícitamente autorizados a evaluar, idealmente en hardware dedicado para pruebas. Su uso indebido (especialmente escribiendo/modificando módulos) puede brickar la máquina. Nunca ejecutes con módulos de escritura en sistemas de producción.

## Descripción general

CHIPSEC es el **marco de evaluación de seguridad de plataforma** open-source creado por el equipo de Investigación Avanzada de Intel. Inspecciona la configuración de seguridad a bajo nivel del firmware y hardware x86 — la capa debajo del sistema operativo donde residen los bootkits e implantes de firmware. CHIPSEC carga un driver kernel firmado (Linux, Windows o puede ejecutarse desde el shell UEFI) para leer y escribir registros de hardware, Model-Specific Registers (MSRs), espacio de configuración PCI, SPI flash y variables UEFI, luego ejecuta un conjunto automatizado de pruebas que verifica si los controles defensivos de la plataforma están realmente activados.

La amenaza que CHIPSEC aborda es MITRE ATT&CK **T1542.001 — Pre-OS Boot: sistema firmware**: adversarios que modifican el firmware del sistema (la imagen BIOS/UEFI en SPI flash) para obtener control sigiloso, persistente y resistente al OS. Los implantes de firmware persisten tras reinstalaciones del OS o reemplazo de disco y son invisibles a la mayoría de EDR. El valor de CHIPSEC es verificar los *requisitos previos* necesarios para prevenir tales implantes: que la región BIOS en SPI flash esté protegida contra escritura (BIOS_CNTL `BLE`/`SMM_BWP`, rangos protegidos SPI), que el descriptor de flash bloquee acceso a regiones, que SMRAM/SMRR estén configurados y que las variables de Secure Boot estén protegidas. También permite volcar la SPI flash para comparación forense sin conexión.

Fuentes: Proyecto Intel/CHIPSEC (https://github.com/chipsec/chipsec), documentación CHIPSEC (https://chipsec.github.io/).

## Cuándo usarlo

- Evaluación de baseline de seguridad de firmware en una nueva plataforma de laptop/servidor o imagen de flota
- Verificación de que la protección contra escritura del BIOS y el bloqueo del SPI flash estén correctamente habilitados por el OEM
- Análisis forense informático de firmware: volcado de SPI flash para comparar con una imagen conocida como buena
- Validación de protección de variables de Secure Boot y protección de scripts de arranque S3
- Búsqueda de evidencia de un implante de firmware o configuraciones malas que permiten su inserción

## Requisitos previos

- Acceso físico o administrador/root al sistema x86 objetivo (Intel o AMD)
- Linux (root) o Windows (Administrador), o entorno de shell UEFI
- Capacidad para cargar un driver kernel (seguro Boot puede requerir permitir el driver CHIPSEC, o usar `--no_driver` para pruebas limitadas)
- Python 3.8+ y herramientas de compilación C para el módulo del kernel en Linux
- Hardware dedicado para pruebas altamente recomendado

Instala CHIPSEC:

```bash
# From PyPI
pip install chipsec

# Or from source (builds the kernel helper/driver)
git clone https://github.com/chipsec/chipsec
cd chipsec
python setup.py install        # builds and installs, including the Linux driver

# Verify
sudo chipsec_main --help
sudo chipsec_util --help
```

## Objetivos

- Ejecutar el conjunto completo automatizado de pruebas de seguridad de plataforma e interpretar resultados PASS/FAIL/advertencia
- Verificar la protección contra escritura del BIOS (BIOS_CNTL) y rangos protegidos SPI
- Verificar que el descriptor de SPI flash bloquee acceso a regiones
- Verificar configuración de SMRAM/SMRR y protección de manejadores SMI
- Verificar protección de variables de Secure Boot y protección de scripts de arranque S3
- Volcar SPI flash y decodificarlo para análisis sin conexión
- Enumerar variables UEFI y detectar entradas anómalas/inesperadas

## Mapeo de MITRE ATT&CK

| ID de técnica | Nombre | Táctica |
|--------------|------|--------|
| T1542.001 | Pre-OS Boot: sistema firmware | persistencia / Evasión de defensa |

CHIPSEC protege contra T1542.001 al verificar que los controles que impiden modificaciones no autorizadas del firmware estén habilitados. Un FAIL en `common.bios_wp` (BIOS sin protección contra escritura) o `chipsec.modules.common.spi_lock` (descriptor de flash desbloqueado) significa que un atacante con privilegios del OS podría reescribir la SPI flash e implantar firmware persistente — exactamente la condición previa para esta técnica.

## Flujo de trabajo

### Paso 1: Ejecuta el conjunto completo automatizado de pruebas
`chipsec_main` con argumento sin módulo ejecuta cada prueba de seguridad aplicable para la plataforma detectada y muestra un resumen de resultados PASS/FAIL/advertencia/información.

```bash
sudo chipsec_main

# Save machine-readable output for reporting / diffing
sudo chipsec_main -j results.json -x results.xml -l chipsec.log
```

### Paso 2: Ejecuta los módulos principales de protección de firmware individualmente
El grupo `common` contiene pruebas de seguridad independientes del OEM. Ejecuta el grupo o módulos específicos:

```bash
# Run the whole common group
sudo chipsec_main -m common

# BIOS write protection: checks BIOS_CNTL BLE/SMM_BWP and SPI protected ranges
sudo chipsec_main -m common.bios_wp

# SPI flash descriptor lock (FLOCKDN) â€” are flash region accesses locked?
sudo chipsec_main -m common.spi_lock

# SMRR programming â€” protects SMRAM from cache-based attacks
sudo chipsec_main -m common.smrr

# SMM BIOS write protection
sudo chipsec_main -m common.smm

# S3 resume boot-script protection (against bootscript table attacks)
sudo chipsec_main -m common.uefi.s3bootscript
```

### Paso 3: Verifica la protección de variables de Secure Boot
```bash
# Checks that Secure Boot UEFI variables are properly protected
sudo chipsec_main -m common.secureboot.variables

# To actively test write protection of the variables (test hardware ONLY):
sudo chipsec_main -m common.secureboot.variables -a modify
```

### Paso 4: Inspecciona los permisos de acceso a regiones de SPI flash
```bash
# Report SPI flash regions, descriptor, and access permissions
sudo chipsec_util spi info

# Check the SPI access-control module
sudo chipsec_main -m common.spi_access
```

### Paso 5: Volcar SPI flash para análisis forense sin conexión
El volcado del flash permite decodificar volúmenes de firmware y compararlos con una imagen conocida como buena del OEM.

```bash
# Dump the entire SPI flash to a file
sudo chipsec_util spi dump rom.bin

# Decode the dumped image: extracts firmware volumes, files, NVRAM variables, etc.
sudo chipsec_util decode rom.bin
```

### Paso 6: Enumera y triage variables UEFI
```bash
# List all UEFI variables from the runtime interface
sudo chipsec_util uefi var-list

# List variables directly from the SPI image (offline)
sudo chipsec_util uefi var-find PK
sudo chipsec_util uefi var-read db <GUID> db.bin

# Decode the UEFI firmware structure
sudo chipsec_util uefi decode rom.bin
```

### Paso 7: Evaluación limitada sin cargar el driver kernel
Donde no es posible cargar el driver (seguro Boot bloqueado), algunas pruebas aún pueden ejecutarse en modo solo lectura.

```bash
sudo chipsec_main -n            # --no_driver: skip checks that need the driver
sudo chipsec_main -p <PLATFORM> # force platform code if auto-detect fails
```

### Paso 8: Triage de resultados e informe
- **FAIL** en `bios_wp` / `spi_lock` → El firmware es reescribible desde el OS: alto riesgo para T1542.001.
- **FAIL** en `secureboot.variables` → La política de Secure Boot puede ser manipulada.
- Compara el `spi dump` con la imagen conocida como buena del OEM (hashes de volúmenes de firmware) para detectar modificaciones no autorizadas.
- Registra la plataforma, versión del BIOS y cada hallazgo FAIL/advertencia con los valores pertinentes del registro para el informe.

## Herramientas y recursos

| herramienta | Propósito | Fuente |
|------|---------|--------|
| chipsec_main | conjunto automatizado de pruebas de seguridad de plataforma | https://github.com/chipsec/chipsec |
| chipsec_util | acceso manual a hardware/firmware (SPI, UEFI, decodificación) | https://chipsec.github.io/ |
| UEFITool | parsing GUI/CLI de imágenes dumped UEFI | https://github.com/LongSoft/UEFITool |
| Binarly fwhunt | reglas para búsqueda de vulnerabilidades/implantes en firmware | https://github.com/binarly-io/fwhunt-scan |
| Guía NSA sobre Secure Boot UEFI | referencia de hardening | https://media.defense.gov/ |

## Referencia de módulos principales

| Módulo | Comprueba |
|--------|--------|
| común.bios_wp | BIOS_CNTL BLE / SMM_BWP y rangos protegidos SPI |
| común.spi_lock | FLOCKDN del descriptor SPI flash |
| común.spi_access | permisos de lectura/escritura en regiones SPI flash |
| común.smrr | programación de registros de rango de gestión del sistema |
| común.smm | protección contra escritura BIOS SMM |
| común.secureboot.variables | protección de variables de Secure Boot |
| común.uefi.s3bootscript | protección de scripts de arranque S3 |

## Criterios de validación

- [ ] CHIPSEC instalado y driver cargado (o `-n` documentado si no)
- [ ] conjunto completo `chipsec_main` ejecutado con salida guardada en JSON/XML/registro
- [ ] resultado `common.bios_wp` interpretado (estado de protección contra escritura)
- [ ] resultados `common.spi_lock` / `spi_access` interpretados (bloqueo del descriptor)
- [ ] resultados de módulos SMRR/SMM registrados
- [ ] protección de variables de Secure Boot verificada
- [ ] SPI flash volcado y decodificado para análisis sin conexión
- [ ] variables UEFI enumeradas y triageadas
- [ ] todos los hallazgos FAIL/advertencia documentados con versión de plataforma/BIOS
- [ ] módulos de escritura/modificación no ejecutados en hardware de producción