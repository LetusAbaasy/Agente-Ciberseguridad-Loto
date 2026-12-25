---
name: deteccion-de-evasion-de-secure-boot
description: Detecta evasiones de UEFI Secure Boot y bootkits como BlackLotus y Bootkitty
  verificando el estado de Secure Boot, comprobando la vigencia de la revocación dbx
  y calculando el hash de los binarios de arranque EFI frente a conjuntos conocidos
  como maliciosos mediante mokutil, efi-readvar/dbxtool, CHIPSEC, sbverify/pesign y
  Windows Confirm-SecureBootUEFI. Úsalo al auditar el despliegue de dbx en la flota
  tras un aviso de bootkit o al buscar persistencia previa al sistema operativo en
  un endpoint sospechoso de compromiso.
domain: ciberseguridad
subdomain: seguridad-hardware-y-firmware
tags:
- seguridad-hardware-y-firmware
- secure-boot
- uefi
- bootkit
- revocacion-dbx
- blacklotus
- chipsec
- integridad-de-firmware
nist_csf:
- DE.CM-01
mitre_attack:
- T1542.003
---
# Detección de evasión de Secure Boot

> **Aviso legal:** La evaluación de firmware y Secure Boot solo debe realizarse en sistemas propios o en aquellos que tenga autorización explícita para probar. Los modos de escritura/modificación de CHIPSEC y la manipulación de variables EFI pueden inutilizar el hardware. Ejecute las comprobaciones destructivas únicamente en un laboratorio. Esta habilidad está destinada a la verificación defensiva y a evaluaciones autorizadas.

## Descripción general

UEFI Secure Boot es la cadena de confianza impuesta por el firmware que solo permite componentes de arranque firmados por claves en la lista de permitidos de la plataforma (db) y que no estén presentes en la lista de revocación (dbx). Los bootkits eluden esta capa para obtener control persistente previo al sistema operativo y a nivel de kernel que sobrevive a reinstalaciones del SO y borrados de disco. **BlackLotus** (2023) fue el primer bootkit UEFI observado públicamente capaz de eludir Secure Boot en Windows 11 completamente parcheado, abusando de **CVE-2022-21894** ("baton drop") en un administrador de arranque de Windows firmado y vulnerable para neutralizar Secure Boot y deshabilitar BitLocker, HVCI y Defender. **Bootkitty** (2024) fue el primer bootkit UEFI de prueba de concepto (PoC) dirigido a Linux. **CVE-2023-24932** de Microsoft abordó una evasión relacionada de Secure Boot que requirió un despliegue por fases de dbx (revocación) porque revocar los administradores de arranque vulnerables puede dejar los sistemas sin arrancar si se aplica sin cuidado.

La conclusión defensiva central es que parchear el sistema operativo **no es suficiente**: la plataforma sigue siendo explotable hasta que los binarios firmados vulnerables se revoquen en **dbx**. Por lo tanto, la detección combina: (1) confirmar que Secure Boot está realmente habilitado, (2) verificar que dbx esté actualizado y contenga las revocaciones relevantes, (3) comprobar la integridad y protección de las variables EFI de Secure Boot con CHIPSEC, (4) calcular el hash de los binarios de arranque EFI en disco y compararlos con la lista de revocación y conjuntos conocidos como maliciosos, y (5) inspeccionar el firmware/ESP en busca de artefactos de bootkit. Esta habilidad proporciona un flujo de trabajo multiplataforma (Linux + Windows) usando `mokutil`, `efi-readvar`/`dbxtool`, `chipsec`, `sbverify`/`pesign` y `Confirm-SecureBootUEFI` / `Get-SecureBootUEFI` de Windows.

## Cuándo usar

- Al verificar que la configuración de Secure Boot de un parque de equipos está habilitada, bloqueada y actualizada tras los avisos de CVE-2023-24932 / BlackLotus.
- Al buscar indicadores de bootkit UEFI en un endpoint sospechoso de compromiso.
- Al validar que las revocaciones de dbx (p. ej., administradores de arranque de Windows vulnerables, gestores de arranque vulnerables de Kaspersky u otros) se hayan aplicado realmente en toda la flota.
- Al auditar la integridad del firmware y las protecciones de variables de Secure Boot durante una evaluación de seguridad de hardware.
- Al establecer una verificación recurrente de línea base/medición para la manipulación de la cadena de arranque.

## Prerrequisitos

- Privilegios de root/administrador en el objetivo (las lecturas de firmware requieren privilegios).
- Herramientas en Linux:
  ```bash
  sudo apt install mokutil efitools sbsigntool dbxtool      # Debian/Ubuntu
  sudo dnf install mokutil efitools sbsigntools dbxtool     # Fedora/RHEL
  ```
- CHIPSEC (ejecutar desde un USB live o un host controlado; carga un controlador de kernel):
  ```bash
  pip install chipsec        # or build from https://github.com/chipsec/chipsec
  ```
- Herramientas en Windows: PowerShell (los cmdlets integrados `Confirm-SecureBootUEFI`, `Get-SecureBootUEFI`) y, opcionalmente, el paquete de actualización de dbx de UEFI de Microsoft.
- Los archivos `dbxupdate` actuales de https://uefi.org/revocationlistfile para realizar la comparación.

## Objetivos

- Confirmar que Secure Boot está habilitado y en modo usuario (no en modo de configuración/setup).
- Enumerar el contenido de db, dbx, KEK y PK, y evaluar la vigencia de dbx.
- Verificar que las revocaciones de CVE relevantes estén presentes en dbx.
- Validar que las variables EFI de Secure Boot estén autenticadas y protegidas (CHIPSEC).
- Calcular el hash de los binarios de arranque de la ESP y comprobarlos frente a dbx y conjuntos de hashes conocidos como maliciosos.
- Identificar artefactos de bootkit e informar las brechas explotables con su remediación.

## Mapeo MITRE ATT&CK

| ID de técnica | Nombre de la técnica | Relevancia |
|---------------|----------------------|------------|
| T1542.003 | Pre-OS Boot: Bootkit | Técnica principal: el bootkit subvierte la cadena de arranque por debajo del SO. |
| T1542 | Pre-OS Boot | Técnica padre que cubre la manipulación de firmware/componentes de arranque. |
| T1542.001 | Pre-OS Boot: System Firmware | Adyacente: modificación de firmware utilizada para persistir o debilitar Secure Boot. |
| T1014 | Rootkit | Los bootkits proporcionan ocultamiento y persistencia a nivel de rootkit. |
| T1562.001 | Impair Defenses: Disable or Modify Tools | BlackLotus deshabilita BitLocker/HVCI/Defender tras evadir Secure Boot. |

## Flujo de trabajo

### 1. Confirmar el estado de Secure Boot (Linux)
Una plataforma deshabilitada o en modo de configuración no ofrece protección.
```bash
mokutil --sb-state                       # "SecureBoot enabled" expected
bootctl status | grep -i "secure boot"   # systemd-boot view
# 6 = enabled+user mode on the EFI SecureBoot/SetupMode vars:
od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
```

### 2. Confirmar el estado de Secure Boot (Windows)
```powershell
Confirm-SecureBootUEFI        # $true if enabled
# Inspect the raw dbx variable from Windows:
[System.BitConverter]::ToString((Get-SecureBootUEFI dbx).bytes) | Out-File dbx.hex
```

### 3. Enumerar las bases de datos de Secure Boot
Listar db (permitidos), dbx (revocados), KEK y PK.
```bash
efi-readvar                      # dumps PK, KEK, db, dbx
efi-readvar -v dbx -o dbx.esl    # export dbx to a file for offline analysis
mokutil --list-enrolled          # MOK (shim) enrolled keys
mokutil --db                     # platform db entries via shim
```

### 4. Evaluar la vigencia de dbx y las revocaciones aplicadas
Comparar la dbx del sistema con la lista oficial actual de revocaciones de UEFI.
```bash
dbxtool --list                                   # current dbx entries + count
# Download latest dbxupdate from uefi.org/revocationlistfile, then:
dbxtool --dbx ./DBXUpdate.bin --apply --dry-run  # show what WOULD be added (no write)
```
Un recuento bajo de entradas dbx o la ausencia de revocaciones recientes indica que la plataforma está desactualizada y probablemente siga siendo vulnerable a evasiones conocidas.

### 5. Comprobar la protección de variables de Secure Boot con CHIPSEC
Verificar que las variables de clave de SB estén autenticadas y no sean libremente modificables.
```bash
# Verify Secure Boot is enabled and the SB variables are properly protected:
sudo chipsec_main -m common.secureboot.variables

# Check S3 resume boot-script protections (an SMM/firmware bypass vector):
sudo chipsec_main -m common.uefi.s3bootscript

# Dump SPI flash for offline firmware diffing:
sudo chipsec_util spi dump rom.bin
```

### 6. Calcular el hash de los binarios de arranque ESP y comprobar firmas
Verificar que los gestores de arranque estén firmados y no estén presentes en dbx.
```bash
# Locate and hash EFI boot binaries
find /boot/efi -iname '*.efi' -exec sha256sum {} \;
# Validate a binary's signature against the platform db
sbverify --list /boot/efi/EFI/BOOT/bootx64.efi
sbverify --cert /etc/secureboot/db.crt /boot/efi/EFI/Microsoft/Boot/bootmgfw.efi
# pesign equivalent on RHEL-family:
pesign -S -i /boot/efi/EFI/BOOT/bootx64.efi
```

### 7. Contrastar con hashes conocidos de bootkits maliciosos
Comparar los hashes recopilados con conjuntos de revocación/conocidos como maliciosos (p. ej., LoFP / avisos de proveedores).
```bash
# Example: confirm a binary's SHA-256 is NOT one of the revoked CVE-2022-21894 boot managers
sha256sum /boot/efi/EFI/Microsoft/Boot/bootmgfw.efi
# Compare against the hash list extracted from the latest dbxupdate / advisory.
```

### 8. Inspeccionar en busca de artefactos de bootkit
Buscar modificaciones no autorizadas en la ESP y marcadores de autodespliegue.
```bash
# Unexpected files / recently modified binaries on the ESP
ls -laR /boot/efi/EFI/
find /boot/efi -newermt "-30 days" -iname '*.efi'
# On Windows, examine the EFI partition for rogue \EFI\Microsoft\Boot entries.
```

### 9. Validar la evidencia de arranque medido (pivote opcional)
Si hay un TPM presente, el valor actual de PCR[7] refleja la política de Secure Boot; las desviaciones corroboran la manipulación.
```bash
tpm2_pcrread sha256:7        # Secure Boot policy PCR
```

### 10. Ejecutar el script auxiliar de evaluación incluido
`agent.py` recopila el estado de SB, los recuentos de dbx, los hashes de binarios ESP y los resultados de CHIPSEC en un solo informe.
```bash
sudo python scripts/agent.py --check-chipsec --output secureboot_report.json
```

## Herramientas y recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| mokutil | Estado de Secure Boot y claves inscritas (Linux) | https://github.com/lcp/mokutil |
| efitools (efi-readvar) | Volcado de PK/KEK/db/dbx | https://git.kernel.org/pub/scm/linux/kernel/git/jejb/efitools.git |
| dbxtool | Inspeccionar y aplicar actualizaciones dbx | https://github.com/rhboot/dbxtool |
| CHIPSEC | Evaluación de firmware / variables de Secure Boot | https://github.com/chipsec/chipsec |
| sbsigntool / pesign | Verificación de firmas de binarios EFI | https://github.com/jejb/sbsigntools |
| UEFI Revocation List | Archivos oficiales de actualización dbx | https://uefi.org/revocationlistfile |
| Microsoft KB CVE-2023-24932 | Guía de evasión de Secure Boot | https://support.microsoft.com/topic/kb5025885 |
| ESET BlackLotus analysis | Análisis técnico de bootkit | https://www.welivesecurity.com/2023/03/01/blacklotus-uefi-bootkit-myth-confirmed/ |

## Criterios de validación

- [ ] Secure Boot confirmado como habilitado y en modo usuario en el objetivo.
- [ ] PK/KEK/db/dbx enumerados y exportados para análisis.
- [ ] dbx comparado frente a la lista oficial actual de revocaciones de UEFI.
- [ ] Revocaciones de CVE-2022-21894 / CVE-2023-24932 confirmadas como presentes (o brecha señalada).
- [ ] Módulos `secureboot.variables` y `s3bootscript` de CHIPSEC ejecutados.
- [ ] Binarios de arranque ESP con hash calculado y firma verificada.
- [ ] Hashes contrastados frente a conjuntos conocidos como maliciosos / revocados.
- [ ] ESP inspeccionada en busca de binarios no autorizados o modificados recientemente.
- [ ] Hallazgos documentados con remediación (actualización dbx / actualización de firmware) por host.