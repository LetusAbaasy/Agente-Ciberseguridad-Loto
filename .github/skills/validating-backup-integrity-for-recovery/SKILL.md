---
name: validacion-de-integridad-de-copias-de-seguridad-para-recuperacion
description: Valida la integridad de las copias de seguridad mediante verificación
  criptográfica de hashes, pruebas automatizadas de restauración, detección de
  corrupción y comprobaciones de recuperabilidad para confirmar que las copias
  son confiables para la recuperación ante desastres y la respuesta a ransomware.
  Úselo antes de depender de las copias para la recuperación, al crear canalizaciones
  de validación posteriores al respaldo, al auditar infraestructura de respaldo
  para cumplimiento o al comprobar copias inmutables/aisladas en busca de corrupción
  silenciosa o manipulación.
domain: cybersecurity
subdomain: incident-response
tags:
- respuesta-a-incidentes
- copia-de-seguridad
- integridad
- verificacion-de-hash
- pruebas-de-restauracion
- recuperacion-ante-desastres
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1489
mitre_f3:
  tactics:
  - positioning
  - monetization
  techniques:
  - id: T1531
    name: Account Access Removal
    tactic: positioning
    source: attack
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1047
    name: Transfer of funds
    tactic: monetization
    source: f3
  - id: F1017.001
    name: 'Conversion to Physical Monetary Instruments: Cash'
    tactic: monetization
    source: f3
---
# Validación de integridad de copias de seguridad para recuperación

## Cuándo utilizar

Use esta habilidad cuando:
- Verifique la integridad de las copias de seguridad antes de depender de ellas para la recuperación ante ransomware
- Cree canalizaciones automatizadas de validación de respaldos que se ejecuten después de cada tarea de copia
- Audite la infraestructura de respaldo para confirmar la recuperabilidad para el cumplimiento normativo (SOC 2, ISO 27001, NIST CSF RC.RP-03)
- Detecte corrupción silenciosa de datos (bit rot) en el almacenamiento de respaldos antes de que ocurra un desastre
- Valide que las copias de seguridad inmutables o aisladas (air-gapped) no hayan sido manipuladas

**No utilizar** para la configuración o programación inicial de copias de seguridad. Esta habilidad se centra en la validación posterior al respaldo.

## Requisitos previos

- Acceso al almacenamiento de copias de seguridad (local, NAS, S3, Azure Blob, GCS)
- Python 3.9+ con `hashlib` (biblioteca estándar)
- Manifiestos de respaldo o archivos de hash de línea base para comparación
- Entorno de restauración aislado para pruebas de restauración
- Acceso CLI a la herramienta de respaldo (restic, borgbackup, rclone o específica del proveedor)

## Flujo de trabajo

### Paso 1: Generar manifiesto de hashes de línea base

Cree una huella criptográfica de cada archivo en el momento del respaldo:

```bash
# Generate SHA-256 manifest for a directory
find /data/production -type f -exec sha256sum {} \; > /manifests/prod_baseline_$(date +%Y%m%d).sha256

# Verify manifest format
head -5 /manifests/prod_baseline_20260319.sha256
# e3b0c44298fc1c149afbf4c8996fb924...  /data/production/config.yaml
# a7ffc6f8bf1ed76651c14756a061d662...  /data/production/database.sql
```

### Paso 2: Verificar la integridad del archivo de copia de seguridad

Compruebe que el archivo de respaldo en sí no esté corrupto:

```bash
# Restic: verify backup repository integrity
restic -r s3:s3.amazonaws.com/backup-bucket check --read-data

# Borg: verify backup archive
borg check --verify-data /backup/repo::archive-2026-03-19

# Tar with gzip: verify archive integrity
gzip -t backup_20260319.tar.gz && echo "Archive OK" || echo "Archive CORRUPTED"

# AWS S3: verify object checksums
aws s3api head-object --bucket backup-bucket --key daily/2026-03-19.tar.gz \
  --checksum-mode ENABLED
```

### Paso 3: Realizar prueba de restauración en entorno aislado

```bash
# Restore to isolated test directory
restic -r s3:s3.amazonaws.com/backup-bucket restore latest --target /restore-test/

# Generate hash manifest of restored data
find /restore-test -type f -exec sha256sum {} \; > /manifests/restored_$(date +%Y%m%d).sha256

# Compare baseline and restored manifests
diff <(sort /manifests/prod_baseline_20260319.sha256) \
     <(sort /manifests/restored_20260319.sha256)
```

### Paso 4: Validar la integridad de los datos

```bash
# Count files in original vs restored
echo "Original: $(find /data/production -type f | wc -l) files"
echo "Restored: $(find /restore-test -type f | wc -l) files"

# Check total size
echo "Original: $(du -sh /data/production | cut -f1)"
echo "Restored: $(du -sh /restore-test | cut -f1)"

# Database consistency check after restore
pg_restore --list backup.dump | wc -l  # Count objects in dump
psql -c "SELECT schemaname, tablename FROM pg_tables WHERE schemaname='public';" restored_db
```

### Paso 5: Detectar artefactos de ransomware en las copias de seguridad

Antes de confiar en una copia de seguridad para la recuperación, analice indicadores de ransomware:

```bash
# Check for common ransomware file extensions
find /restore-test -type f \( \
  -name "*.encrypted" -o -name "*.locked" -o -name "*.crypt" \
  -o -name "*.ransom" -o -name "*.pay" -o -name "*.wncry" \
  -o -name "*.cerber" -o -name "*.locky" -o -name "*.zepto" \
\) -print

# Check for ransom notes
find /restore-test -type f \( \
  -name "README_TO_DECRYPT*" -o -name "HOW_TO_RECOVER*" \
  -o -name "DECRYPT_INSTRUCTIONS*" -o -name "HELP_DECRYPT*" \
\) -print

# Check file entropy (high entropy = possible encryption)
# Files with entropy > 7.9 out of 8.0 are likely encrypted
python agent.py --entropy-scan /restore-test
```

### Paso 6: Automatizar y programar la validación

```yaml
# cron-based validation schedule
# Run nightly after backup window
0 4 * * * /opt/backup-validator/agent.py --validate-latest --notify-on-failure
# Weekly full restore test
0 6 * * 0 /opt/backup-validator/agent.py --full-restore-test --config /etc/backup-validator/config.json
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Manifiesto de hash** | Archivo que contiene hashes criptográficos (SHA-256) para cada archivo de un conjunto de datos, usado como línea base de integridad |
| **Bit Rot** | Corrupción gradual de datos en medios de almacenamiento que altera silenciosamente el contenido de los archivos |
| **Copia inmutable** | Copia de seguridad que no puede modificarse ni eliminarse durante un período de retención definido |
| **Prueba de restauración** | Proceso de recuperar datos desde una copia de seguridad en un entorno aislado para verificar su recuperabilidad |
| **Entropía de archivo** | Medida de aleatoriedad en el contenido de un archivo; los archivos cifrados tienen una entropía cercana a 8.0 bits/byte |
| **Regla 3-2-1** | Mantener 3 copias de los datos, en 2 tipos de medios diferentes, con 1 copia fuera del sitio |
| **Cadena de respaldo** | Secuencia de copias completas e incrementales que deben estar todas intactas para la recuperación |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Restic | Copia de seguridad cifrada y deduplicada con verificación de integridad integrada |
| BorgBackup | Copia de seguridad con deduplicación y verificación de archivos |
| Rclone | Sincronización de almacenamiento en la nube con verificación de sumas de comprobación |
| AWS S3 Object Lock | Almacenamiento de respaldo inmutable con cumplimiento WORM |
| Azure Immutable Blob | Almacenamiento de respaldo a prueba de manipulaciones para cumplimiento |
| sha256sum | Cálculo estándar de hash para integridad de archivos |
| pg_restore | Validación de respaldos y pruebas de restauración de PostgreSQL |

## Errores comunes

- **Nunca probar restauraciones**: El modo de fallo más común. Las copias que nunca se restauran son suposiciones sin probar.
- **Verificar solo la integridad del archivo comprimido y no la de los datos**: Un `tar.gz` válido puede contener archivos corruptos. Calcule siempre el hash de los archivos individuales.
- **Confiar en la última copia sin buscar ransomware**: Los respaldos pueden contener archivos cifrados si la infección precedió a la copia.
- **Ignorar la integridad de la cadena incremental**: Una sola copia incremental corrupta puede romper toda la cadena de restauración.
- **No alertar sobre fallos de validación**: La validación de respaldos debe monitorearse con alertas, no solo registrarse silenciosamente.
- **Usar MD5 para integridad**: MD5 está roto criptográficamente. Utilice SHA-256 o SHA-3 para la verificación de integridad.

## Referencias

- NIST SP 800-184: Guide for Cybersecurity Event Recovery
- NIST CSF 2.0 RC.RP-03: Backup Integrity Verification
- CIS Controls v8: Control 11 - Data Recovery
- CISA Ransomware Guide: https://www.cisa.gov/stopransomware
