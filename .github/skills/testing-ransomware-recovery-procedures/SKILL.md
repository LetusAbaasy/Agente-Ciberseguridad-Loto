---
name: pruebas-de-procedimientos-de-recuperacion-ante-ransomware
description: Prueba y valida procedimientos de recuperación ante ransomware —operaciones
  de restauración de copias de seguridad (p. ej., con Restic), verificación de objetivos
  RTO/RPO, secuenciación de recuperación y validación de restauración limpia— para
  confirmar la resiliencia organizacional frente a ataques destructivos de ransomware.
  Úselo al validar que los planes de recuperación funcionen bajo condiciones realistas,
  al medir RTO/RPO frente a requisitos de negocio o al probar la integridad de restauración
  tras un cifrado simulado.
domain: cybersecurity
subdomain: incident-response
tags:
- respuesta-a-incidentes
- ransomware
- recuperacion-ante-desastres
- copia-de-seguridad
- rto
- rpo
- resiliencia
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
# Pruebas de procedimientos de recuperación ante ransomware

## Cuándo utilizar

Use esta habilidad cuando:
- Valide que los planes de recuperación ante ransomware realmente funcionen en condiciones realistas
- Mida RTO (Recovery Time Objective) y RPO (Recovery Point Objective) frente a los requisitos del negocio
- Pruebe operaciones de restauración de copias de seguridad para confirmar la integridad y exactitud de los datos tras un cifrado simulado
- Realice ejercicios de mesa (tabletop) o simulacros de recuperación en vivo para escenarios de ransomware
- Audite la preparación para recuperación ante desastres como parte de requisitos de cumplimiento o seguro cibernético

**No utilizar** para respuesta activa durante un ataque de ransomware en vivo. Utilice playbooks de IR dedicados en su lugar.

## Requisitos previos

- Entorno de prueba de recuperación aislado (laboratorio aislado o segmentado en red)
- Acceso a la infraestructura de respaldo (Veeam, Commvault, Rubrik, AWS Backup, Azure Backup)
- Objetivos RTO/RPO documentados por nivel de aplicación a partir del análisis de impacto en el negocio
- Copias de seguridad disponibles para pruebas de restauración (réplicas de producción o instantáneas de prueba)
- Manuales de recuperación con procedimientos paso a paso para cada sistema crítico

## Flujo de trabajo

### Paso 1: Definir el alcance de la prueba de recuperación

Identifique los sistemas críticos y sus objetivos de recuperación por niveles:

| Nivel | Tipo de sistema | Objetivo RTO | Objetivo RPO | Ejemplo |
|-------|-----------------|--------------|--------------|---------|
| Nivel 1 | Crítico para la misión | < 1 hora | < 15 min | Active Directory, base de datos principal |
| Nivel 2 | Crítico para el negocio | < 4 horas | < 1 hora | ERP, correo electrónico, CRM |
| Nivel 3 | Operativo de negocio | < 24 horas | < 4 horas | Recursos compartidos de archivos, apps internas |
| Nivel 4 | No crítico | < 72 horas | < 24 horas | Desarrollo/pruebas, analítica |

### Paso 2: Preparar el entorno de pruebas

```bash
# Verify isolated recovery network is segmented
# No routes to production should exist
ip route show | grep -v "192.168.100.0/24"  # recovery VLAN only

# Verify backup catalog is accessible
restic snapshots --repo s3:s3.amazonaws.com/backup-bucket --password-file /etc/restic/pw
# Or for Veeam:
# Get-VBRBackup | Where-Object {$_.JobType -eq "Backup"} | Select Name, LastPointCreationTime
```

### Step 3: Ejecutar restauración y medir RTO

Para cada sistema por niveles, mida la línea de tiempo completa de recuperación:

1. **Detección hasta decisión** — Tiempo desde la alerta simulada hasta la decisión de restauración
2. **Localización de la copia** — Tiempo para identificar y seleccionar el punto de restauración limpio correcto
3. **Ejecución de la restauración** — Tiempo para restaurar datos/VM/aplicación desde la copia
4. **Validación** — Tiempo para verificar la integridad de los datos y la funcionalidad de la aplicación
5. **Restauración del servicio** — Tiempo hasta que el sistema esté completamente operativo

```
Recovery Timeline Measurement:
  T0: Incident declared (simulated ransomware detection)
  T1: Recovery team assembled and backup identified
  T2: Restore initiated from clean backup
  T3: Restore completed, integrity checks passed
  T4: Application validated and service restored

  Actual RTO = T4 - T0
  Actual RPO = T0 - backup_timestamp
```

### Paso 4: Validar la integridad de los datos tras la restauración

```bash
# Compare file counts between backup manifest and restored data
find /restored/data -type f | wc -l
# Compare against pre-backup manifest

# Verify database consistency after restore
pg_isready -h localhost -p 5432
psql -c "SELECT count(*) FROM critical_table;" -d restored_db

# Hash verification of critical files
sha256sum /restored/data/critical_config.xml
# Compare against known-good hash from backup manifest
```

### Paso 5: Probar rotación de credenciales y endurecimiento de seguridad

Después de la restauración, valide que los controles de seguridad se restablezcan:

1. Rotar todas las contraseñas de cuentas de servicio y claves API
2. Verificar que MFA esté habilitado en todas las cuentas administrativas
3. Confirmar que los agentes EDR/AV estén ejecutándose y reportando a la consola de administración
4. Validar que las reglas del firewall bloqueen indicadores C2 conocidos
5. Comprobar que los sistemas restaurados tengan los últimos parches de seguridad

### Paso 6: Documentar resultados y calcular brechas

```
Recovery Test Report:
  System: [Name]
  Tier: [1-4]
  RTO Target: [target]    Actual RTO: [measured]    Gap: [delta]
  RPO Target: [target]    Actual RPO: [measured]    Gap: [delta]
  Data Integrity: [PASS/FAIL]
  Application Validation: [PASS/FAIL]
  Security Controls Restored: [PASS/FAIL]

  Status: [MEETS TARGET / EXCEEDS TARGET / FAILS TARGET]
  Remediation Required: [description if FAILS]
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **RTO** | Recovery Time Objective: tiempo máximo aceptable de inactividad de un sistema tras un desastre |
| **RPO** | Recovery Point Objective: pérdida máxima aceptable de datos medida en tiempo |
| **WRT** | Work Recovery Time: tiempo para verificar la integridad del sistema tras completar la restauración |
| **MTD** | Maximum Tolerable Downtime: límite absoluto antes de un impacto empresarial inaceptable |
| **Punto de restauración limpio** | Copia de seguridad verificada como libre de artefactos de ransomware o cifrado |
| **Secuenciación de recuperación** | Orden en el que deben restaurarse los sistemas interdependientes |
| **Copia aislada (Air-Gapped)** | Copia de seguridad almacenada en medios físicamente desconectados de la red |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Veeam Backup & Replication | Respaldo y restauración de VM y servidores físicos |
| Commvault | Protección de datos empresariales y orquestación de recuperación |
| Rubrik | Respaldo nativo en la nube con SLA de recuperación ante ransomware |
| AWS Backup | Respaldo centralizado para servicios de AWS |
| Azure Backup | Respaldo en la nube de Microsoft con bóveda inmutable |
| Restic | Herramienta de respaldo cifrado de código abierto |
| Velero | Respaldo y restauración de clústeres de Kubernetes |

## Errores comunes

- **No probar restauraciones con regularidad**: Las copias que nunca se prueban suelen fallar cuando se necesitan. Pruebe al menos trimestralmente.
- **Ignorar la secuenciación de recuperación**: Restaurar una aplicación antes que su base de datos dependiente provoca fallos en cascada.
- **Omitir la rotación de credenciales**: Los sistemas restaurados pueden contener credenciales comprometidas que permiten la reinfección.
- **Usar la red de producción para pruebas**: Las pruebas de recuperación en producción conllevan el riesgo de propagar infecciones simuladas o reales.
- **Medir RTO sin WRT**: Completar la restauración no equivale a completar la recuperación. Incluya el tiempo de validación y endurecimiento.
- **No contar con respaldos inmutables**: Si el ransomware puede cifrar o eliminar las copias, la recuperación es imposible. Use almacenamiento aislado o inmutable.

## Referencias

- NIST SP 800-184: Guide for Cybersecurity Event Recovery
- CISA Ransomware Guide: https://www.cisa.gov/stopransomware
- Veeam RTO/RPO Best Practices: https://www.veeam.com/blog/recovery-time-recovery-point-objectives.html
- NIST CSF 2.0 RC.RP (Recovery Planning)
