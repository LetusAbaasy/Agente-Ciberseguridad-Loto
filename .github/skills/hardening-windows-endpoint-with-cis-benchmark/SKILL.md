---
name: hardening-windows-endpoint-with-cis-benchmark
description: 'Endurece endpoints Windows utilizando las recomendaciones del Benchmark CIS (Center for Internet Security) para reducir la superficie de ataque, aplicar líneas base de seguridad y cumplir con requisitos de cumplimiento. Usar al desplegar nuevas estaciones de trabajo o servidores Windows, remediar hallazgos de auditoría o establecer líneas base de seguridad en toda la organización. Se activa para solicitudes relacionadas con hardening de Windows, benchmarks CIS, líneas base de seguridad GPO o cumplimiento de configuración de endpoints.'
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- hardening
- windows-security
- CIS-benchmark
- GPO
- baseline-configuration
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1055
- T1547
- T1059
- T1036
---
# Endurecimiento de Endpoint Windows con Benchmark CIS

## Cuándo Usar

Utilizar esta habilidad cuando:
- Se desplieguen nuevos endpoints Windows 10/11 o Server 2019/2022 que requieran endurecimiento de seguridad
- Se establezcan líneas base de seguridad en toda la organización utilizando perfiles CIS Nivel 1 o Nivel 2
- Se remedien hallazgos de auditorías de cumplimiento (PCI DSS, HIPAA, SOC 2) que hagan referencia a benchmarks CIS
- Se validen configuraciones de endpoints existentes frente a versiones actuales del benchmark CIS

**No usar** esta habilidad para endpoints Linux (utilizar `hardening-linux-endpoint-with-cis-benchmark`) ni para cargas de trabajo nativas en la nube que requieran benchmarks CIS en la nube.

## Requisitos Previos

- Endpoints objetivo Windows 10/11 Enterprise o Windows Server 2019/2022
- Consola de administración de directivas de grupo (GPMC) de Active Directory para despliegue empresarial
- CIS-CAT Pro Assessor o CIS-CAT Lite para evaluación automatizada del benchmark
- Acceso administrativo a los endpoints objetivo o al controlador de dominio
- PDF actual del Benchmark CIS para la versión objetivo de Windows (descargar desde cisecurity.org)

## Flujo de Trabajo

### Paso 1: Seleccionar el Nivel de Perfil del Benchmark CIS

CIS proporciona dos niveles de perfil para endpoints Windows:

**Nivel 1 (L1) - Entorno Corporativo/Empresarial**:
- Configuraciones prácticas de endurecimiento que se pueden aplicar en la mayoría de las organizaciones
- Impacto mínimo en la funcionalidad y experiencia de usuario
- Cubre: política de contraseñas, política de auditoría, derechos de usuario, opciones de seguridad y Firewall de Windows

**Nivel 2 (L2) - Alta Seguridad/Datos Sensibles**:
- Incluye todas las configuraciones L1 más restricciones adicionales
- Puede afectar la usabilidad (deshabilitar ejecución automática, restringir escritorio remoto, registro de auditoría ampliado)
- Adecuado para sistemas que manejan datos PII, PHI, PCI o información clasificada

Seleccionar el perfil en función de la clasificación de datos y la tolerancia al riesgo del endpoint.

### Paso 2: Importar Líneas Base GPO de CIS

CIS proporciona plantillas GPO preconstruidas (*Build Kits*) para cada versión del benchmark:

```powershell
# Download CIS Build Kit from CIS WorkBench (requires CIS SecureSuite membership)
# Extract the GPO backup to a staging directory

# Import the CIS GPO into Active Directory
Import-GPO -BackupGpoName "CIS Microsoft Windows 11 Enterprise v3.0.0 L1" `
  -TargetName "CIS-Win11-L1-Baseline" `
  -Path "C:\CIS-GPO-Backups\Win11-Enterprise" `
  -CreateIfNeeded

# Link GPO to target OU
New-GPLink -Name "CIS-Win11-L1-Baseline" `
  -Target "OU=Workstations,DC=corp,DC=example,DC=com" `
  -LinkEnabled Yes
```

### Paso 3: Aplicar Categorías Clave del Benchmark CIS

**Políticas de Cuenta (Sección 1)**:
```
Password Policy:
  - Minimum password length: 14 characters (1.1.4)
  - Maximum password age: 365 days (1.1.3)
  - Password complexity: Enabled (1.1.5)
  - Store passwords using reversible encryption: Disabled (1.1.6)

Account Lockout Policy:
  - Account lockout threshold: 5 invalid logon attempts (1.2.1)
  - Account lockout duration: 15 minutes (1.2.2)
  - Reset account lockout counter after: 15 minutes (1.2.3)
```

**Políticas Locales - Política de Auditoría (Sección 17)**:
```
Audit Policy Configuration:
  - Audit Credential Validation: Success and Failure (17.1.1)
  - Audit Security Group Management: Success (17.2.5)
  - Audit Logon: Success and Failure (17.5.1)
  - Audit Process Creation: Success (17.6.1)
  - Audit Removable Storage: Success and Failure (17.6.4)
```

**Opciones de Seguridad (Sección 2.3)**:
```
  - Interactive logon: Do not display last user name: Enabled (2.3.7.1)
  - Interactive logon: Machine inactivity limit: 900 seconds (2.3.7.3)
  - Network access: Do not allow anonymous enumeration of SAM accounts: Enabled (2.3.10.2)
  - Network security: LAN Manager authentication level: Send NTLMv2 response only (2.3.11.7)
  - UAC: Run all administrators in Admin Approval Mode: Enabled (2.3.17.6)
```

**Firewall de Windows (Sección 9)**:
```
  - Domain Profile: Firewall state: On (9.1.1)
  - Domain Profile: Inbound connections: Block (9.1.2)
  - Private Profile: Firewall state: On (9.2.1)
  - Public Profile: Firewall state: On (9.3.1)
  - Public Profile: Inbound connections: Block (9.3.2)
```

### Paso 4: Validar con Evaluación CIS-CAT

```powershell
# Run CIS-CAT Pro Assessor against target endpoint
# CIS-CAT produces an HTML/XML report with pass/fail per recommendation

.\Assessor-CLI.bat `
  -b "benchmarks\CIS_Microsoft_Windows_11_Enterprise_Benchmark_v3.0.0-xccdf.xml" `
  -p "Level 1 (L1) - Corporate/Enterprise Environment" `
  -rd "C:\CIS-Reports" `
  -nts

# Review report for failed controls
# Score target: 95%+ for L1, 90%+ for L2 (due to operational exceptions)
```

### Paso 5: Documentar Excepciones y Controles Compensatorios

Para cada recomendación CIS que no pueda aplicarse:
1. Documentar el ID y título específico de la recomendación
2. Indicar la justificación de negocio de la excepción
3. Definir el control compensatorio que aborda el riesgo residual
4. Establecer una fecha de revisión (trimestral) para reevaluar la excepción
5. Obtener la aprobación del oficial de seguridad de la información

Ejemplo de excepción:
```
Recommendation: 2.3.7.3 - Interactive logon: Machine inactivity limit: 900 seconds
Exception: Kiosk systems in manufacturing floor require 1800 seconds
Compensating Control: Physical badge-access to manufacturing area, CCTV monitoring
Review Date: 2026-06-01
Approved By: CISO
```

### Paso 6: Monitoreo Continuo de Cumplimiento

Configurar escaneos recurrentes de CIS-CAT mediante tareas programadas o SCCM:
```powershell
# Create scheduled task for weekly CIS-CAT assessment
$action = New-ScheduledTaskAction -Execute "C:\CIS-CAT\Assessor-CLI.bat" `
  -Argument "-b benchmarks\CIS_Win11_v3.0.0-xccdf.xml -p Level1 -rd C:\CIS-Reports -nts"
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 2am
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
Register-ScheduledTask -TaskName "CIS-Benchmark-Scan" -Action $action `
  -Trigger $trigger -Principal $principal
```

Enviar los resultados al SIEM para detección de desviaciones (*drift*) y generación de paneles de control.

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Benchmark CIS** | Guía de configuración de seguridad basada en consenso desarrollada por CIS con aportes del gobierno, la industria y el sector académico |
| **Perfil Nivel 1** | Línea base práctica de seguridad adecuada para la mayoría de las organizaciones con impacto operativo mínimo |
| **Perfil Nivel 2** | Línea base de seguridad extendida para entornos de alta seguridad que puede reducir la funcionalidad |
| **CIS-CAT** | Herramienta de evaluación de configuración de CIS que automatiza la comprobación de cumplimiento del benchmark |
| **Build Kit** | Plantillas GPO preconfiguradas proporcionadas por CIS que implementan las recomendaciones del benchmark |
| **Puntuación (Scoring)** | Las recomendaciones CIS son *Scored* (medibles para cumplimiento) o *Not Scored* (guía de mejores prácticas) |

## Herramientas y Sistemas

- **CIS-CAT Pro Assessor**: Escáner automatizado de cumplimiento de benchmarks (requiere licencia CIS SecureSuite)
- **Microsoft Security Compliance Toolkit (SCT)**: Líneas base GPO propias de Microsoft (complementarias a CIS)
- **Group Policy Management Console (GPMC)**: Despliegue y gestión empresarial de GPOs
- **LGPO.exe**: Herramienta de Microsoft para aplicar GPOs a sistemas independientes (no unidos a dominio)
- **Nessus/Tenable**: Escáner de vulnerabilidades con archivos de auditoría de benchmarks CIS

## Errores Comunes

- **Aplicar L2 a todos los endpoints**: Las restricciones de Nivel 2 (deshabilitar Autoplay, restringir Escritorio Remoto) interrumpen flujos de trabajo en estaciones estándar. Reservar L2 para endpoints que manejen datos sensibles.
- **No probar GPOs en una OU piloto**: Desplegar GPOs CIS en una OU de prueba con hardware/software representativo antes del despliegue global para evitar afectar aplicaciones críticas.
- **Ignorar actualizaciones de versión del benchmark CIS**: Los benchmarks CIS se actualizan con cada versión de Windows. Ejecutar un benchmark obsoleto omite nuevas configuraciones y genera informes de cumplimiento falsos.
- **Olvidar cuentas de administrador local**: Los benchmarks CIS asumen endpoints unidos a dominio. Los sistemas independientes requieren `LGPO.exe` o Microsoft Intune para aplicar la línea base.
- **No contar con un proceso de excepciones**: Aplicar el 100% de las recomendaciones CIS rara vez es viable. Sin un proceso formal de excepciones, los equipos ignoran el endurecimiento o rompen aplicaciones.
