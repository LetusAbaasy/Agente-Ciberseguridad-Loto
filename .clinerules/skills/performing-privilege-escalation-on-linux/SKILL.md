---
name: escalada-de-privilegios-en-linux
description: Guía la enumeración manual y el uso de herramientas automatizadas para escalar desde un usuario de Linux con bajos privilegios a root explotando configuraciones erróneas, servicios vulnerables, exploits de kernel y permisos débiles, mapeado a MITRE ATT&CK. Úsese durante ejercicios autorizados de red team o pruebas de penetración una vez obtenido acceso inicial con bajos privilegios en un host Linux y cuando se requiera acceso a nivel de root.
domain: cybersecurity
subdomain: red-teaming
tags:
- red-team
- simulacion-de-adversarios
- mitre-attack
- explotacion
- post-explotacion
- escalada-de-privilegios
- linux
d3fend_techniques:
- Restore Object
- Network Traffic Policy Mapping
- Restore Configuration
- Access Modeling
- Operational Activity Mapping
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1068
---
# Escalada de Privilegios en Linux


> **Aviso Legal:** Esta habilidad está destinada únicamente a pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no sean de su propiedad o sobre los cuales no tenga permiso por escrito para probar es ilegal y puede violar las leyes de fraude informático.

## Descripción General

La escalada de privilegios en Linux implica elevarse desde una cuenta de usuario con bajos privilegios hasta obtener acceso `root` en un sistema comprometido. Los equipos de red team explotan configuraciones erróneas, servicios vulnerables, exploits de kernel y permisos débiles para lograr privilegios de root. Esta habilidad cubre tanto técnicas de enumeración manual como herramientas automatizadas para identificar y explotar vectores de escalada de privilegios.


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren escalada de privilegios en Linux
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Mapeo MITRE ATT&CK

- **T1548.001** - Abuse Elevation Control Mechanism: Setuid and Setgid
- **T1548.003** - Abuse Elevation Control Mechanism: Sudo and Sudo Caching
- **T1068** - Exploitation for Privilege Escalation
- **T1574.006** - Hijack Execution Flow: Dynamic Linker Hijacking
- **T1053.003** - Scheduled Task/Job: Cron
- **T1543.002** - Create or Modify System Process: Systemd Service

## Vectores Clave de Escalada

### Binarios SUID/SGID
- Encontrar binarios SUID: `find / -perm -4000 -type f 2>/dev/null`
- Consultar GTFOBins para métodos de explotación
- Los binarios SUID personalizados pueden presentar vulnerabilidades

### Configuraciones Erróneas de Sudo
- `sudo -l` para listar los comandos permitidos
- Los comodines en reglas de sudo permiten inyección
- Entradas `NOPASSWD` para comandos peligrosos
- Versiones de sudo vulnerables a CVE-2021-3156 (Baron Samedit)

### Exploits de Kernel
- Dirty Cow (CVE-2016-5195) para kernels antiguos
- Dirty Pipe (CVE-2022-0847) para kernel 5.8+
- PwnKit (CVE-2021-4034) para pkexec
- GameOver(lay) (CVE-2023-2640, CVE-2023-32629) para Ubuntu

### Abuso de Trabajos Cron
- Scripts cron con permisos de escritura para cualquier usuario
- Secuestro de `PATH` en trabajos cron
- Inyección de comodines en comandos cron

### Capacidades (Capabilities)
- `getcap -r / 2>/dev/null` para encontrar binarios con capacidades
- `cap_setuid` permite manipulación de UID
- `cap_dac_override` omite permisos de archivo

### Archivos de Servicio con Permisos de Escritura
- Archivos de unidad systemd con permisos débiles
- Scripts init modificables por usuarios no root
- Archivos socket en ubicaciones accesibles

## Herramientas y Recursos

| Herramienta | Propósito |
|-------------|-----------|
| LinPEAS | Enumeración automatizada de escalada de privilegios |
| LinEnum | Script de enumeración de Linux |
| linux-exploit-suggester | Coincidencia de exploits de kernel |
| pspy | Monitoreo de procesos sin privilegios root |
| GTFOBins | Referencia de explotación de binarios SUID/sudo |
| PEASS-ng | Suite de scripts de escalada de privilegios |

## Criterios de Validación

- [ ] Enumeración realizada mediante herramientas automatizadas
- [ ] Vector de escalada de privilegios identificado
- [ ] Acceso root obtenido a través del vector identificado
- [ ] Evidencia documentada (capturas de pantalla, salida de comandos)
- [ ] Rutas alternativas de escalada identificadas
