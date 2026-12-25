---
name: implementando-gestion-de-acceso-privilegiado-con-cyberark
description: Despliega CyberArk Privileged Access Management para descubrir, resguardar en bóveda,
  rotar y supervisar credenciales privilegiadas en toda la infraestructura empresarial, cubriendo
  arquitectura de bóveda, aislamiento de sesiones, políticas de rotación de credenciales e integración
  con requisitos de control de acceso NIST 800-53. Úsalo al desplegar CyberArk PAM, resguardar
  credenciales privilegiadas o diseñar políticas de rotación de credenciales.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- privileged-access
- pam
- cyberark
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
- T1003
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - resource-development
  techniques:
  - id: T1586
    name: Compromise Accounts
    tactic: resource-development
    source: attack
  - id: T1110
    name: Brute Force
    tactic: initial-access
    source: attack
  - id: F1033
    name: Insider Access Abuse
    tactic: initial-access
    source: f3
  - id: F1005.002
    name: 'Account Manipulation: Add Authorized User'
    tactic: positioning
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
---
# Implementación de gestión de acceso privilegiado con CyberArk

## Descripción general
Despliega CyberArk Privileged Access Management para descubrir, resguardar en bóveda, rotar y supervisar credenciales privilegiadas en la infraestructura empresarial. Esta habilidad abarca la arquitectura de bóveda, aislamiento de sesiones, políticas de rotación de credenciales e integración con requisitos de control de acceso de NIST 800-53.


## Cuándo utilizarlo

- Al implementar o configurar capacidades de gestión de acceso privilegiado con CyberArk en tu entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidad y acceso
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias obligatorias instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos
- Diseñar la arquitectura de bóveda de CyberArk con alta disponibilidad
- Implementar descubrimiento y onboarding automatizado de credenciales privilegiadas
- Configurar políticas de rotación de credenciales para distintos tipos de cuentas
- Desplegar Privileged Session Manager (PSM) para aislamiento y grabación de sesiones
- Integrar CyberArk con el SIEM para monitoreo de acceso privilegiado
- Implementar flujos de acceso privilegiado justo a tiempo (JIT)

## Conceptos clave

### Componentes de la arquitectura CyberArk
1. **Digital Vault**: Almacenamiento cifrado de credenciales con cifrado validado FIPS 140-2
2. **Central Policy Manager (CPM)**: Rotación y verificación automatizada de contraseñas
3. **Privileged Session Manager (PSM)**: Aislamiento, grabación y registro de pulsaciones de sesiones
4. **Password Vault Web Access (PVWA)**: Interfaz web para gestión de credenciales
5. **Privileged Threat Analytics (PTA)**: Analítica conductual para cuentas privilegiadas
6. **Conjur Secrets Manager**: Gestión de identidades y secretos de aplicaciones

### Modelo de seguridad de la bóveda
- **Política maestra (Master Policy)**: Ajustes globales de seguridad (control dual, acceso exclusivo y contraseñas de un solo uso)
- **Cajas fuertes (Safes)**: Contenedores lógicos de credenciales con permisos granulares
- **Plataformas (Platforms)**: Perfiles de configuración que definen rotación, verificación y reconciliación
- **Grupos de cuentas (Account Groups)**: Vinculan cuentas que comparten dependencias de rotación

### Ciclo de vida de las credenciales
1. **Descubrimiento**: Escaneo de la infraestructura en busca de cuentas privilegiadas
2. **Incorporación (Onboarding)**: Importación de cuentas a la bóveda con asignación de plataforma
3. **Rotación**: Cambio automatizado de contraseñas según el calendario de la política
4. **Verificación**: Validación periódica de que las credenciales resguardadas funcionen
5. **Reconciliación**: Resincronización de credenciales cuando la bóveda y el destino se desalinean
6. **Baja (Decommissioning)**: Eliminación de cuentas que ya no son necesarias

## Flujo de trabajo

### Paso 1: Diseño de arquitectura de la bóveda
1. Despliega el servidor de bóveda principal en un segmento de red seguro
2. Configura alta disponibilidad de la bóveda con bóveda de recuperación ante desastres (DR)
3. Endurece el sistema operativo del servidor de bóveda (elimina servicios innecesarios y deshabilita RDP)
4. Configura reglas de firewall (solo puerto 1858 desde componentes autorizados)
5. Configura copias de seguridad cifradas de la bóveda

### Paso 2: Configuración de cajas fuertes y políticas
1. Crea una jerarquía de cajas fuertes alineada con las unidades de negocio
2. Define los miembros con roles de mínimo privilegio:
   - Safe Admins: gestionan la membresía de la caja fuerte
   - Credential Managers: agregan y modifican cuentas
   - Auditors: solo visualizan registros de auditoría
   - Users: recuperan y usan credenciales
3. Configura ajustes de la política maestra:
   - Exigir control dual para la recuperación de credenciales
   - Habilitar acceso exclusivo (un solo usuario por credencial a la vez)
   - Establecer modo de contraseña de un solo uso para cuentas sensibles

### Paso 3: Configuración de plataformas
- Administrador de dominio Windows: rotar cada 24 horas y verificar cada 4 horas
- Root de Linux: rotar cada 72 horas con rotación de clave SSH
- Administrador de base de datos (Oracle, SQL Server): rotar cada 24 horas
- Dispositivos de red: rotar cada 7 días
- Cuentas de servicio: rotar según calendario con gestión de dependencias
- Claves IAM en la nube: rotar cada 90 días con estrategia de doble clave

### Paso 4: Gestión de sesiones privilegiadas
1. Despliega servidores PSM detrás de un balanceador de carga
2. Configura grabación de sesiones (video, pulsaciones y registros de comandos)
3. Configura aislamiento de sesiones (los usuarios se conectan a través de PSM, nunca directamente)
4. Define componentes de conexión para RDP, SSH, bases de datos y aplicaciones web
5. Configura monitoreo en vivo y capacidades de terminación de sesiones
6. Establece retención de grabaciones (mínimo 1 año para cumplimiento)

### Paso 5: Integración y monitoreo
1. Reenvía los registros de auditoría de CyberArk al SIEM (formato CEF/Syslog)
2. Configura PTA para analítica conductual:
   - Detectar indicadores de robo de credenciales
   - Alertar sobre actividad sospechosa en sesiones privilegiadas
   - Supervisar uso de cuentas privilegiadas no gestionadas
3. Integra con el sistema de tickets para flujos de solicitud de acceso
4. Configura alertas ante fallos de rotación, fallos de verificación y violaciones de política

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Acceso privilegiado | AC-6(7) | Controles de cuentas privilegiadas |
| Gestión de credenciales | IA-5 | Rotación automatizada de credenciales |
| Grabación de sesiones | AU-14 | Capacidad de auditoría de sesiones |
| Control de acceso | AC-3 | Políticas de acceso aplicadas por la bóveda |
| Segregación de funciones | AC-5 | Control dual para operaciones sensibles |

## Errores comunes
- No configurar cuentas de reconciliación, lo que provoca bloqueos tras la rotación
- Establecer calendarios de rotación demasiado agresivos para cuentas de servicio con dependencias
- No probar los componentes de conexión PSM antes del despliegue en producción
- No establecer procedimientos de emergencia (break-glass) en caso de indisponibilidad de la bóveda
- Descuidar la gestión de credenciales de dispositivos de red

## Verificación
- [ ] La bóveda es accesible solo desde componentes autorizados
- [ ] La rotación de credenciales se completa con éxito para todas las cuentas incorporadas
- [ ] Las sesiones PSM quedan grabadas y permiten búsqueda
- [ ] Se exige control dual para la obtención de credenciales sensibles
- [ ] El SIEM recibe eventos de auditoría de CyberArk
- [ ] Procedimiento break-glass probado y documentado
- [ ] Conmutación por error (failover) hacia bóveda DR probada con éxito