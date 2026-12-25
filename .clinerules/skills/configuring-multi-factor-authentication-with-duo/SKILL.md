---
name: configurando-autenticación-múltiple-con-duo
description: Implementa autenticación multifactor de Cisco Duo en aplicaciones empresariales, VPN, RDP y puntos de acceso SSH, cubriendo la configuración del proxy de autenticación Duo, políticas adaptativas de autenticación, evaluación de confianza de dispositivos y despliegue de WebAuthn/FIDO2 resistente a phishing alineado con NIST 800-63B AAL2/AAL3. Utiliza cuando se añade o endurece MFA para acceso remoto, VPN o logins privilegiados con Duo.
domain: ciberseguridad
subdomain: gestión-de-identidad-y-acceso
tags:
- iam
- identidad
- control-de-acceso
- autenticación
- mfa
- duo
- multifactor
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1621
- T1110.004
- T1110.003
- T1078
- T1556.006
---
# Configurando Autenticación Múltiple con Duo

## Visión general
Implementa autenticación multifactor de Cisco Duo en aplicaciones empresariales, VPN, RDP y puntos de acceso SSH. Esta habilidad cubre métodos de integración de Duo, políticas adaptativas de autenticación, evaluación de confianza de dispositivos y despliegue de MFA resistente a phishing alineado con los requisitos NIST 800-63B AAL2/AAL3.

## Cuándo usar

- Cuando se implementa o configura autenticación multifactor con capacidades de Duo en tu entorno
- Cuando se establecen controles de seguridad alineados a requisitos de cumplimiento
- Cuando se construye o mejora la arquitectura de seguridad para este dominio
- Cuando se realizan evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidad y acceso
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Objetivos

- Configurar MFA Duo para VPN, RDP, SSH y aplicaciones web
- Implementar políticas adaptativas de acceso basadas en contexto de usuario, dispositivo y red
- Desplegar autenticación resistente a phishing (Duo Verified Push, WebAuthn)
- Configurar políticas de salud del dispositivo (puntos de acceso confiables, versión del sistema operativo)
- Establecer monitoreo y reportes en el Panel de Administrador de Duo
- Implementar procedimientos de bypass y acceso de emergencia para MFA

## Conceptos clave

### Métodos de autenticación Duo (por nivel de seguridad)

1. **Claves de seguridad (WebAuthn/FIDO2)**: Resistente a phishing, capaz de AAL3
2. **Duo Verified Push**: Requiere entrada de código, resistente a ataques de fatiga MFA
3. **Duo Push**: Notificación push en la app Duo Mobile
4. **TOTP (Duo Mobile Passcode)**: Contraseña de un solo uso basada en tiempo
5. **Tokens físicos**: OTP desde token físico
6. **SMS/llamada telefónica**: Menos seguro, úsalo solo como respaldo

### Arquitectura de integración Duo

- **Proxy de autenticación Duo**: Proxy on-premises para integración RADIUS/LDAP
- **SDK Web Duo**: Integra MFA Duo en aplicaciones web
- **OIDC/SAML Duo**: Integración SSO para aplicaciones en la nube
- **Duo for RDP**: Autenticación MFA de inicio de sesión Windows
- **Duo Unix**: MFA basado en PAM para SSH

### Políticas adaptativas de acceso

- **Redes confiables**: Reduzca fricción de MFA en redes corporativas
- **Dispositivos recordados**: Salte MFA para dispositivos confiables (duración configurable)
- **Salud del dispositivo**: Bloquea o requiere MFA según nivel de parcheo, cifrado, firewall
- **Autenticación basada en riesgo**: Paso adicional de MFA para patrones de inicio de sesión anómalos

## Flujo de trabajo

### Paso 1: Configuración del Proxy de Autenticación Duo

1. Despliega el Proxy de Autenticación Duo en servidor Windows/Linux
2. Configura autenticación primaria (AD/LDAP o RADIUS)
3. Configura credenciales API de Duo (Clave de Integración, Clave Secreta, Nombre del Host API)
4. Establece failmode (safe=deny si Duo no está disponible, secure=allow)
5. Prueba conectividad del proxy con la nube de Duo y AD

### Paso 2: Integración MFA en VPN

1. Configura concentrador de VPN para autenticación RADIUS
2. Apunta RADIUS al Proxy de Autenticación Duo
3. Configura el proxy con sección [radius_server_auto]
4. Prueba inicio de sesión VPN con Duo Push
5. Despliega a todos los usuarios de VPN con período de inscripción

### Paso 3: MFA en RDP/Inicio de Sesión Windows

1. Instala Duo Authentication for Windows Logon en servidores objetivo
2. Configura la aplicación Duo en el Panel de Administrador
3. Establece opciones de acceso offline (permite N inicios de sesión sin conexión)
4. Configura bypass para cuentas de servicio
5. Prueba inicio de sesión RDP con MFA Duo

### Paso 4: Configuración de Políticas Adaptativas

1. Crea grupos de usuarios (Estándar, Privilegiados, Contratistas)
2. Configura políticas de autenticación por grupo:
   - Estándar: Push Duo permitido, dispositivo recordado 7 días
   - Privilegiados: Requiere Verified Push, sin dispositivo recordado
   - Contratistas: WebAuthn requerido, sin dispositivo recordado
3. Configura políticas de salud del dispositivo:
   - Requiere disco cifrado
   - Bloquea versiones obsoletas del sistema operativo
   - Requiere firewall habilitado
4. Establece excepciones de redes confiables para IPs corporativas

### Paso 5: Despliegue de MFA Resistente a Phishing

1. Habilita Verified Push (requiere ingresar código de 3 dígitos desde la pantalla de inicio)
2. Registra claves WebAuthn/FIDO2 para usuarios privilegiados
3. Desactiva SMS y llamada telefónica para grupos de alto riesgo
4. Configura Selección Adaptativa de Factores de Riesgo de Duo
5. Monitorea patrones de ataques de fatiga MFA

### Paso 6: Monitoreo y Respuesta

1. Configura alertas en el Panel de Administrador de Duo
2. Establece envío de registros de autenticación a SIEM
3. Monitorea por: patrones de denegación de MFA, uso de bypass, inscripciones de nuevos dispositivos
4. Crea playbook de respuesta a incidentes para compromiso de MFA
5. Revisión periódica de políticas de bypass y excepciones

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| MFA | IA-2(1) | Autenticación multifactor para acceso a redes |
| MFA para privilegiados | IA-2(2) | MFA para acceso de cuentas privilegiadas |
| Resistencia a retransmisión | IA-2(8) | Autenticación resistente a retransmisiones |
| Identificación del dispositivo | IA-3 | Identidad y confianza del dispositivo |
| Gestión de autenticadores | IA-5 | Inscripción y ciclo de vida de MFA |

## Errores comunes

- No desplegar MFA resistente a phishing (Verified Push/FIDO2) para cuentas privilegiadas
- Establecer failmode en "safe" (permitir acceso cuando Duo no esté disponible) en producción
- No desactivar SMS/llamada telefónica para usuarios con dispositivos capaces de app
- Olvidarse de configurar acceso offline para laptops
- No monitorear ataques de fatiga MFA/prompt bombing

## Verificación

- [ ] El inicio de sesión VPN requiere MFA Duo
- [ ] El RDP a servidores requiere MFA Duo
- [ ] El acceso SSH requiere MFA Duo
- [ ] Verified Push habilitado para usuarios privilegiados
- [ ] Política de salud del dispositivo bloquea dispositivos no cumplientes
- [ ] Registros de autenticación enviados al SIEM
- [ ] Procedimientos de bypass/acceso de emergencia probados
- [ ] Alertas de detección de fatiga MFA configuradas