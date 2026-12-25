---
name: realizacion-ataque-kerberoasting
description: Realiza Kerberoasting, una técnica de posexplotación que enumera cuentas
  de servicio de Active Directory con nombres principales de servicio (SPN), solicita
  sus tickets Kerberos TGS y descifra sin conexión los tickets cifrados con NTLM para
  recuperar las credenciales de las cuentas de servicio. Úsalo durante ejercicios de
  red team o pruebas de penetración autorizadas para evaluar el riesgo de escalada de
  privilegios y acceso a credenciales en AD debido a contraseñas débiles en cuentas de
  servicio.
domain: cybersecurity
subdomain: red-teaming
tags:
- red-team
- simulacion-de-adversarios
- mitre-attack
- explotacion
- posexplotacion
- kerberoasting
- active-directory
- acceso-a-credenciales
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1003
---
# Realización de Ataque Kerberoasting

> **Aviso Legal:** Esta habilidad está destinada únicamente a pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no sean de tu propiedad o para los que no tengas permiso por escrito para probar es ilegal y puede infringir las leyes sobre delitos informáticos.

## Descripción General

Kerberoasting es una técnica de posexplotación que apunta a cuentas de servicio en Active Directory solicitando tickets Kerberos TGS (Ticket Granting Service) para cuentas que tienen configurados nombres principales de servicio (SPN). Estos tickets se cifran con el hash NTLM de la cuenta de servicio, lo que permite descifrarlos por fuerza bruta sin conexión y sin generar eventos de inicio de sesión fallidos. Es una de las rutas de escalada de privilegios más comunes en entornos de AD porque cualquier usuario del dominio puede solicitar tickets TGS.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen el ataque de Kerberoasting
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Mapeo a MITRE ATT&CK

- **T1558.003** - Steal or Forge Kerberos Tickets: Kerberoasting
- **T1087.002** - Account Discovery: Domain Account
- **T1069.002** - Permission Groups Discovery: Domain Groups

## Flujo de Trabajo

### Fase 1: Enumeración de SPN
1. Enumerar cuentas con SPN mediante consultas LDAP
2. Filtrar por cuentas de usuario (no cuentas de equipo)
3. Identificar cuentas con privilegios elevados (`adminCount=1`)
4. Priorizar cuentas con políticas de contraseñas débiles

### Fase 2: Solicitud de Tickets TGS
1. Solicitar tickets TGS para las cuentas con SPN identificadas
2. Extraer los datos del ticket en un formato descifrable (compatible con hashcat/john)
3. Asegurar que se solicite cifrado RC4 cuando sea posible (más fácil de descifrar)
4. Documentar todos los tickets solicitados

### Fase 3: Descifrado Sin Conexión
1. Usar hashcat modo 13100 (Kerberos 5 TGS-REP etype 23) para tickets RC4
2. Usar hashcat modo 19700 (Kerberos 5 TGS-REP etype 17) para AES-128
3. Usar hashcat modo 19800 (Kerberos 5 TGS-REP etype 18) para AES-256
4. Aplicar diccionarios y reglas dirigidas según la política de contraseñas

### Fase 4: Validación de Credenciales
1. Validar las credenciales descifradas contra el dominio
2. Evaluar el nivel de acceso de las cuentas comprometidas
3. Mapear las cuentas a rutas de ataque en BloodHound
4. Documentar para el informe del ejercicio

## Herramientas y Recursos

| Herramienta | Propósito | Plataforma |
|-------------|-----------|------------|
| Rubeus | Kerberoasting y manipulación de tickets | Windows (.NET) |
| Impacket GetUserSPNs.py | Kerberoasting remoto | Linux/Python |
| PowerView | Enumeración de SPN | Windows (PowerShell) |
| hashcat | Descifrado de contraseñas sin conexión | Multiplataforma |
| John the Ripper | Descifrado de contraseñas sin conexión | Multiplataforma |

## Indicadores de Detección

- Event ID 4769: Solicitud de ticket de servicio Kerberos con cifrado RC4 (`0x17`)
- Solicitudes TGS anómalas desde una sola cuenta en un corto período de tiempo
- Solicitudes TGS para servicios a los que el usuario normalmente no accede
- Cuentas SPN señuelo (honeypot) con alertas ante solicitudes de tickets

## Criterios de Validación

- [ ] Cuentas SPN enumeradas y documentadas
- [ ] Tickets TGS extraídos en formato descifrable
- [ ] Descifrado sin conexión intentado con los diccionarios apropiados
- [ ] Credenciales descifradas validadas
- [ ] Nivel de acceso de las cuentas comprometidas evaluado
