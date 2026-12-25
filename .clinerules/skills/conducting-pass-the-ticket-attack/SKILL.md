---
name: conducting-pass-the-ticket-attack
description: Realizar un ataque Pass-the-Ticket (PtT) para moverse lateralmente extrayendo los boletos Kerberos TGT/TGS de la memoria LSASS en una máquina comprometida y inyectándolos en otra sesión para impersonar al propietario del boleto sin conocer su contraseña. Utilizar durante pruebas autorizadas de post-exploitación para moverse lateralmente o elevar el acceso mediante boletos Kerberos robados, o para validar la detección de robo y reutilización de boletos Kerberos.
domain: cybersecurity
subdomain: red-teaming
tags:
- red-team
- adversary-simulation
- mitre-attack
- exploitation
- post-exploitation
- kerberos
- pass-the-ticket
- lateral-movement
d3fend_techniques:
- Token Binding
- Execution Isolation
- Restore Access
- Application Protocol Command Analysis
- Process Termination
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1550.003
- T1558.003
- T1078
---
# Realizar Ataque Pass-the-Ticket

> **Aviso Legal:** Esta habilidad es para pruebas de seguridad autorizadas y fines educativos únicamente. Su uso no autorizado contra sistemas a los que no posees o no tienes permiso escrito para probar es ilegal y puede violar leyes sobre fraude informático.

## Visión General

Pass-the-Ticket (PtT) es una técnica de movimiento lateral que utiliza boletos Kerberos robados (TGT o TGS) para autenticarse en servicios sin conocer la contraseña del usuario. Al extraer los boletos Kerberos de la memoria (LSASS) en una máquina comprometida, un atacante puede inyectar esos boletos en su propia sesión para impersonar al propietario del boleto y acceder a recursos como ese usuario.

## Cuándo Usarlo

- Cuando se realizan evaluaciones de seguridad que implican realizar un ataque Pass-the-Ticket
- Cuando se siguen procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Cuando se realizan pruebas de seguridad programadas o auditorías
- Cuando se validan controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Mapeo MITRE ATT&CK

- **T1550.003** - Usar material alternativo de autenticación: Pass the Ticket
- **T1003.001** - Dumping de credenciales del sistema operativo: Memoria LSASS
- **T1558** - Robo o falsificación de boletos Kerberos
- **T1021.002** - Servicios remotos: SMB/Compartidos administrativos de Windows

## Flujo de Trabajo

### Fase 1: Extracción del Boleto
1. Obtener acceso local como administrador en la estación de trabajo objetivo
2. Extraer boletos Kerberos desde la memoria LSASS usando Mimikatz o Rubeus
3. Exportar los boletos en formato .kirbi (Mimikatz) o base64 (Rubeus)
4. Identificar boletos de alto valor (TGTs de Domain Admin, tickets de servicio a sistemas críticos)

### Fase 2: Inyección del Boleto
1. Eliminar los boletos Kerberos existentes en la sesión del atacante
2. Importar o inyectar el boleto robado en la sesión actual
3. Verificar que el boleto esté cargado y sea válido
4. Acceder a recursos objetivo usando el boleto inyectado

### Fase 3: Movimiento Lateral
1. Acceder a sistemas remotos usando la identidad del boleto robado
2. Realizar acciones como el usuario impersonado
3. Recopilar credenciales adicionales de los sistemas accedidos
4. Documentar evidencia de movimiento lateral exitoso

## Herramientas y Recursos

| Herramienta | Propósito | Comando |
|-------------|----------|---------|
| Mimikatz    | Exportación/importación de boletos | sekurlsa::tickets /export, kerberos::ptt |
| Rubeus      | Dumping e inyección de boletos | dump, ptt, tgtdeleg |
| Impacket ticketConverter | Conversión entre formatos | ticketConverter.py ticket.kirbi ticket.ccache |
| Impacket psexec/smbexec | Ejecución remota con boleto | KRB5CCNAME=ticket.ccache psexec.py |

## Indicadores de Detección

- Evento ID 4768 con direcciones IP inusuales
- Evento ID 4769 con solicitudes de tickets de servicio desde hosts no esperados
- Uso de TGT desde una dirección IP diferente a la que emitió el TGT
- Varios autenticaciones desde el mismo boleto en diferentes estaciones de trabajo