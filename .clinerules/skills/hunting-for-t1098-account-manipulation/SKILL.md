---
name: hunting-for-t1098-account-manipulation
description: Caza la manipulación de cuentas MITRE ATT&CK T1098 (creación de administradores fantasma, inyección de historial de SID, cambios de pertenencia a grupos y modificaciones de credenciales) analizando los ID de evento 4738, 4728, 4732, 4756, 4670 y 5136 del registro de eventos de seguridad de Windows. Úsese al investigar presunta persistencia de privilegios en Active Directory, tras detectar cambios anómalos en grupos o credenciales, o durante la respuesta a incidentes para rastrear la alteración de cuentas.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- t1098
- account-manipulation
- active-directory
- persistence
d3fend_techniques:
- Token Binding
- Restore Access
- Application Protocol Command Analysis
- Password Authentication
- Biometric Authentication
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1003
---
# Caza de Manipulación de Cuentas T1098

## Descripción General

MITRE ATT&CK T1098 (Account Manipulation) cubre las acciones del adversario para mantener o ampliar el acceso a cuentas comprometidas, incluyendo la adición de credenciales, modificación de pertenencia a grupos, inyección de historial de SID y creación de cuentas de administrador fantasma (shadow admin). Esta habilidad cubre la detección de estas técnicas mediante el análisis del registro de eventos de seguridad de Windows (Event IDs 4738, 4728, 4732, 4756, 4670, 5136), correlacionando cambios de pertenencia a grupos con indicadores de escalación de privilegios e identificando patrones anómalos de modificación de cuentas.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran buscar manipulación de cuentas T1098
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Registros de eventos de seguridad de Windows (formato EVTX) o acceso al SIEM
- Python 3.9+ con las bibliotecas `python-evtx`, `lxml`
- Comprensión de la estructura de grupos de Active Directory y arquitectura de SID
- Familiaridad con las subtécnicas de MITRE ATT&CK T1098

## Pasos

### Paso 1: Analizar Eventos de Modificación de Cuentas
Extraiga los Event IDs 4738 (cuenta de usuario modificada), 4728/4732/4756 (miembro agregado a grupos de seguridad) y 5136 (objeto de servicio de directorio modificado).

### Paso 2: Detectar Cambios en Grupos Privilegiados
Marque las incorporaciones a los grupos Domain Admins, Enterprise Admins, Schema Admins, Administrators y Backup Operators.

### Paso 3: Identificar Indicadores de Administrador Fantasma (Shadow Admin)
Detecte cuentas que reciben protección AdminSDHolder, asignación directa de privilegios o inyección de historial de SID.

### Paso 4: Correlacionar con la Línea de Tiempo del Ataque
Contraste los cambios de cuenta con eventos de autenticación para identificar el compromiso inicial y el establecimiento de persistencia.

## Salida Esperada

Informe JSON con los eventos de manipulación de cuentas detectados, cambios en grupos privilegiados, indicadores de administrador fantasma y correlación de la línea de tiempo.
