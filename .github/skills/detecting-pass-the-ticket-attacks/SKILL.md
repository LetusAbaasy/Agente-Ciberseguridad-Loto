---
name: detección-de-ataques-pass-the-ticket
description: Detecta ataques Pass-the-Ticket (PtT) de Kerberos analizando los Event IDs 4768, 4769 y 4771 de Windows en busca de patrones anómalos de uso de tickets, con consultas de detección para Splunk y Elastic SIEM. Úsalo al investigar incidentes que involucren tickets de Kerberos robados o reproducidos, crear reglas de detección o consultas de caza de amenazas para abuso de tickets, o validar la cobertura de monitoreo del SOC para técnicas de robo de credenciales.
domain: ciberseguridad
subdomain: detección-de-amenazas
tags:
- kerberos
- pass-the-ticket
- active-directory
- splunk
- elastic
- robo-de-credenciales
- seguridad-windows
d3fend_techniques:
- Token Binding
- Execution Isolation
- Restore Access
- Application Protocol Command Analysis
- Process Termination
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-06
- ID.RA-05
mitre_attack:
- T1078
- T1190
- T1059
- T1003
- T1110
---

# Detección de Ataques Pass-the-Ticket

## Visión General

Pass-the-Ticket (PtT) es una técnica de robo de credenciales (MITRE ATT&CK T1550.003) en la que los adversarios roban tickets de Kerberos (TGT o TGS) de un sistema y los reproducen en otro para autenticarse sin conocer la contraseña del usuario. Esta habilidad enseña a detectar ataques PtT correlacionando los Event IDs de seguridad de Windows 4768 (solicitud de TGT), 4769 (solicitud de TGS) y 4771 (fallo de preautenticación) en busca de anomalías como reutilización de tickets entre distintos hosts, degradaciones de cifrado a RC4 y volúmenes inusuales de solicitudes de tickets de servicio.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar ataques pass-the-ticket
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Controlador de Dominio de Windows con política de auditoría avanzada habilitada (Audit Kerberos Authentication Service, Audit Kerberos Service Ticket Operations)
- Splunk o Elastic SIEM ingiriendo registros de eventos de seguridad de Windows
- Sysmon desplegado en los endpoints para telemetría complementaria de procesos
- Python 3.8+ con la biblioteca `requests`

## Pasos

1. Habilitar el registro de auditoría de Kerberos en los Controladores de Dominio mediante directiva de grupo (GPO)
2. Reenviar los Event IDs 4768, 4769 y 4771 a la plataforma SIEM
3. Desplegar reglas de detección para degradación de cifrado RC4 (TicketEncryptionType 0x17)
4. Crear una regla de correlación para la reutilización de tickets desde múltiples direcciones IP de origen
5. Establecer una línea base del volumen normal de solicitudes TGS por usuario/host
6. Alertar sobre anomalías de desviación estándar en los patrones de solicitud de tickets
7. Investigar los eventos marcados enriqueciéndolos con información de Active Directory

## Salida Esperada

Informe JSON que contenga indicadores de PtT detectados, incluyendo solicitudes de tickets anómalas, degradaciones a RC4, eventos de reutilización de tickets entre hosts y usuarios con puntuación de riesgo mapeados a técnicas de MITRE ATT&CK.
