---
name: detección-de-falsificación-de-golden-ticket
description: Detecta la falsificación de Golden Ticket de Kerberos (por ejemplo, tickets falsificados con Mimikatz) analizando
  el Event ID 4769 de Windows en busca de degradaciones de cifrado RC4 (0x17), duraciones anormales de tickets
  y anomalías de la cuenta krbtgt mediante consultas en Splunk y Elastic SIEM. Úsalo al investigar
  presuntos tickets Kerberos falsificados o robo de credenciales krbtgt en Active Directory.
domain: ciberseguridad
subdomain: detección-de-amenazas
tags:
- golden-ticket
- kerberos
- active-directory
- mimikatz
- splunk
- robo-de-credenciales
- seguridad-windows
d3fend_techniques:
- Token Binding
- Restore Access
- Reissue Credential
- Decoy User Credential
- Authentication Cache Invalidation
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

# Detección de Falsificación de Golden Ticket

## Visión General

Un ataque de Golden Ticket (MITRE ATT&CK T1558.001) consiste en falsificar un Ticket Granting Ticket (TGT) de Kerberos usando el hash NTLM de la cuenta `krbtgt`, otorgando acceso sin restricciones a cualquier servicio en el dominio de Active Directory. Esta habilidad detecta el uso de Golden Tickets analizando el Event ID 4769 para el tipo de cifrado RC4 (`0x17`) en entornos que exigen AES, identificando tickets con tiempos de vida anormales que exceden la política del dominio, correlacionando solicitudes TGS sin sus correspondientes solicitudes TGT (Event ID 4768) y detectando anomalías en la antigüedad de la contraseña de `krbtgt`.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar falsificación de Golden Ticket
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Controlador de Dominio de Windows con registro de auditoría de Kerberos habilitado
- Splunk o Elastic SIEM ingiriendo registros de eventos de seguridad de Windows
- Python 3.8+ para análisis de registros de eventos fuera de línea
- Conocimiento de la política de cifrado Kerberos del dominio (AES frente a RC4)

## Pasos

1. Auditar la política de cifrado Kerberos del dominio para establecer una línea base solo con AES
2. Reenviar los Event IDs 4768 y 4769 a la plataforma SIEM
3. Detectar cifrado RC4 (`0x17`) en solicitudes TGS donde se exige AES
4. Identificar solicitudes TGS sin solicitudes TGT correspondientes (indicador de ticket falsificado)
5. Alertar sobre duraciones de ticket que excedan la política de dominio `MaxTicketAge`
6. Monitorear la antigüedad de la contraseña y la fecha de último restablecimiento de la cuenta `krbtgt`
7. Correlacionar hallazgos con contexto de host/usuario para puntuación de riesgo

## Salida Esperada

Informe JSON con indicadores de Golden Ticket incluyendo degradaciones a RC4, solicitudes TGS huérfanas, duraciones anormales de tickets y alertas con puntuación de riesgo mapeadas a técnicas de MITRE ATT&CK.
