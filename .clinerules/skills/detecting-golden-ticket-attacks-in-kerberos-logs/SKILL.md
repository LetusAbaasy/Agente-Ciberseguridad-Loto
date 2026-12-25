---
name: detección-de-ataques-golden-ticket-en-registros-kerberos
description: Detecta ataques de Golden Ticket en Active Directory usando consultas Splunk y KQL
  contra registros de eventos de controladores de dominio, buscando anomalías en TGT de Kerberos
  como tipos de cifrado no coincidentes, duraciones de ticket imposibles, cuentas inexistentes
  y firmas PAC falsificadas. Úsalo al cazar falsificación de tickets Kerberos o persistencia
  basada en krbtgt (MITRE T1558.001) en entornos AD.
domain: ciberseguridad
subdomain: caza-de-amenazas
tags:
- caza-de-amenazas
- golden-ticket
- kerberos
- active-directory
- mitre-t1558-001
- abuso-de-credenciales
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

# Detección de Ataques Golden Ticket en Registros Kerberos

## Cuándo Usar

- Cuando el hash de la cuenta `KRBTGT` pueda haber sido comprometido mediante DCSync o extracción de `NTDS.dit`
- Al cazar tickets Kerberos falsificados usados para acceso persistente al dominio
- Tras una respuesta a incidentes que revele robo de credenciales a nivel de dominio
- Al investigar patrones de inicio de sesión imposibles (usuarios iniciando sesión desde múltiples ubicaciones simultáneamente)
- Durante la evaluación posterior a una brecha para determinar si hay Golden Tickets en uso

## Requisitos Previos

- Event IDs de seguridad de Windows 4768, 4769 y 4771 en controladores de dominio
- Conocimiento de la configuración de la política Kerberos (duración máxima de ticket, tipos de cifrado)
- Política de auditoría del controlador de dominio que habilite Kerberos Service Ticket Operations
- SIEM con capacidad para correlacionar eventos Kerberos en múltiples controladores de dominio

## Flujo de Trabajo

1. **Monitorear Solicitudes TGT (Event 4768)**: Rastrea las solicitudes al servicio de autenticación de Kerberos. Los Golden Tickets omiten por completo el intercambio AS-REQ/AS-REP, por lo que la ausencia de 4768 antes de 4769 es sospechosa.
2. **Detectar Anomalías en Tipos de Cifrado**: Los Golden Tickets suelen usar cifrado RC4 (`0x17`). Si tu dominio exige AES (`0x12`), cualquier TGT con RC4 es una señal de alerta. Monitorea `TicketEncryptionType` en el Event 4769.
3. **Verificar Anomalías en la Duración del Ticket**: La duración predeterminada del TGT Kerberos es de 10 horas con renovación de 7 días. Los Golden Tickets pueden falsificarse con duraciones de 10 años. Detecta tickets con duraciones que excedan la política.
4. **Cazar SIDs Inexistentes**: Los Golden Tickets pueden incluir SIDs arbitrarios (incluyendo cuentas o grupos inexistentes). Correlaciona las solicitudes TGS con el inventario conocido de SIDs de AD.
5. **Detectar TGS sin TGT Previo**: Cuando aparece un ticket de servicio (4769) sin una solicitud TGT previa (4768) desde la misma IP/cuenta, puede indicar un Golden Ticket preexistente.
6. **Monitorear la Antigüedad de la Contraseña KRBTGT**: Rastrea cuándo se restableció `KRBTGT` por última vez. Si el hash de `KRBTGT` no ha cambiado desde un compromiso conocido, los Golden Tickets de ese período siguen siendo válidos.
7. **Validar Firmas PAC**: Con KB5008380+ y la aplicación de validación PAC, los controladores de dominio rechazan los PACs falsificados. Monitorea los fallos de Kerberos que indiquen errores de validación PAC.

## Consultas de Detección

### Splunk -- Cifrado RC4 en TGS de Kerberos
```spl
index=wineventlog EventCode=4769
| where TicketEncryptionType="0x17"
| where ServiceName!="krbtgt"
| stats count by TargetUserName ServiceName IpAddress TicketEncryptionType Computer
| where count > 5
| sort -count
```

### Splunk -- TGS sin TGT Previo
```spl
index=wineventlog (EventCode=4768 OR EventCode=4769)
| stats earliest(_time) as first_tgt by TargetUserName IpAddress EventCode
| eventstats earliest(eval(if(EventCode=4768, first_tgt, null()))) as tgt_time by TargetUserName IpAddress
| where EventCode=4769 AND (isnull(tgt_time) OR first_tgt < tgt_time)
| table TargetUserName IpAddress first_tgt tgt_time
```

### KQL -- Indicadores de Golden Ticket
```kql
SecurityEvent
| where EventID == 4769
| where TicketEncryptionType == "0x17"
| where ServiceName != "krbtgt"
| summarize Count=count() by TargetUserName, IpAddress, ServiceName
| where Count > 5
```

## Escenarios Comunes

1. **Golden Ticket Post-DCSync**: Tras extraer el hash de `KRBTGT`, el atacante falsifica un TGT con SID de Domain Admin, válido durante meses hasta que `KRBTGT` se rote dos veces.
2. **Degradación a RC4**: Golden Ticket falsificado con cifrado RC4 en un entorno solo AES, detectable por el desajuste del tipo de cifrado.
3. **Golden Ticket Entre Dominios**: TGT entre reinos falsificado para pivotar entre dominios/bosques de AD.
4. **Persistencia Tras Remediación**: Golden Tickets que sobreviven a restablecimientos de contraseñas porque `KRBTGT` solo se rotó una vez (tanto el hash actual como el anterior siguen siendo válidos).

## Formato de Salida

```
Hunt ID: TH-GOLDEN-[DATE]-[SEQ]
Suspected Account: [Account using forged ticket]
Source IP: [Client IP]
Target Service: [SPN accessed]
Encryption Type: [RC4/AES128/AES256]
Anomaly: [No prior TGT/RC4 in AES environment/Extended lifetime]
KRBTGT Last Reset: [Date]
Risk Level: [Critical]
```
