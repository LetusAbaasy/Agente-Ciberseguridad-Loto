---
name: respuesta-a-incidentes-de-ransomware
description: 'Ejecuta una respuesta estructurada ante incidentes de ransomware desde la detección hasta la contención, análisis forense, evaluación de descifrado, recuperación y endurecimiento post-incidente, cubriendo negociación de rescate, verificación de integridad de copias de seguridad y notificación regulatoria. Úsese al responder activamente a un brote de ransomware o infección de cripto-ransomware, o al decidir sobre el pago del rescate y pasos de contención.

  '
domain: cybersecurity
subdomain: incident-response
tags:
- ransomware
- recuperacion-de-cifrado
- restauracion-de-copias-de-seguridad
- negociacion-de-rescate
- guia-CISA
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1489
mitre_f3:
  tactics:
  - monetization
  - stealth
  - initial-access
  techniques:
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1017
    name: Conversion to Physical Monetary Instruments
    tactic: monetization
    source: f3
  - id: F1025.003
    name: 'Electronic Funds Transfer: Wire Transfer'
    tactic: monetization
    source: f3
  - id: T1070
    name: Indicator Removal
    tactic: stealth
    source: attack
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Respuesta a Incidentes de Ransomware

## Cuándo Usar

- Se ha detectado ransomware en ejecución o el cifrado de archivos está ocurriendo activamente
- Los usuarios reportan incapacidad para abrir archivos con extensiones desconocidas agregadas
- Se descubre una nota de rescate en uno o más sistemas
- El EDR detecta patrones masivos de modificación de archivos consistentes con comportamiento de cifrado
- La inteligencia de amenazas advierte sobre una campaña inminente de ransomware dirigida a la organización

**No usar** para incidentes generales de malware que no involucren cifrado de archivos o extorsión; use procedimientos de respuesta a incidentes de malware en su lugar.

## Requisitos Previos

- Playbook específico de respuesta a incidentes de ransomware revisado y aprobado por la dirección ejecutiva
- Estrategia de copias de seguridad fuera de línea probada y verificada con copias aisladas (*air-gapped*) o inmutables
- Contrato de retención de incidentes con una firma especializada en respuesta a ransomware (p. ej., Mandiant, CrowdStrike Services, Kroll)
- Asesoría legal previamente contratada para verificación de sanciones OFAC y notificación regulatoria
- Información de contacto de la aseguradora cibernética y detalles de cobertura de la póliza
- Capacidad de análisis de Bitcoin/criptomonedas o contratación de terceros para rastreo de pagos

## Flujo de Trabajo

### Paso 1: Detectar y Confirmar Ransomware

Valide que el incidente sea ransomware y determine la variante:

- Identifique el ransomware analizando el nombre de archivo de la nota de rescate, la extensión agregada a los archivos cifrados y el contenido de la nota
- Suba la nota de rescate y una muestra de archivo cifrado a ID Ransomware (`id-ransomware.malwarehunterteam.com`)
- Consulte `NoMoreRansom.org` para verificar si existen descifradores gratuitos disponibles
- Determine el método de despliegue del ransomware a partir de los registros de EDR/SIEM
- Identifique el grupo de ransomware (p. ej., LockBit, BlackCat/ALPHV, Royal, Akira, Play)

```
Ransomware Identification:
━━━━━━━━━━━━━━━━━━━━━━━━━
Variant:          LockBit 3.0 (Black)
Extension:        .lockbit3
Ransom Note:      README-LOCKBIT.txt
Tor Site:         lockbit[redacted].onion
Deployment:       Group Policy Object pushing ransomware.exe to all domain-joined systems
Initial Access:   VPN credential compromise (no MFA)
Dwell Time:       12 days
Data Exfiltration: Yes - 47GB uploaded to MEGA via rclone prior to encryption
```

### Paso 2: Contención Inmediata

Detenga la propagación del ransomware antes de evaluar el daño:

- **Prioridad 1**: Desconecte los segmentos de red afectados de la infraestructura central (retire el cable de red, no apague)
- **Prioridad 2**: Aísle inmediatamente todos los controladores de dominio si se sospecha un despliegue basado en GPO
- **Prioridad 3**: Deshabilite las cuentas comprometidas utilizadas para el despliegue
- **Prioridad 4**: Bloquee protocolos de movimiento lateral (SMB TCP/445, RDP TCP/3389, WinRM TCP/5985-5986)
- **Prioridad 5**: Preserve al menos un sistema cifrado encendido (no lo apague) para análisis forense de memoria
- **NO**: Apague los sistemas cifrados; manténgalos encendidos para preservar las claves de cifrado en memoria

### Paso 3: Evaluar el Daño y el Alcance

Cuantifique el impacto para fundamentar la recuperación y las decisiones de negocio:

- Cuente el número de sistemas cifrados (estaciones de trabajo, servidores, controladores de dominio)
- Determine qué sistemas y datos críticos para el negocio están afectados
- Verifique la integridad de las copias de seguridad: compruebe que no fueron cifradas, eliminadas ni corrompidas
- Evalúe si ocurrió exfiltración de datos (busque actividad de `rclone`, WinSCP, MEGA, almacenamiento en la nube)
- Determine el monto del rescate exigido y la fecha límite de pago
- Verifique las listas de sanciones OFAC para confirmar que el grupo de ransomware no es una entidad sancionada (pagar conlleva riesgo legal)

```
Impact Assessment:
Encrypted Systems:      187 of 340 endpoints (55%)
Encrypted Servers:      12 of 28 (43%) - includes 2 file servers, 1 database server
Domain Controllers:     2 of 3 encrypted
Backup Status:          Veeam repository intact (offline copy verified clean)
Data Exfiltration:      Confirmed - 47GB to MEGA (file listing under analysis)
Ransom Demand:          $2.5M in Bitcoin (72-hour deadline)
OFAC Screening:         LockBit - not currently sanctioned entity (verify with counsel)
```

### Paso 4: Matriz de Decisión de Recuperación

Evalúe las opciones de recuperación en consulta con legal, la dirección ejecutiva y el seguro cibernético:

| Opción | Ventajas | Desventajas | Recomendado Cuando |
|--------|----------|-------------|--------------------|
| Restaurar desde copia de seguridad | Sin pago, sin riesgo legal | El tiempo de recuperación puede ser de días | Hay copias de seguridad limpias disponibles |
| Descifrador gratuito | Sin pago, rápido | Disponibilidad poco frecuente | La variante tiene descifrador publicado |
| Negociar y pagar | Potencialmente más rápido | Sin garantía, riesgo legal, financia a actores de amenazas | Sin copias de seguridad, supervivencia del negocio en riesgo |
| Reconstruir desde cero | Entorno limpio | Plazo más largo, pérdida de datos | Copias comprometidas, disposición a aceptar pérdida de datos |

### Paso 5: Ejecutar la Recuperación

Implemente la estrategia de recuperación seleccionada:

**Si restaura desde copia de seguridad:**
1. Construya un segmento de red aislado y limpio para las operaciones de recuperación
2. Reconstruya primero los controladores de dominio desde medios limpios (NO restaure copias de DC más antiguas que el tiempo de permanencia)
3. Restablezca TODAS las contraseñas de usuario y cuentas de servicio antes de unir cualquier sistema al nuevo dominio
4. Restaure los servidores en orden de prioridad: autenticación, DNS, DHCP y luego aplicaciones críticas de negocio
5. Restaure las estaciones de trabajo mediante reinstalación de imagen (*reimaging*), no restauración a nivel de archivo
6. Restaure los datos desde copias verificadas limpias a los servidores de archivos reconstruidos
7. Reconecte a la red de producción únicamente tras la validación

**Si utiliza un descifrador:**
1. Pruebe el descifrador primero en un sistema no crítico
2. Descifre en orden de prioridad de negocio
3. Escanee todos los sistemas descifrados en busca de malware residual antes de reconectar

### Paso 6: Endurecimiento Post-Ransomware

Implemente controles para evitar recurrencias:

- Exija MFA en todo acceso remoto (VPN, RDP, portales en la nube)
- Implemente la estrategia de copias de seguridad 3-2-1-1-0 (3 copias, 2 tipos de medios, 1 externa, 1 inmutable, 0 errores)
- Despliegue listas blancas de aplicaciones en servidores
- Implemente segmentación de red entre las VLAN de estaciones de trabajo y servidores
- Habilite el grupo de seguridad *Protected Users* para cuentas privilegiadas
- Deshabilite la autenticación NTLM donde sea posible
- Despliegue LAPS (*Local Administrator Password Solution*) para cuentas de administrador local

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Doble Extorsión** | Táctica de ransomware que combina el cifrado de archivos con exfiltración de datos y amenaza de publicar los datos robados |
| **Copia de Seguridad Inmutable** | Almacenamiento de respaldo que no puede modificarse ni eliminarse durante un período de retención definido, protegiendo contra ransomware dirigido a copias |
| **Sanciones OFAC** | Restricciones de la Oficina de Control de Activos Extranjeros de EE. UU. que pueden prohibir pagos de rescate a entidades o jurisdicciones sancionadas |
| **Tiempo de Permanencia (Dwell Time)** | Días que el atacante estuvo presente antes de desplegar el ransomware; crítico para determinar qué copias de seguridad están limpias |
| **Ransomware-as-a-Service (RaaS)** | Modelo de negocio criminal donde los desarrolladores de ransomware arriendan su malware a afiliados que realizan los ataques |
| **Rclone** | Herramienta legítima de sincronización en la nube comúnmente abusada por operadores de ransomware para exfiltrar datos antes del cifrado |
| **Regla de Respaldo 3-2-1-1-0** | Estrategia de copias que requiere 3 copias, 2 tipos de medios, 1 fuera del sitio, 1 inmutable/aislada y 0 errores en pruebas de recuperación |

## Herramientas y Sistemas

- **ID Ransomware**: Servicio en línea para identificar la variante de ransomware a partir de la nota de rescate o muestra de archivo cifrado
- **NoMoreRansom.org**: Proyecto respaldado por Europol que ofrece herramientas gratuitas de descifrado para ciertas familias de ransomware
- **Veeam / Commvault**: Plataformas empresariales de respaldo con repositorios inmutables y recuperación instantánea de VM
- **KAPE**: Recolección rápida de triaje forense de sistemas cifrados para determinar acceso inicial y tiempo de permanencia
- **Cado Response**: Plataforma forense nativa de la nube para investigar ransomware que afecta infraestructura en la nube

## Escenarios Comunes

### Escenario: LockBit 3.0 mediante VPN Comprometida

**Contexto**: Atacantes comprometieron credenciales VPN (sin MFA), pasaron 12 días realizando reconocimiento, deshabilitaron el antivirus mediante GPO, exfiltraron 47 GB de datos y desplegaron LockBit 3.0 en el dominio mediante GPO a las 2:00 AM de un domingo.

**Enfoque**:
1. Desconecte todos los segmentos de red a nivel del switch central
2. Verifique la integridad de la copia de seguridad fuera de línea (repositorio Veeam en almacenamiento inmutable)
3. Preserve dos servidores cifrados encendidos para análisis forense de memoria
4. Active el contrato de respuesta a incidentes y contacte a la aseguradora cibernética
5. Inicie la recuperación en red aislada: reconstruya DC, restablezca todas las contraseñas, restaure en orden de prioridad
6. Realice investigación forense en paralelo para determinar el acceso inicial y toda la actividad del adversario

**Errores Comunes**:
- Restaurar desde copias de seguridad creadas durante los 12 días de permanencia (pueden contener puertas traseras)
- Pagar el rescate sin verificación OFAC y revisión legal
- Reconectar sistemas recuperados a la red de producción antes del restablecimiento completo de contraseñas
- No verificar si hubo exfiltración de datos, dejando a la organización expuesta a la amenaza de extorsión

## Formato de Salida

```
RANSOMWARE INCIDENT REPORT
===========================
Incident:           INC-2025-1892
Ransomware Family:  LockBit 3.0 (Black)
Date Detected:      2025-11-17T06:45:00Z
Initial Access:     VPN credential compromise (no MFA)
Dwell Time:         12 days

IMPACT SUMMARY
Encrypted Systems:  187 endpoints, 12 servers
Business Impact:    Full operations disruption
Data Exfiltrated:   47GB (finance, HR, legal documents)
Ransom Demand:      $2.5M BTC (72-hour deadline)
Backup Status:      Veeam immutable repository - CLEAN

RECOVERY APPROACH
Decision:           Restore from backup (no ransom payment)
Recovery Start:     2025-11-17T10:00:00Z
DC Rebuild:         Complete - 2025-11-17T18:00:00Z
Critical Systems:   Restored - 2025-11-18T12:00:00Z
Full Recovery:      Estimated 2025-11-21

CONTAINMENT TIMELINE
06:45 UTC - Ransomware detected by SOC analyst
07:00 UTC - Network segments disconnected
07:15 UTC - Incident commander activated IR plan
07:30 UTC - Backup integrity verification started
08:00 UTC - Memory forensics initiated on 2 live systems
10:00 UTC - Recovery operations commenced in clean room

POST-INCIDENT ACTIONS
1. MFA enforced on all VPN and remote access
2. 3-2-1-1-0 backup architecture implemented
3. Network segmentation between workstation/server VLANs
4. LAPS deployed for local administrator passwords
5. Regulatory notifications filed (GDPR 72-hour, state AG)
```
