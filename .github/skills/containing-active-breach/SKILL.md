---
name: conteniendo-brechas-activas
description: 'Ejecuta estrategias de contención para detener operaciones activas del adversario y prevenir el movimiento lateral durante una brecha de seguridad confirmada. Implementa contención a corto y largo plazo mediante segmentación de red, aislamiento de endpoints, revocación de credenciales y modificaciones de control de acceso. Se activa para solicitudes que involucren contención de brechas, prevención del movimiento lateral, aislamiento de redes, contención de amenazas activas o respuesta de incidentes en vivo.

  '
domain: ciberseguridad
subdomain: respuesta-de-incidentes
tags:
- contencion-de-brechas
- movimiento-lateral
- aislamiento-de-red
- revocacion-de-credenciales
- respuesta-en-vivo
mitre_attack:
- T1486
- T1021.002
- T1078
- T1071.001
- T1570
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Conteniendo Brechas Activas

## Cuándo Usar

- Una intrusión confirmada está en curso con un adversario activo en la red
- Malware se está propagando lateralmente entre endpoints o servidores
- Una cuenta comprometida se está utilizando para acceso no autorizado a sistemas
- Se ha detectado cifrado de ransomware y se propaga activamente
- Un atacante ha establecido comunicaciones de comando y control desde hosts internos

**No usar** para limpieza post-incidente cuando el adversario ya no esté activo; utilizar en su lugar procedimientos de erradicación.

## Requisitos Previos

- Clasificación del incidente confirmada con severidad P1 o P2 desde la triage
- Acceso a consola EDR con capacidades de aislamiento de hosts (CrowdStrike Falcon, Microsoft Defender for Endpoint, SentinelOne)
- Acceso al firewall y switches de red para segmentación
- Acceso administrativo a Active Directory u proveedor de identidad para acciones de credenciales
- Autorización previa de contención documentada en el plan de respuesta de incidentes
- Plan de preservación de evidencias para evitar la destrucción de artefactos forenses durante la contención

## Flujo de Trabajo

### Paso 1: Evaluar el Alcance de Contención

Antes de tomar acciones de contención, mapee el alcance completo del compromiso para evitar una contención parcial que alerte al adversario:

- Identifique todos los hosts confirmadamente comprometidos mediante telemetría EDR y correlación SIEM
- Mapee rutas de movimiento lateral usando registros de autenticación (Windows Event ID 4624 Tipo 3 y Tipo 10)
- Identifique todas las credenciales comprometidas (verifique por pass-the-hash, Kerberoasting, DCSync)
- Determine canales C2 (intervalos de beacon, dominios, IPs, protocolos)
- Evalúe si el adversario tiene privilegios de administrador de dominio o equivalentes

```
Containment Scope Assessment:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Compromised Hosts:     5 (WKSTN-042, WKSTN-087, SRV-FILE01, SRV-DC02, WKSTN-103)
Compromised Accounts:  3 (jsmith, svc-backup, admin-tier0)
C2 Channels:           HTTPS beacon to 185.220.x.x every 60s ± 15% jitter
Lateral Movement:      PsExec via svc-backup, RDP via admin-tier0
Adversary Privilege:   Domain Admin (admin-tier0 compromised)
Data at Risk:          Finance share (\\SRV-FILE01\finance$) accessed
```

### Paso 2: Ejecutar Contención a Corto Plazo

Implemente acciones inmediatas para detener operaciones del adversario sin destruir evidencias:

**Contención de Red:**
- Aísle endpoints confirmadamente comprometidos mediante contención de red EDR (mantiene comunicación con el agente)
- Bloquee IPs y dominios C2 en firewall perimetral e internos DNS
- Implemente reglas de microsegmentación para prevenir comunicación entre hosts comprometidos
- Sinkhole dominios C2 en DNS interno para capturar intentos de conexión desde implantes no descubiertos

**Contención de Identidad:**
- Desactive cuentas de usuario comprometidas en Active Directory (no elimine; preserve el registro auditivo)
- Reinicie contraseñas de todas las cuentas comprometidas
- Revocar sesiones y tokens activos (Azure AD: `Revoke-AzureADUserAllRefreshToken`)
- Desactive la cuenta de servicio comprometida y rote sus credenciales
- Si se ha comprometido el administrador de dominio: doble-reinicie la contraseña KRBTGT (reiniciar dos veces, con 12 horas de diferencia)

**Contención de Endpoint:**
- Use EDR para terminar procesos maliciosos en hosts conteniados
- Bloquee hashes conocidos maliciosos en la política de prevención EDR
- Aisle muestras de malware identificadas
- Desactive servicios remotos (WinRM, RDP, SMB) en servidores críticos aún no comprometidos

### Paso 3: Ejecutar Contención a Largo Plazo

Implemente contención sostenible mientras continúa la investigación:

- Cree reglas de ACL de red que aislen el VLAN/subred comprometido permitiendo solo tráfico empresarial crítico
- Despliegue hosts de salto temporales para administradores acceder a sistemas conteniados para investigación
- Implemente monitoreo avanzado (captura completa de paquetes) en segmentos de red adyacentes a hosts comprometidos
- Active políticas de auditoría avanzadas en todos los controladores de dominio (4768, 4769, 4771 para ataques Kerberos)
- Despliegue tokens canarios y cuentas honeypot para detectar intentos del adversario por expandirse desde la contención

### Paso 4: Validar Efectividad de Contención

Confirme que las medidas de contención han detenido operaciones del adversario:

- Monitoree nuevas llamadas C2 desde cualquier host interno a infraestructura conocida del adversario
- Verifique nuevos intentos de movimiento lateral (autenticación fallida desde cuentas desactivadas)
- Verifique que hosts conteniados no puedan acceder a internet excepto mediante el canal del agente EDR
- Confirme que credenciales comprometidas generen fallos de autenticación
- Revise SIEM por cualquier nueva alerta coincidente con TTPs conocidos del adversario

```
Containment Validation Checklist:
[x] C2 beacon traffic ceased from all known compromised hosts
[x] Disabled accounts producing expected 4625 failure events (no new successes)
[x] Contained hosts unreachable via network scan from adjacent subnets
[x] No new hosts exhibiting IOCs from the initial compromise
[x] Honeypot account has not been accessed (adversary may be dormant)
[ ] Full packet capture running on finance VLAN (pending switch config)
```

### Paso 5: Preservar Evidencias Durante la Contención

La contención no debe destruir evidencia forense:

- Capture dumps de memoria desde hosts comprometidos antes de cualquier remediación (use WinPmem o Magnet RAM Capture)
- Recolecte datos volátiles: procesos en ejecución, conexiones de red, usuarios conectados, tareas programadas
- Exporte registros relevantes antes de que roten (Seguridad, Sistema, PowerShell, Sysmon)
- Capture tráfico de red entre hosts comprometidos e infraestructura C2
- Documente todas las acciones de contención con timestamps para el cronograma del incidente

### Paso 6: Comunicar Estado de Contención

Proporcione actualizaciones estructuradas al comandante de incidentes y partes interesadas:

- Efectividad actual de la contención (porcentaje de actividad adversaria detenida)
- Riesgos restantes (implantes no descubiertos, mecanismos de persistencia aún no identificados)
- Impacto empresarial de las acciones de contención (sistemas en línea, impacto a usuarios)
- Cronograma estimado para la fase de erradicación
- Necesidades de escalada (notificación a autoridades legales, activación de retainer externo IR)

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Contención a Corto Plazo** | Acciones inmediatas para detener operaciones activas del adversario; típicamente aislamiento de red y desactivación de credenciales |
| **Contención a Largo Plazo** | Medidas sostenibles que permiten continuar la investigación mientras previenen el reingreso del adversario |
| **Doble Reinicio KRBTGT** | Reiniciar la contraseña KRBTGT dos veces para invalidar todos los tickets Kerberos existentes, incluyendo golden tickets |
| **Contención de Red** | Función EDR que aisla un endpoint de toda comunicación de red excepto el canal de gestión del agente |
| **Movimiento Lateral** | Técnica del adversario de moverse desde un sistema comprometido a otro dentro de una red usando credenciales robadas o explotaciones |
| **Sinkholing C2** | Redirigir consultas DNS para dominios C2 hacia un servidor interno para prevenir comunicación del adversario y detectar víctimas adicionales |
| **Microsegmentación** | Controles de acceso de red granulares entre cargas de trabajo que limitan rutas de comunicación lateral |

## Herramientas y Sistemas

- **CrowdStrike Falcon**: Contención de endpoint con aislamiento de red en un clic, manteniendo la conectividad del agente
- **Microsoft Defender for Endpoint**: Consola de respuesta en vivo para acciones de contención remota y recolección de evidencias
- **Palo Alto Networks NGFW**: Reglas de firewall basadas en aplicaciones para bloqueo de tráfico C2 y microsegmentación
- **Velociraptor**: Herramienta open-source de monitoreo y respuesta de endpoint para recolección de artefactos durante la contención
- **BloodHound**: Mapeo de rutas de ataque Active Directory para identificar posibles rutas de movimiento lateral que el adversario podría explotar

## Escenarios Comunes

### Escenario: Propagación Lateral de Ransomware a través de SMB

**Contexto**: Alertas EDR en tres servidores de archivos mostrando cifrado rápido de archivos. El ransomware se propaga mediante SMB usando una cuenta de servicio comprometida del dominio.

**Enfoque**:
1. Aísle inmediatamente los tres servidores de archivos mediante contención de red EDR
2. Desactive la cuenta de servicio comprometida en Active Directory
3. Bloquee SMB (TCP 445) entre todos los VLANs de servidores en capa de switch de red
4. Implemente una GPO de emergencia deshabilitando el servicio de servidor SMB en endpoints no críticos
5. Capture memoria desde un servidor cifrado antes de que se reinicie
6. Busque el hash del binario de ransomware en todos los endpoints usando la caza de amenazas EDR

**Errores Comunes**:
- Apagar servidores inmediatamente, destruyendo evidencia volátil de memoria
- Solo desactivar la cuenta comprometida conocida sin verificar mecanismos de persistencia adicionales
- Restaurar desde respaldo antes de confirmar que el acceso del adversario ha sido completamente revocado