---
name: conducting-phishing-incident-response
description: Respond to phishing incidents by analyzing reported emails, extracting indicators, sandboxing URLs/attachments, assessing credential compromise, quarantining malicious messages organization-wide, and remediating affected accounts. Use when investigating a reported phishing or credential-phishing email, a suspected spearphishing incident, or when a mailbox-wide purge and account remediation is needed.
domain: cybersecurity
subdomain: incident-response
tags:
- phishing-response
- email-security
- credential-compromise
- email-header-analysis
- mailbox-remediation
mitre_attack:
- T1566.001
- T1566.002
- T1204.002
- T1204.001
- T1114
- T1056.003
mitre_f3:
  tactics:
  - initial-access
  - reconnaissance
  - resource-development
  - positioning
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: positioning
    source: attack
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Respuesta a Incidentes de Phishing

## Cuándo Usar

- Un usuario reporta haber recibido un correo sospechoso mediante el botón de reporte de phishing o la caja de abuso
- La puerta de entrada de correo detecta un correo malicioso que bypassó las primeras filtraciones
- La inteligencia de amenazas indica una campaña activa de phishing dirigida a la organización
- Un usuario confirma que hizo clic en un enlace o abrió un archivo adjunto de un correo sospechoso
- Se han introducido credenciales en una página sospechosa

**No usar** para el fraude por correo electrónico (BEC) que involucra cuentas internas comprometidas; utilizar los procedimientos de respuesta a BEC, que se centran en la investigación de toma de control de cuentas.

## Requisitos Previos

- Puerta de entrada de correo con capacidad de rastreo y cuarentena de mensajes (Microsoft Defender for Office 365, Proofpoint, Mimecast)
- Acceso administrativo a Microsoft 365 o Google Workspace para búsqueda y purga de carpetas de correo
- Sandbox de malware para análisis de archivos adjuntos y URLs (ANY.RUN, Joe Sandbox, Hybrid Analysis)
- Herramientas de análisis de encabezados de correo (MXToolbox Header Analyzer, Google Admin Toolbox)
- Acceso al proveedor de identidad para la remediación de cuentas (Azure AD, Okta, Duo)
- Proceso de recepción de informes de phishing (caja dedicada o botón integrado)

## Flujo de Trabajo

### Paso 1: Recibir y Priorizar el Informe de Phishing

Evaluar el correo reportado para determinar si es malicioso:

- Extraer el correo como archivo .EML o .MSG (mantiene los encabezados)
- Analizar los encabezados del correo para determinar el remitente real, ruta de relaying y resultados de autenticación

```
Email Header Analysis Checklist:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Return-Path:     billing@spoofed-domain[.]com
From:            "IT Support" <support@corp-lookalike[.]com>
Reply-To:        attacker@gmail[.]com (different from From)
SPF:             FAIL (sender IP not authorized for domain)
DKIM:            FAIL (signature invalid)
DMARC:           FAIL (policy: none - no enforcement)
Received:        from mail.attacker-infra[.]net [45.33.x.x]
X-Originating-IP: 45.33.x.x
Message-ID:      <random@attacker-infra.net>
```

Criterios de clasificación:
- **Phishing Confirmado**: URL/adjunto malicioso, remitente falso, página de recolección de credenciales
- **Sospechoso**: Encabezados anómalos pero sin contenido malicioso confirmado
- **Spam/Mercadotecnia**: No deseado pero no malicioso
- **Legítimo**: No es un correo de phishing (informe falso)

### Paso 2: Analizar el Contenido Malicioso

Examinar URLs y archivos adjuntos en un entorno seguro:

**Análisis de URL:**
- Verificar la URL contra VirusTotal, URLscan.io y Google Safe Browsing
- Abrir la URL en un navegador sandbox para capturar la página destino
- Comprobar si la URL redirige a una página de recolección de credenciales
- Identificar el tipo de kit de phishing (clon de Microsoft 365, clon de Okta, genérico)
- Determinar si la página de phishing sigue activa

**Análisis de Archivos Adjuntos:**
- Calcular el hash del archivo (SHA-256) y verificarlo en VirusTotal
- Detonar en sandbox (ANY.RUN, Joe Sandbox)
- Analizar el documento para macros (olevba para archivos Office)
- Comprobar por exploits incrustados (exploitación de CVE en analizadores de documentos)

### Paso 3: Determinar el Alcance del Impacto

Identificar a todos los destinatarios y evaluar quién interactuó con el correo de phishing:

```
Scope Assessment:
━━━━━━━━━━━━━━━━
Total Recipients:     47 users
Delivered to Inbox:   38 users (9 caught by email gateway)
Opened Email:         24 users (email tracking pixel data)
Clicked Link:         8 users (proxy/firewall logs)
Entered Credentials:  3 users (phishing page submitted form data)
Opened Attachment:    2 users (EDR process execution telemetry)
```

Métodos de búsqueda:
- Microsoft 365: Usar Threat Explorer o Content Search para encontrar todas las instancias del correo
- Google Workspace: Usar Admin Console > Herramienta de investigación para búsqueda de mensajes
- Registros de proxy: Buscar conexiones a la URL de phishing desde IPs internas
- EDR: Buscar ejecución del hash del archivo adjunto en todos los endpoints

### Paso 4: Contener la Amenaza

Ejecutar acciones de contención basadas en la evaluación del impacto:

**Contención de Correo:**
- Purgar el correo de phishing de todas las carpetas de correo usando Microsoft 365 Content Search y Purge o Google Workspace Admin delete
- Bloquear el dominio remitente en la puerta de entrada de correo
- Añadir la URL de phishing a la lista de bloqueo del proxy web
- Añadir el hash del archivo adjunto a las listas de bloqueo de la puerta de entrada de correo y EDR

**Contención de Cuentas (para usuarios que introdujeron credenciales):**
- Forzar reinicio de contraseña inmediatamente
- Revocar todas las sesiones activas y tokens OAuth
- Habilitar o revalidar el registro de MFA
- Revisar reglas de carpeta de correo para reglas de redirección creadas por el atacante
- Comprobar por concesiones no autorizadas de aplicaciones OAuth
- Revisar actividad reciente de inicio de sesión por ubicaciones sospechosas

```powershell
# Microsoft 365: Revoke sessions and reset password
Connect-AzureAD
Revoke-AzureADUserAllRefreshToken -ObjectId "user@corp.com"
Set-AzureADUserPassword -ObjectId "user@corp.com" -ForceChangePasswordNextLogin $true

# Check for mailbox forwarding rules
Get-InboxRule -Mailbox "user@corp.com" | Where-Object {$_.ForwardTo -or $_.RedirectTo}

# Remove suspicious forwarding rules
Remove-InboxRule -Mailbox "user@corp.com" -Identity "Rule Name"
```

### Paso 5: Eliminar y Recuperar

Eliminar todas las huellas del ataque de phishing:

- Confirmar que la purga del correo se completó con éxito en todas las carpetas
- Verificar que las cuentas comprometidas han sido seguras (contraseña cambiada, sesiones revocadas, MFA verificado)
- Eliminar cualquier malware instalado mediante archivos adjuntos de phishing en endpoints afectados
- Monitorear cuentas comprometidas durante 72 horas para signos de acceso no autorizado continuo
- Comprobar por exfiltración de datos desde cuentas comprometidas durante el período de exposición

### Paso 6: Acciones Post-Incidente

Fortalecer defensas contra ataques similares de phishing:

- Reportar la URL de phishing a Google Safe Browsing y Microsoft SmartScreen
- Presentar el dominio de phishing para su retirada mediante el contacto de abuso del registrador de dominios
- Actualizar reglas de filtrado en la puerta de entrada de correo basadas en técnicas de evasión observadas
- Enviar notificación de seguridad dirigida a los usuarios afectados
- Actualizar el programa de simulación de phishing para incluir la técnica observada

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Phishing Dirigido (Spear Phishing)** | Ataque de phishing dirigido a un individuo o organización específica usando contenido personalizado |
| **Recolección de Credenciales** | Técnica de phishing que imita una página de inicio de sesión legítima para capturar nombres de usuario y contraseñas |
| **SPF (Sender Policy Framework)** | Protocolo de autenticación de correo que especifica qué servidores de correo están autorizados a enviar correo por un dominio |
| **DKIM (DomainKeys Identified Mail)** | Método de autenticación de correo usando firmas criptográficas para verificar que el correo no fue alterado en tránsito |
| **DMARC** | Marco de políticas que utiliza SPF y DKIM para determinar la autenticidad del correo y instruye a los receptores sobre cómo manejar fallas |
| **Phishing de Consentimiento OAuth** | Ataque que engaña a los usuarios para que otorguen acceso a aplicaciones OAuth maliciosas a su correo y datos |
| **Encabezado de Correo** | Metadatos incrustados en cada correo que contienen información de ruteo, autenticación y remitente usada para análisis forense |

## Herramientas y Sistemas

- **Microsoft Defender for Office 365**: Protección contra amenazas de correo con Threat Explorer para investigación y purga automatizada
- **Proofpoint TAP (Targeted Attack Protection)**: Plataforma de seguridad de correo con reescritura de URLs y sandboxing de archivos adjuntos
- **URLscan.io**: Servicio en línea que escanea URLs y captura pantallazos de páginas de phishing para evidencia
- **PhishTool**: Plataforma de análisis de phishing que automatiza el análisis de encabezados, inspección de URLs e extracción de IOCs
- **GoPhish**: Plataforma open-source de simulación de phishing para pruebas de concienciación de seguridad

## Escenarios Comunes

### Escenario: Phishing por Credenciales en Microsoft 365 mediante Código QR

**Contexto**: Los usuarios reportan un correo que afirma ser del departamento de TI y requiere re-enrolamiento de MFA. El correo contiene un código QR que redirige a una página convincente de inicio de sesión clonada de Microsoft 365 alojada en un sitio WordPress comprometido.

**Enfoque:**
1. Escanear el código QR en un sandbox para extraer la URL
2. Analizar la página de phishing: captura credenciales y tokens MFA (ataque Adversary-in-the-Middle)
3. Buscar todos los destinatarios mediante búsqueda en la puerta de entrada de correo usando el asunto y remitente como criterios
4. Cruzar con registros de proxy para identificar usuarios que visitaron la URL de phishing
5. Forzar reinicio de contraseña y revocar sesiones para todos los usuarios que visitaron la URL
6. Purgar el correo de todas las carpetas y bloquear el dominio remitente
7. Notificar a los usuarios sobre la campaña específica con ejemplos visuales del correo de phishing

**Errores Comunes:**
- No verificar la capacidad de Adversary-in-the-Middle (AiTM) que captura tokens de sesión incluso con MFA
- Solo reiniciar contraseñas sin revocar sesiones activas (el atacante mantiene acceso mediante cookies de sesión robadas)
- No buscar reglas de redirección creadas por el atacante después de comprometer una cuenta
- Omitir phishing mediante códigos QR (quishing) porque las herramientas de escaneo de URLs no pueden decodificar imágenes de código QR

## Formato de Salida

```
PHISHING INCIDENT RESPONSE REPORT
===================================
Incident:          INC-2025-1602
Date Reported:     2025-11-16T09:15:00Z
Reported By:       jdoe@corp.example.com
Classification:    Credential Phishing (AiTM)

EMAIL ANALYSIS
Subject:       "Action Required: MFA Re-enrollment"
Sender:        it-support@corp-security[.]com (spoofed)
SPF:           FAIL | DKIM: FAIL | DMARC: FAIL
Phishing URL:  hxxps://compromised-site[.]com/ms365/login
Phishing Type: Microsoft 365 AiTM credential harvester

IMPACT ASSESSMENT
Recipients:        47
Clicked Link:      8
Credentials Entered: 3 (confirmed via proxy POST data)

CONTAINMENT ACTIONS
[x] Email purged from all 47 mailboxes
[x] Phishing domain blocked at web proxy
[x] Sender domain blocked at email gateway
[x] 3 compromised accounts: passwords reset, sessions revoked
[x] Mailbox forwarding rules reviewed (1 malicious rule removed)
[x] OAuth app grants reviewed (no unauthorized grants found)

IOCs EXTRACTED
Domain:  corp-security[.]com
URL:     hxxps://compromised-site[.]com/ms365/login
IP:      104.21.x.x (Cloudflare-hosted)
Sender:  it-support@corp-security[.]com

RECOMMENDATIONS
1. Implement DMARC enforcement (p=reject) for corp domain
2. Deploy QR code scanning in email gateway
3. Send targeted awareness notification to all 47 recipients
4. Request domain takedown via registrar abuse contact
```