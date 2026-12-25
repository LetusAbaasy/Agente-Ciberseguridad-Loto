---
name: investigacion-de-incidente-de-correo-de-phishing
description: 'Investiga incidentes de correo de phishing desde el reporte inicial del usuario hasta el análisis de encabezados, detonación de URLs/adjuntos, identificación de usuarios afectados y acciones de contención utilizando herramientas del SOC como Splunk, Microsoft Defender y plataformas de análisis en sandbox. Úsese cuando un correo de phishing reportado requiera una investigación completa del incidente para determinar su alcance e impacto.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- phishing
- respuesta-a-incidentes
- seguridad-de-correo
- splunk
- defender
- sandbox
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
- T1598
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  - stealth
  - positioning
  techniques:
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1672
    name: Email Spoofing
    tactic: stealth
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
---

# Investigación de Incidente de Correo de Phishing

## Cuándo utilizarlo

Utiliza esta habilidad cuando:
- Un usuario reporta un correo sospechoso mediante el botón de reporte de phishing o un ticket de soporte
- La pasarela de seguridad de correo marca un mensaje que eludió los filtros iniciales
- La detección automatizada identifica URLs de recolección de credenciales o archivos adjuntos maliciosos
- Una campaña de phishing dirigida a la organización requiere una evaluación de alcance

**No utilizar** para correos de spam o marketing sin intención maliciosa — redirígelos a la administración de correo para el ajuste de filtros.

## Requisitos previos

- Acceso a registros de la pasarela de correo (Proofpoint, Mimecast o Microsoft Defender for Office 365)
- Splunk o SIEM con ingesta de registros de correo (O365 Message Trace, registros de seguimiento de Exchange)
- Acceso a sandbox (Any.Run, Joe Sandbox o Hybrid Analysis) para la detonación de URLs/adjuntos
- Microsoft Graph API o Centro de administración de Exchange para búsquedas y purga de correos
- Claves de API de URLScan.io y VirusTotal

## Flujo de trabajo

### Paso 1: Extraer y Analizar los Encabezados del Correo

Obtén los encabezados completos del correo (archivo `.eml`) a partir del mensaje reportado:

```python
import email
from email import policy

with open("phishing_sample.eml", "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)

# Extract key headers
print(f"From: {msg['From']}")
print(f"Return-Path: {msg['Return-Path']}")
print(f"Reply-To: {msg['Reply-To']}")
print(f"Subject: {msg['Subject']}")
print(f"Message-ID: {msg['Message-ID']}")
print(f"X-Originating-IP: {msg['X-Originating-IP']}")

# Parse Received headers (bottom-up for true origin)
for header in reversed(msg.get_all('Received', [])):
    print(f"Received: {header[:120]}")

# Check authentication results
print(f"Authentication-Results: {msg['Authentication-Results']}")
print(f"DKIM-Signature: {msg.get('DKIM-Signature', 'NONE')[:80]}")
```

Verificaciones clave:
- **SPF**: ¿El dominio `Return-Path` coincide con la IP de envío? Busca `spf=pass` o `spf=fail`
- **DKIM**: ¿La firma es válida? `dkim=pass` confirma que el correo no fue modificado en tránsito
- **DMARC**: ¿El dominio `From` está alineado con los dominios SPF/DKIM? `dmarc=fail` indica suplantación

### Paso 2: Analizar URLs y Archivos Adjuntos

**Análisis de URLs:**

```python
import requests

# Submit URL to URLScan.io
url_to_scan = "https://evil-login.example.com/office365"
response = requests.post(
    "https://urlscan.io/api/v1/scan/",
    headers={"API-Key": "YOUR_KEY", "Content-Type": "application/json"},
    json={"url": url_to_scan, "visibility": "unlisted"}
)
scan_id = response.json()["uuid"]
print(f"Scan URL: https://urlscan.io/result/{scan_id}/")

# Check VirusTotal for URL reputation
import vt
client = vt.Client("YOUR_VT_API_KEY")
url_id = vt.url_id(url_to_scan)
url_obj = client.get_object(f"/urls/{url_id}")
print(f"VT Score: {url_obj.last_analysis_stats}")
client.close()
```

**Análisis de Adjuntos:**

```python
import hashlib

# Calculate file hashes
with open("attachment.docx", "rb") as f:
    content = f.read()
    md5 = hashlib.md5(content).hexdigest()
    sha256 = hashlib.sha256(content).hexdigest()

print(f"MD5: {md5}")
print(f"SHA256: {sha256}")

# Submit to MalwareBazaar for lookup
response = requests.post(
    "https://mb-api.abuse.ch/api/v1/",
    data={"query": "get_info", "hash": sha256}
)
print(response.json()["query_status"])
```

Envía el archivo o enlace a un sandbox (Any.Run o Joe Sandbox) para análisis dinámico de macros, ejecución de PowerShell y conexiones C2.

### Paso 3: Determinar el Alcance de la Campaña

Busca a todos los destinatarios del mismo correo de phishing en Splunk:

```spl
index=email sourcetype="o365:messageTrace"
(SenderAddress="attacker@evil-domain.com" OR Subject="Urgent: Password Reset Required"
 OR MessageId="<phishing-message-id@evil.com>")
earliest=-7d
| stats count by RecipientAddress, DeliveryStatus, MessageTraceId
| sort - count
```

Alternativamente, utiliza Microsoft Graph API:

```python
import requests

headers = {"Authorization": f"Bearer {access_token}"}
params = {
    "$filter": f"subject eq 'Urgent: Password Reset Required' and "
               f"receivedDateTime ge 2024-03-14T00:00:00Z",
    "$select": "sender,toRecipients,subject,receivedDateTime",
    "$top": 100
}
response = requests.get(
    "https://graph.microsoft.com/v1.0/users/admin@company.com/messages",
    headers=headers, params=params
)
messages = response.json()["value"]
print(f"Found {len(messages)} matching messages")
```

### Paso 4: Identificar Usuarios Afectados (Quién Hizo Clic)

Revisa los registros de proxy/web para detectar usuarios que visitaron la URL de phishing:

```spl
index=proxy dest="evil-login.example.com" earliest=-7d
| stats count, values(action) AS actions, latest(_time) AS last_access
  by src_ip, user
| lookup asset_lookup_by_cidr ip AS src_ip OUTPUT owner, category
| sort - count
| table user, src_ip, owner, actions, count, last_access
```

Verifica si se enviaron credenciales (solicitudes POST al dominio de phishing):

```spl
index=proxy dest="evil-login.example.com" http_method=POST earliest=-7d
| stats count by src_ip, user, url, status
```

### Paso 5: Acciones de Contención

**Purgar correos de todos los buzones:**

```powershell
# Microsoft 365 Compliance Search and Purge
New-ComplianceSearch -Name "Phishing_Purge_2024_0315" `
    -ExchangeLocation All `
    -ContentMatchQuery '(From:attacker@evil-domain.com) AND (Subject:"Urgent: Password Reset Required")'

Start-ComplianceSearch -Identity "Phishing_Purge_2024_0315"

# After search completes, execute purge
New-ComplianceSearchAction -SearchName "Phishing_Purge_2024_0315" -Purge -PurgeType SoftDelete
```

**Bloquear indicadores:**
- Añade el dominio remitente a la lista de bloqueo de la pasarela de correo
- Añade el dominio de la URL de phishing a la lista de bloqueo del proxy web
- Añade el hash del archivo adjunto a la lista de bloqueo de detección de endpoints
- Crea una entrada de DNS sinkhole para el dominio de phishing

**Restablecer credenciales comprometidas:**

```powershell
# Force password reset for impacted users
$impactedUsers = @("user1@company.com", "user2@company.com")
foreach ($user in $impactedUsers) {
    Set-MsolUserPassword -UserPrincipalName $user -ForceChangePassword $true
    Revoke-AzureADUserAllRefreshToken -ObjectId (Get-AzureADUser -ObjectId $user).ObjectId
}
```

### Paso 6: Documentar e Informar

Crea un informe del incidente con la cronología completa, IOCs, usuarios afectados y acciones de remediación tomadas.

```spl
| makeresults
| eval incident_id="PHI-2024-0315",
       reported_time="2024-03-15 09:12:00",
       sender="attacker@evil-domain[.]com",
       subject="Urgent: Password Reset Required",
       url="hxxps://evil-login[.]example[.]com/office365",
       recipients_count=47,
       clicked_count=5,
       credentials_submitted=2,
       emails_purged=47,
       passwords_reset=2,
       domains_blocked=1,
       disposition="True Positive - Credential Phishing Campaign"
| table incident_id, reported_time, sender, subject, url, recipients_count,
        clicked_count, credentials_submitted, emails_purged, passwords_reset, disposition
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **SPF (Sender Policy Framework)** | Registro DNS TXT que especifica qué servidores de correo están autorizados a enviar en nombre de un dominio |
| **DKIM** | DomainKeys Identified Mail — firma criptográfica que demuestra que el contenido del correo no fue alterado en tránsito |
| **DMARC** | Domain-based Message Authentication, Reporting, and Conformance — política que combina la alineación de SPF y DKIM |
| **Recolección de Credenciales** | Técnica de phishing mediante páginas falsas de inicio de sesión para capturar combinaciones de usuario y contraseña |
| **Compromiso de Correo Empresarial (BEC)** | Ataque de ingeniería social mediante correo ejecutivo comprometido o suplantado para cometer fraude financiero |
| **Message Trace** | Registro de O365/Exchange que muestra el enrutamiento del correo, el estado de entrega y las acciones de filtrado para análisis forense |

## Herramientas y Sistemas

- **Microsoft Defender for Office 365**: Plataforma de seguridad de correo con Safe Links, Safe Attachments y Threat Explorer para investigación
- **URLScan.io**: Servicio gratuito de análisis de URLs que captura capturas de pantalla, DOM, cookies y solicitudes de red
- **Any.Run**: Sandbox interactivo para detonar archivos y URLs maliciosas con análisis de comportamiento en tiempo real
- **Proofpoint TAP**: Panel de Targeted Attack Protection que muestra URLs en las que se hizo clic y amenazas entregadas por usuario
- **PhishTool**: Plataforma dedicada de análisis de correos de phishing que automatiza el parseo de encabezados y la extracción de IOCs

## Escenarios comunes

- **Phishing de Credenciales**: Página falsa de inicio de sesión de O365 — revisa el proxy en busca de solicitudes POST y fuerza restablecimientos de contraseña para quienes enviaron datos
- **Documento con Macros**: Documento Word con macro VBA — el sandbox muestra descarga por PowerShell; verifica la ejecución en los endpoints
- **Phishing por Código QR (Quishing)**: El correo contiene un código QR que enlaza a un sitio de robo de credenciales — decodifica el QR y envía la URL al sandbox
- **Secuestro de Hilos (Thread Hijacking)**: El atacante usa un buzón comprometido para responder en hilos existentes — verifica viajes imposibles o nuevas reglas de bandeja de entrada
- **Phishing de Correo de Voz**: Notificación falsa de buzón de voz con adjunto HTML — analiza el adjunto para identificar cadenas de redirección

## Formato de salida

```
PHISHING INCIDENT REPORT — PHI-2024-0315
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Reported:     2024-03-15 09:12 UTC by jsmith (Finance)
Sender:       attacker@evil-domain[.]com (SPF: FAIL, DKIM: NONE, DMARC: FAIL)
Subject:      Urgent: Password Reset Required
Payload:      Credential harvesting URL

IOCs:
  URL:        hxxps://evil-login[.]example[.]com/office365
  Domain:     evil-login[.]example[.]com (registered 2024-03-14, Namecheap)
  IP:         185.234.xx.xx (VT: 12/90 malicious)

Scope:
  Recipients: 47 users across Finance and HR departments
  Clicked:    5 users visited phishing URL
  Submitted:  2 users entered credentials (confirmed via POST in proxy logs)

Containment:
  [DONE] 47 emails purged via Compliance Search
  [DONE] Domain blocked on proxy and DNS sinkhole
  [DONE] 2 user passwords reset, sessions revoked
  [DONE] MFA enforced for both compromised accounts
  [DONE] Inbox rules audited — no forwarding rules found

Status:       RESOLVED — No evidence of lateral movement post-compromise
```
