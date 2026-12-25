---
name: analizando-cabeceras-de-correo-para-investigacion-de-phishing
description: Parse y analizar cabeceras de correo (cadena Received, Return-Path, Message-ID)
  para rastrear el origen verdadero de un correo phishing y validar SPF, DKIM, y DMARC.
  Los resultados confirman o descartan el spoofing del remitente. Úsalo cuando se triage
  un correo sospechoso, se investiga un incidente de phishing, o se verifica si el dominio
  del remitente fue spoofed.
domain: ciberseguridad
subdomain: forense-digital
tags:
- forense
- analisis-de-correo
- phishing
- spf
- dkim
- dmarc
- analisis-de-cabeceras
atlas_techniques:
- AML.T0052
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1566.001
- T1566.002
- T1598.003
mitre_f3:
  tactics:
  - reconocimiento
  - acceso-inicial
  - stealth
  - desarrollo-de-recursos
  techniques:
  - id: T1598
    nombre: Phishing para información
    táctica: reconocimiento
    fuente: attack
  - id: T1660
    nombre: Phishing
    táctica: acceso-inicial
    fuente: attack
  - id: T1672
    nombre: Email Spoofing
    táctica: stealth
    fuente: attack
  - id: F1032
    nombre: Impersonar oficial
    táctica: acceso-inicial
    fuente: f3
  - id: T1583.001
    nombre: 'Adquirir infraestructura: dominios'
    táctica: desarrollo-de-recursos
    fuente: attack
  - id: F1020.002
    nombre: 'Crear materiales falsos: sitio web falso'
    táctica: desarrollo-de-recursos
    fuente: f3
---
# Análisis de Cabeceras de Correo para Investigación de Phishing

## Cuándo usarlo
- Cuando se investiga un correo phishing sospechoso para determinar su origen verdadero
- Para verificar la autenticidad del remitente y detectar spoofing de correo
- Durante respuesta a incidentes cuando un usuario ha hecho clic en un enlace phishing
- Cuando se rastrea la ruta de entrega y los servidores relay del correo sospechoso
- Para validar el alineamiento SPF, DKIM y DMARC para identificar falsificaciones

## Requisitos previos
- Cabeceras raw del mensaje sospechoso (formato EML o MSG)
- Conocimiento del protocolo SMTP y campos de cabecera de correo
- Acceso a herramientas de consulta DNS (dig, nslookup) para verificación SPF/DKIM/DMARC
- Herramientas de análisis de cabeceras de correo (MHA, conceptos de emailheaders.net)
- Python con bibliotecas para parseo de correos para análisis automatizado
- Acceso a plataformas de inteligencia de amenazas para verificación de reputación IP/dominio

## Flujo de trabajo

### Paso 1: Extrae Cabeceras Raw del Correo

```bash
# Export from Outlook: Open email > File > Properties > Internet Headers
# Export from Gmail: Open email > Three dots > Show original
# Export from Thunderbird: View > Message Source

# If working with EML file from forensic image
cp /mnt/evidence/Users/suspect/AppData/Local/Microsoft/Outlook/phishing_email.eml \
   /cases/case-2024-001/email/

# If working with PST file, extract individual messages
pip install pypff
python3 << 'PYEOF'
import pypff

pst = pypff.file()
pst.open("/cases/case-2024-001/email/outlook.pst")
root = pst.get_root_folder()

def extract_messages(folder, path=""):
    for i in range(folder.get_number_of_sub_messages()):
        msg = folder.get_sub_message(i)
        headers = msg.get_transport_headers()
        subject = msg.get_subject()
        if headers:
            filename = f"/cases/case-2024-001/email/msg_{i}_{subject[:30]}.txt"
            with open(filename, 'w') as f:
                f.write(headers)
    for i in range(folder.get_number_of_sub_folders()):
        extract_messages(folder.get_sub_folder(i))

extract_messages(root)
PYEOF
```

### Paso 2: Parsea la Cadena de Cabeceras de Correo

```bash
# Parse headers using Python email library
python3 << 'PYEOF'
import email
from email import policy

with open('/cases/case-2024-001/email/phishing_email.eml', 'r') as f:
    msg = email.message_from_file(f, policy=policy.default)

print("=== KEY HEADER FIELDS ===")
print(f"From:          {msg['From']}")
print(f"To:            {msg['To']}")
print(f"Subject:       {msg['Subject']}")
print(f"Date:          {msg['Date']}")
print(f"Message-ID:    {msg['Message-ID']}")
print(f"Reply-To:      {msg['Reply-To']}")
print(f"Return-Path:   {msg['Return-Path']}")
print(f"X-Mailer:      {msg['X-Mailer']}")
print(f"X-Originating-IP: {msg['X-Originating-IP']}")

print("\n=== RECEIVED HEADERS (bottom-up = chronological) ===")
received_headers = msg.get_all('Received')
if received_headers:
    for i, header in enumerate(reversed(received_headers)):
        print(f"\nHop {i+1}: {header.strip()}")

print("\n=== AUTHENTICATION RESULTS ===")
auth_results = msg.get_all('Authentication-Results')
if auth_results:
    for result in auth_results:
        print(result)

print(f"\nARC-Authentication-Results: {msg.get('ARC-Authentication-Results', 'Not present')}")
print(f"Received-SPF: {msg.get('Received-SPF', 'Not present')}")
print(f"DKIM-Signature: {msg.get('DKIM-Signature', 'Not present')}")
PYEOF
```

### Paso 3: Valida SPF, DKIM y DMARC Registrados

```bash
# Extract the envelope sender domain
SENDER_DOMAIN="example-corp.com"

# Check SPF record
dig TXT $SENDER_DOMAIN +short | grep "v=spf1"
# Example: "v=spf1 include:_spf.google.com include:sendgrid.net ~all"

# Check DKIM record (selector from DKIM-Signature header, e.g., "s=selector1")
DKIM_SELECTOR="selector1"
dig TXT ${DKIM_SELECTOR}._domainkey.${SENDER_DOMAIN} +short

# Check DMARC record
dig TXT _dmarc.${SENDER_DOMAIN} +short
# Example: "v=DMARC1; p=reject; rua=mailto:dmarc@example-corp.com; pct=100"

# Verify the sending IP against SPF
# Extract IP from first Received header
SENDING_IP="203.0.113.45"

# Manual SPF check using python
python3 << 'PYEOF'
import spf  # pip install pyspf

result, explanation = spf.check2(
    i='203.0.113.45',
    s='sender@example-corp.com',
    h='mail.example-corp.com'
)
print(f"SPF Result: {result}")
print(f"Explanation: {explanation}")
# Results: pass, fail, softfail, neutral, none, temperror, permerror
PYEOF

# Check if sending IP is in known malicious IP lists
# Query AbuseIPDB or VirusTotal
curl -s "https://api.abuseipdb.com/api/v2/check?ipAddress=${SENDING_IP}" \
   -H "Key: YOUR_API_KEY" -H "Accept: application/json" | python3 -m json.tool
```

### Paso 4: Analiza el Dominio del Remitente e Infraestructura

```bash
# WHOIS lookup on sender domain
whois $SENDER_DOMAIN | grep -iE '(registrar|creation|expiration|registrant|nameserver)'

# Check domain age (recently registered domains are suspicious)
# DNS record investigation
dig A $SENDER_DOMAIN +short
dig MX $SENDER_DOMAIN +short
dig NS $SENDER_DOMAIN +short

# Reverse DNS on sending IP
dig -x $SENDING_IP +short

# Check for lookalike/typosquatting domains
# Compare with legitimate domain using visual similarity
python3 << 'PYEOF'
import Levenshtein  # pip install python-Levenshtein

legitimate = "microsoft.com"
suspicious = "micr0soft.com"

distance = Levenshtein.distance(legitimate, suspicious)
ratio = Levenshtein.ratio(legitimate, suspicious)
print(f"Edit distance: {distance}")
print(f"Similarity ratio: {ratio:.2%}")
if ratio > 0.8:
    print("WARNING: Likely typosquatting/lookalike domain!")
PYEOF

# Check domain reputation on VirusTotal
curl -s "https://www.virustotal.com/api/v3/domains/${SENDER_DOMAIN}" \
   -H "x-apikey: YOUR_VT_API_KEY" | python3 -m json.tool

# Check if the Reply-To differs from From (common phishing indicator)
python3 -c "
import email
with open('/cases/case-2024-001/email/phishing_email.eml') as f:
    msg = email.message_from_file(f)
from_addr = email.utils.parseaddr(msg['From'])[1]
reply_to = email.utils.parseaddr(msg.get('Reply-To', msg['From']))[1]
if from_addr != reply_to:
    print(f'WARNING: From ({from_addr}) != Reply-To ({reply_to})')
else:
    print('From and Reply-To match')
"
```

### Paso 5: Examina el Cuerpo del Correo y Adjuntos

```bash
# Extract URLs from email body
python3 << 'PYEOF'
import email
import re
from email import policy

with open('/cases/case-2024-001/email/phishing_email.eml', 'r') as f:
    msg = email.message_from_file(f, policy=policy.default)

body = msg.get_body(preferencelist=('html', 'plain'))
if body:
    content = body.get_content()
    urls = re.findall(r'https?://[^\s<>"\']+', content)
    print("=== URLs FOUND IN EMAIL BODY ===")
    for url in set(urls):
        print(f"  {url}")

    # Check for URL obfuscation (display text != href)
    href_pattern = re.findall(r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', content, re.DOTALL)
    print("\n=== HYPERLINK ANALYSIS ===")
    for href, text in href_pattern:
        display_url = re.findall(r'https?://[^\s<]+', text)
        if display_url and display_url[0] != href:
            print(f"  MISMATCH: Display='{display_url[0]}' -> Actual='{href}'")

# Extract and hash attachments
print("\n=== ATTACHMENTS ===")
for part in msg.walk():
    if part.get_content_disposition() == 'attachment':
        filename = part.get_filename()
        content = part.get_payload(decode=True)
        import hashlib
        sha256 = hashlib.sha256(content).hexdigest()
        print(f"  File: {filename}, Size: {len(content)}, SHA-256: {sha256}")
        with open(f'/cases/case-2024-001/email/attachments/{filename}', 'wb') as af:
            af.write(content)
PYEOF

# Submit attachment hashes to VirusTotal
# Submit URLs to URLhaus or PhishTank for reputation check
```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| SPF (Sender Policy Framework) | Registro DNS que especifica los servidores de correo autorizados para un dominio |
| DKIM (DomainKeys Identified Mail) | Firma criptográfica que verifica la integridad del contenido del correo |
| DMARC | Marco de política que combina SPF y DKIM para autenticación del remitente |
| Cabeceras Received | Cabeceras añadidas por servidores que muestran cada salto en la cadena de entrega (lectura desde abajo hacia arriba) |
| Return-Path | Dirección del remitente envuelta usada para mensajes de rechazo; puede diferir de la dirección visible |
| Message-ID | Identificador único asignado por el servidor de correo origen |
| X-Originating-IP | Dirección IP original del remitente (añadida por algunos servicios de correo) |
| Falsificación de cabeceras | Los atacantes pueden falsificar From, Reply-To y otras cabeceras, pero no las cadenas Received |

## Herramientas & Sistemas

| Herramienta | Propósito |
|------|---------|
| MXToolbox | Analizador en línea de cabeceras de correo y consulta DNS |
| dig/nslookup | Consultas de registro DNS para verificación SPF, DKIM, DMARC |
| pyspf | Biblioteca Python para validación del registro SPF |
| dkimpy | Biblioteca Python para verificación de firmas DKIM |
| PhishTool | Plataforma especializada para análisis de correos phishing |
| VirusTotal | Servicio de verificación de reputación de URLs y archivos |
| AbuseIPDB | Base de datos de reputación de direcciones IP |
| whois | Consulta de información de registro de dominios |

## Escenarios comunes

**Escenario 1: Fraude de CEO / Compromiso de Correo Empresarial**
El correo afirma ser del CEO, pero Reply-To apunta a una dirección Gmail, SPF falla porque la IP de envío no está autorizada para el dominio spoofed, DKIM falta y el dominio es un lookalike (ceo-company.com vs company.com).

**Escenario 2: Phishing para recolección de credenciales**
El correo contiene un enlace que muestra "login.microsoft.com" pero href apunta a un dominio parecido, el adjunto es un archivo HTML con una página falsa de inicio de sesión y JavaScript para exfiltración de credenciales, el dominio del remitente fue registrado hace 3 días.

**Escenario 3: Entrega de malware mediante adjuntos**
Correo con un adjunto de documento Office que contiene macros, el dominio del remitente pasa SPF pero la cuenta fue comprometida, la firma DKIM es válida (enviado desde infraestructura legítima), el hash SHA-256 del adjunto coincide con malware conocido en VirusTotal.

**Escenario 4: Phishing dirigido usando servicio legítimo**
El atacante usa un servicio de marketing de correo legítimo para enviar phishing, SPF y DKIM pasan porque el servicio está autorizado, el phishing está en el contenido no en la infraestructura, requiere análisis de URL y contenido más allá de la autenticación de cabeceras.

## Formato de salida

```
Email Header Analysis Report:
  Subject:     "Urgent: Invoice Payment Required"
  From:        accounting@examp1e-corp.com (SPOOFED)
  Reply-To:    payments.urgent@gmail.com (MISMATCH)
  Return-Path: <bounce@mail-server.xyz>
  Date:        2024-01-15 09:23:45 UTC

  Delivery Path (4 hops):
    Hop 1: mail-server.xyz [203.0.113.45] -> relay1.isp.com
    Hop 2: relay1.isp.com -> mx.target-company.com
    Hop 3: mx.target-company.com -> internal-filter.target.com
    Hop 4: internal-filter.target.com -> mailbox

  Authentication:
    SPF:    FAIL (203.0.113.45 not authorized for examp1e-corp.com)
    DKIM:   NONE (no signature present)
    DMARC:  FAIL (p=none, no enforcement)

  Indicators of Phishing:
    - Lookalike domain (examp1e-corp.com vs example-corp.com, 96% similar)
    - From/Reply-To mismatch
    - Domain registered 2 days before email sent
    - URL in body points to credential harvesting page
    - Attachment: invoice.xlsm (SHA-256: a3f2...) - Known malware on VT

  Risk Level: HIGH
```