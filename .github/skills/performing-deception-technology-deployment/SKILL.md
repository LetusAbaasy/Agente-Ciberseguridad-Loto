---
name: performing-deception-technology-deployment
description: 'Implementa tecnología de engaño, incluidos honeypots, honeytokens y sistemas
  señuelo, para detectar atacantes que han eludido las defensas perimetrales, proporcionando
  alertas de alta fidelidad con tasas de falsos positivos casi nulas. Utilícelo cuando los
  equipos del SOC necesiten una alerta temprana de movimiento lateral, abuso de credenciales
  o reconocimiento interno mediante el despliegue de trampas convincentes en toda la red.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- deception
- honeypot
- honeytoken
- canary
- lateral-movement
- detection
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
- T1021
---
# Implementación de tecnología de engaño

## Cuándo utilizarlo

Utilice esta habilidad cuando:
- Los equipos del SOC necesiten detectar con alta fidelidad el movimiento lateral posterior al compromiso, con falsos positivos casi nulos
- Las herramientas de detección existentes no detecten a atacantes avanzados que evitan activar alertas basadas en umbrales
- La organización quiera detectar el abuso de credenciales mediante la colocación de credenciales falsas como honeytokens
- Las brechas de segmentación de red necesiten controles de detección compensatorios

**No la utilice** como sustituto de los controles de seguridad fundamentales (parcheado, EDR y segmentación de red): el engaño es una capa de detección, no un mecanismo de prevención.

## Requisitos previos

- Segmentos de red identificados para el despliegue de honeypots/señuelos (VLAN de servidores, DMZ y redes OT)
- Plataforma de engaño (Thinkst Canary, Attivo/SentinelOne Hologram o alternativas de código abierto)
- Integración con SIEM para las alertas de engaño (cualquier interacción con activos de engaño es sospechosa)
- Acceso a Active Directory para crear la cuenta y las credenciales honeytoken
- Coordinación con el equipo de red para la asignación de IP y el enrutamiento del tráfico

## Flujo de trabajo

### Paso 1: Mapear la superficie de ataque para ubicar el engaño

Identifique los segmentos de red de alto valor que los atacantes atravesarían:

```
DECEPTION DEPLOYMENT MAP
━━━━━━━━━━━━━━━━━━━━━━━━
Segment              Decoy Type          Rationale
Server VLAN          Fake file server    Attackers enumerate SMB shares during recon
Database VLAN        Fake DB server      SQL scanning detected in past incidents
AD/DC Segment        Honeytoken account  Credential theft detection
Executive Subnet     Fake workstation    Targeted attacks pivot through exec systems
DMZ                  Honeypot web app    External attacker detection
OT Network           Fake PLC/HMI        Industrial threat detection
Cloud (AWS VPC)      Canary EC2 + S3     Cloud lateral movement detection
```

### Paso 2: Desplegar dispositivos Thinkst Canary

Configure dispositivos Canary que imiten la infraestructura real:

**Canary de servidor de archivos Windows:**
```json
{
  "device_name": "FILESERVER-BK04",
  "personality": "windows-server-2019",
  "services": {
    "smb": {
      "enabled": true,
      "shares": ["Finance_Backup", "HR_Archive", "IT_Docs"],
      "files": [
        {"name": "Q4_Revenue_2024.xlsx", "alert_on": "read"},
        {"name": "employee_ssn_export.csv", "alert_on": "read"},
        {"name": "admin_passwords.kdbx", "alert_on": "read"}
      ]
    },
    "rdp": {"enabled": true},
    "http": {"enabled": false}
  },
  "network": {
    "ip": "10.0.5.200",
    "hostname": "FILESERVER-BK04",
    "domain": "company.local"
  },
  "alert_webhook": "https://soar.company.com/api/webhook/canary"
}
```

**Canary de servidor de base de datos:**
```json
{
  "device_name": "DB-ARCHIVE-02",
  "personality": "linux-mysql",
  "services": {
    "mysql": {
      "enabled": true,
      "port": 3306,
      "databases": ["customer_pii", "payment_archive"],
      "alert_on_login_attempt": true
    },
    "ssh": {
      "enabled": true,
      "port": 22,
      "alert_on_login_attempt": true
    }
  },
  "network": {
    "ip": "10.0.10.50",
    "hostname": "db-archive-02"
  }
}
```

### Paso 3: Desplegar honeytokens en Active Directory

Cree cuentas privilegiadas falsas que nunca deberían utilizarse:

```powershell
# Create honeytoken service account
New-ADUser -Name "svc_sql_backup" `
    -SamAccountName "svc_sql_backup" `
    -UserPrincipalName "svc_sql_backup@company.local" `
    -Description "SQL Backup Service Account - DO NOT DELETE" `
    -AccountPassword (ConvertTo-SecureString "FakeP@ssw0rd2024!" -AsPlainText -Force) `
    -Enabled $true `
    -PasswordNeverExpires $true `
    -CannotChangePassword $true

# Add to a group that looks attractive (but monitor for any use)
Add-ADGroupMember -Identity "Domain Admins" -Members "svc_sql_backup"

# Place cached credentials on decoy workstation
# (Mimikatz/credential dumping will find these)
cmdkey /add:fileserver-bk04.company.local /user:company\svc_sql_backup /pass:FakeP@ssw0rd2024!
```

**Supervisar el uso del honeytoken en Splunk:**
```spl
index=wineventlog sourcetype="WinEventLog:Security"
(EventCode=4624 OR EventCode=4625 OR EventCode=4648 OR EventCode=4768 OR EventCode=4769)
TargetUserName="svc_sql_backup"
| eval alert_severity = "CRITICAL"
| eval alert_message = "HONEYTOKEN ACCOUNT USED — Likely credential theft detected"
| table _time, EventCode, src_ip, ComputerName, TargetUserName, Logon_Type, alert_message
```

### Paso 4: Desplegar archivos y documentos Canary

Coloque documentos rastreados que emitan una señal cuando se abran:

**Documento Canary (documento de Word con rastreo):**
```python
# Using Thinkst Canary API to create a canary token document
import requests

response = requests.post(
    "https://YOURCOMPANY.canary.tools/api/v1/canarytoken/create",
    data={
        "auth_token": "YOUR_API_TOKEN",
        "kind": "doc-msword",
        "memo": "Finance backup folder canary document",
        "flock_id": "flock:default"
    }
)
token = response.json()
download_url = token["canarytoken"]["canarytoken_url"]
print(f"Download canary doc: {download_url}")
# Place this document in honeypot SMB shares and sensitive directories
```

**Token Canary de AWS (clave de acceso S3):**
```python
# Create AWS canary token — alerts when access key is used
response = requests.post(
    "https://YOURCOMPANY.canary.tools/api/v1/canarytoken/create",
    data={
        "auth_token": "YOUR_API_TOKEN",
        "kind": "aws-id",
        "memo": "Canary AWS key in developer laptop .aws/credentials"
    }
)
aws_keys = response.json()
print(f"Access Key: {aws_keys['canarytoken']['access_key_id']}")
print(f"Secret Key: {aws_keys['canarytoken']['secret_access_key']}")
# Plant in .aws/credentials on developer workstations
```

### Paso 5: Integrar las alertas de engaño con SIEM/SOAR

Todas las alertas de engaño tienen alta fidelidad: cualquier interacción es sospechosa:

**Alerta de Splunk para activaciones de Canary:**
```spl
index=canary sourcetype="canary:alerts"
| eval severity = "CRITICAL"
| eval confidence = "HIGH — Deception asset triggered, zero false positive expected"
| table _time, canary_name, alert_type, source_ip, service, details
| sendalert create_notable param.rule_title="Deception Alert — Canary Triggered"
  param.severity="critical" param.drilldown_search="index=canary source_ip=$source_ip$"
```

**Respuesta automatizada de SOAR:**
```python
def canary_triggered(container):
    """Auto-response for deception alerts — high confidence, no approval needed"""
    source_ip = container["artifacts"][0]["cef"]["sourceAddress"]

    # Immediately isolate the source
    phantom.act("quarantine device",
                parameters=[{"ip_hostname": source_ip}],
                assets=["crowdstrike_prod"],
                name="isolate_attacker_host")

    # Block at firewall
    phantom.act("block ip",
                parameters=[{"ip": source_ip, "direction": "both"}],
                assets=["palo_alto_prod"],
                name="block_attacker_ip")

    # Create high-priority incident
    phantom.act("create ticket",
                parameters=[{
                    "short_description": f"DECEPTION ALERT: Canary triggered from {source_ip}",
                    "urgency": "1",
                    "impact": "1"
                }],
                assets=["servicenow_prod"])

    phantom.set_severity(container, "critical")
```

### Paso 6: Mantener el realismo del engaño

Actualice periódicamente los señuelos para mantener su credibilidad:

- Rote trimestralmente las contraseñas de los honeytokens (actualice las credenciales almacenadas en caché en las estaciones de trabajo señuelo)
- Actualice las fechas de modificación de los archivos Canary para que parezcan consultados recientemente
- Añada tráfico de red realista a los honeypots (enumeración SMB y consultas DNS programadas)
- Registre los nombres de host de los honeypots en DNS y Active Directory para que aparezcan en los análisis de red
- Actualice el contenido de los documentos Canary para que coincida con el contexto empresarial actual

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Honeypot** | Sistema señuelo que imita la infraestructura real para atraer y detectar atacantes en la red |
| **Honeytoken** | Credencial, archivo o registro de datos falso que activa una alerta al acceder a él o utilizarlo |
| **Canary** | Dispositivo o token de engaño ligero que alerta ante cualquier interacción (plataforma Thinkst Canary) |
| **Breadcrumb** | Artefacto colocado (credencial almacenada en caché, marcador o archivo de configuració) que conduce a los atacantes hacia activos de engaño |
| **Alerta de alta fidelidad** | Señal de detección con una tasa de falsos positivos casi nula, porque ningún usuario legítimo debería interactuar con activos de engaño |
| **Red señuelo** | Conjunto de honeypots interconectados que simula un segmento de red realista para observar las TTP de los atacantes |

## Herramientas y sistemas

- **Thinkst Canary**: Plataforma comercial de engaño que ofrece canaries físicos/virtuales y canary tokens
- **Canarytokens.org**: Servicio gratuito de generación de honeytokens (DNS, HTTP, claves de AWS, documentos de Word y consultas SQL)
- **Attivo Networks (SentinelOne)**: Plataforma empresarial de engaño con señuelos de AD y breadcrumbs en endpoints
- **HoneyDB**: Plataforma comunitaria de agregación de datos de honeypots para compartir inteligencia sobre amenazas
- **T-Pot**: Plataforma de código abierto con múltiples honeypots que combina más de 20 tipos de honeypot en un despliegue de Docker

## Escenarios comunes

- **Detección de movimiento lateral**: El atacante enumera recursos compartidos SMB y accede al servidor de archivos honeypot; se genera inmediatamente una alerta de alta fidelidad
- **Descubrimiento de robo de credenciales**: Mimikatz extrae credenciales honeytoken almacenadas en caché; el uso de la cuenta falsa activa una alerta
- **Compromiso de una clave en la nube**: Un token Canary de AWS robado se utiliza desde una IP externa; se detecta un compromiso de la cadena de suministro o de un usuario interno
- **Alerta temprana de ransomware**: El ransomware cifra archivos Canary en recursos compartidos honeypot; se detecta antes de que afecte a los sistemas de producción
- **Señal de amenaza interna**: Un empleado accede a la «base de datos de salarios» del honeypot; esto indica una exploración de datos no autorizada

## Formato de salida

```
DECEPTION ALERT — CRITICAL
━━━━━━━━━━━━━━━━━━━━━━━━━━
Time:         2024-03-15 14:23:07 UTC
Canary:       FILESERVER-BK04 (10.0.5.200)
Service:      SMB — File share "Finance_Backup" accessed
Source:       192.168.1.105 (WORKSTATION-042, Finance Dept)
User:         company\jsmith
File Accessed: Q4_Revenue_2024.xlsx (canary document)

Alert Confidence: HIGH — No legitimate reason to access deception asset
False Positive Likelihood: <1%

Automated Response:
  [DONE] WORKSTATION-042 isolated via CrowdStrike
  [DONE] 192.168.1.105 blocked at firewall (bidirectional)
  [DONE] Incident INC0012567 created (P1 — Critical)
  [PENDING] Tier 2 investigation — determine if workstation compromised or insider threat
```
