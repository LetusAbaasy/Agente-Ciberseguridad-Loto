---
name: implementing-canary-tokens-for-network-intrusion
description: 'Despliega canary tokens de DNS, HTTP y claves API de AWS en la infraestructura
  de red para detectar accesos no autorizados y movimiento lateral. Se integra con
  alertas por webhook (Slack, Teams, correo, HTTP genérico) para notificaciones de
  intrusión en tiempo real. Proporciona generación automatizada de tokens, estrategias
  de ubicación y monitoreo para entornos de red empresariales. Usar al construir detección
  de intrusiones de red basada en engaño con las plataformas Canarytokens.org y Thinkst
  Canary.

  '
domain: cybersecurity
subdomain: security-operations
tags:
- canary-tokens
- intrusion-detection
- deception
- network-security
- honeytokens
- breach-detection
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1021
- T1550
---

# Implementar Canary Tokens para Detección de Intrusiones en Red

## Cuándo Usar

- Al desplegar trampas digitales (tripwires) basadas en engaño en la infraestructura de red para detectar intrusiones
- Al construir sistemas de alerta temprana que avisen sobre accesos no autorizados a recursos sensibles
- Al plantar credenciales falsas de AWS, balizas DNS o tokens HTTP para detectar atacantes durante el movimiento lateral
- Al integrar alertas de canary tokens con flujos SOC mediante Slack, Microsoft Teams o webhooks de SIEM
- Al complementar IDS/IPS tradicionales con tecnología de engaño de casi cero falsos positivos

## Requisitos Previos

- Python 3.8+ con la librería `requests` instalada
- Acceso de red a la API de canarytokens.org (o instancia autohospedada de Canarytokens)
- Endpoint webhook para entrega de alertas (Slack, Teams, correo o HTTP genérico)
- Para Thinkst Canary empresarial: dominio de consola válido y token de autenticación de API
- Acceso administrativo a los sistemas objetivo donde se plantarán los tokens
- Autorización apropiada para todas las actividades de despliegue

## Conceptos Clave

### ¿Qué Son los Canary Tokens?

Los canary tokens son trampas digitales: recursos que nunca deberían ser accedidos durante operaciones normales. Cuando un atacante interactúa con un canary token, se activa inmediatamente una alerta con falsos positivos casi nulos. A diferencia de la detección basada en firmas, los canary tokens detectan a los atacantes por su comportamiento (acceder a recursos señuelo) en lugar de coincidir con patrones conocidos.

### Tipos de Tokens para Detección de Intrusiones en Red

| Tipo de Token | Mecanismo de Activación | Mejor Ubicación | Escenario de Detección |
|---------------|-------------------------|-----------------|------------------------|
| Token DNS | Resolución DNS de FQDN | Archivos de config, scripts, docs internos | Atacante lee configs durante reconocimiento |
| Token HTTP | HTTP GET a URL única | Wikis internos, marcadores, HTML | Atacante navega recursos internos |
| Clave API AWS | Llamada API AWS con credenciales falsas | `.aws/credentials`, archivos env, repos | Atacante prueba credenciales encontradas |
| Sitio Clonado | Visita a página clonada | Portales internos, paneles de admin | Atacante accede a servicios clonados |
| Token SVN | Checkout SVN | Configs de repositorio | Atacante clona repositorios |
| SQL Server | Intento de inicio de sesión en BD | Cadenas de conexión, archivos de config | Atacante intenta acceso a BD |

### Arquitectura del Flujo de Alertas

```
[Attacker Action] --> [Token Triggered] --> [Canarytokens Server]
                                                    |
                                            [Webhook POST]
                                                    |
                          +-------------------------+-------------------------+
                          |                         |                         |
                    [Slack Alert]           [Email Alert]             [SIEM Ingestion]
                          |                         |                         |
                    [SOC Analyst]           [On-Call Page]           [Correlation Rule]
```

## Instrucciones

### Paso 1: Generar Canary Tokens DNS

Los tokens DNS son los más versátiles: se activan con cualquier resolución DNS, incluso desde redes aisladas que solo permiten salida DNS. El token es un FQDN que, al resolverse, alerta al propietario del token.

```python
import requests

# Create DNS canary token via Canarytokens.org
response = requests.post("https://canarytokens.org/generate", data={
    "type": "dns",
    "email": "soc@company.com",
    "memo": "Production database server - /etc/app/db.conf",
    "webhook_url": "https://hooks.slack.com/services/T.../B.../xxx"
}, timeout=15)

token_data = response.json()
dns_hostname = token_data["hostname"]
# Example: abc123def456.canarytokens.com
```

Planta tokens DNS en ubicaciones que los atacantes suelen inspeccionar:
- Entradas en `/etc/hosts` que apunten al FQDN señuelo
- Archivos de configuración de aplicaciones (`database_host`, `backup_server`)
- Archivos de configuración SSH (`~/.ssh/config`) con nombres de host señuelo
- Archivos de zona DNS interna como registros A señuelo
- Variables de entorno en pipelines CI/CD

### Paso 2: Desplegar Canary Tokens HTTP

Los tokens HTTP generan una URL única que se activa con cualquier solicitud HTTP. Revelan la IP de origen, el User-Agent y otros encabezados HTTP del solicitante.

```python
# Create HTTP token
response = requests.post("https://canarytokens.org/generate", data={
    "type": "http",
    "email": "soc@company.com",
    "memo": "Internal wiki - IT admin passwords page",
    "webhook_url": "https://hooks.slack.com/services/T.../B.../xxx"
}, timeout=15)

http_url = response.json()["url"]
# Embed in internal HTML pages, documents, or bookmark files
```

Estrategias de ubicación para tokens HTTP:
- Etiquetas `<img>` ocultas en páginas wiki internas con títulos sensibles
- Redirecciones de acortadores de URL en colecciones compartidas de marcadores
- Enlaces en documentación interna etiquetados como "admin credentials" o "VPN configs"
- Archivos de acceso directo `.url` o `.webloc` en recursos compartidos de red
- Exportaciones de marcadores del navegador en respaldos de perfil de usuario

### Paso 3: Crear Tokens de Clave API de AWS

Los tokens de clave AWS se encuentran entre los canary tokens de mayor fidelidad. Generan claves de acceso de AWS de aspecto real que activan una alerta cada vez que alguien intenta usarlas contra cualquier endpoint de la API de AWS.

```python
# Create AWS API key canary token
response = requests.post("https://canarytokens.org/generate", data={
    "type": "aws_keys",
    "email": "soc@company.com",
    "memo": "DevOps jump box - /home/deploy/.aws/credentials",
    "webhook_url": "https://hooks.slack.com/services/T.../B.../xxx"
}, timeout=15)

aws_token = response.json()
access_key_id = aws_token["access_key_id"]
secret_access_key = aws_token["secret_access_key"]
```

Desplegar las credenciales falsas:
```ini
# Place in ~/.aws/credentials on honeypot or jump servers
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region = us-east-1

# Also plant in:
# - .env files in code repositories
# - Docker environment configurations
# - Terraform state files (decoy)
# - Jenkins/CI credential stores
```

### Paso 4: Configurar Integración de Alertas por Webhook

Configurar alertas en tiempo real hacia tu SOC a través de múltiples canales:

```python
# Slack webhook integration
def send_slack_alert(webhook_url, alert_data):
    """Forward canary token alert to Slack channel."""
    payload = {
        "text": f":rotating_light: *Canary Token Triggered*",
        "attachments": [{
            "color": "#FF0000",
            "fields": [
                {"title": "Token Memo", "value": alert_data.get("memo", "Unknown"), "short": True},
                {"title": "Source IP", "value": alert_data.get("src_ip", "Unknown"), "short": True},
                {"title": "Token Type", "value": alert_data.get("channel", "Unknown"), "short": True},
                {"title": "Triggered At", "value": alert_data.get("time", "Unknown"), "short": True},
            ],
            "footer": "Canarytokens Alert System",
        }]
    }
    requests.post(webhook_url, json=payload, timeout=10)
```

```python
# Generic webhook receiver (Flask) for SIEM ingestion
from flask import Flask, request, jsonify
import json, logging

app = Flask(__name__)
logging.basicConfig(filename="/var/log/canary_alerts.json", level=logging.INFO)

@app.route("/canary-webhook", methods=["POST"])
def receive_alert():
    alert = request.json or request.form.to_dict()
    logging.info(json.dumps({
        "event_type": "canarytoken_triggered",
        "memo": alert.get("memo"),
        "src_ip": alert.get("src_ip"),
        "token_type": alert.get("channel"),
        "time": alert.get("time"),
        "manage_url": alert.get("manage_url"),
        "additional_data": alert.get("additional_data", {}),
    }))
    return jsonify({"status": "received"}), 200
```

### Paso 5: Despliegue Empresarial con la API de Thinkst Canary

Para organizaciones que usan Thinkst Canary, aprovechar la API para despliegue masivo y gestión centralizada:

```python
import canarytools

# Connect to Thinkst Canary console
console = canarytools.Console(
    domain="yourcompany",
    api_key="your_api_auth_token"
)

# Create tokens programmatically at scale
token_types = {
    "dns": "DNS beacon in config files",
    "aws-id": "AWS credentials on jump servers",
    "http": "Web bug in internal documentation",
    "doc-msword": "Word document in finance share",
    "slack-api": "Fake Slack bot token in source code",
}

for kind, memo in token_types.items():
    result = console.tokens.create(memo=memo, kind=kind)
    print(f"[+] Created {kind} token: {result}")

# Monitor for triggered alerts
alerts = console.tokens.alerts()
for alert in alerts:
    print(f"[ALERT] {alert.memo} triggered from {alert.src_ip}")
```

### Paso 6: Estrategia de Ubicación de Tokens por Zona de Red

**DMZ / Expuesto a Internet:**
- Tokens HTTP en páginas de inicio de sesión de paneles de administración (etiqueta de imagen oculta)
- Tokens DNS en archivos de configuración de servidores web
- Claves AWS en archivos `.env` en servidores de staging

**Red Interna / Corporativa:**
- Tokens DNS en scripts de directiva de grupo de Active Directory
- Claves AWS en directorios de respaldo de estaciones de desarrolladores
- Tokens HTTP en páginas internas de SharePoint/Confluence tituladas "Emergency Credentials"
- Tokens de documentos Word en recursos compartidos de red (`\\fileserver\IT\passwords.docx`)

**Producción / Centro de Datos:**
- Tokens DNS en archivos de configuración de bases de datos
- Claves AWS en variables de entorno CI/CD
- Tokens de SQL Server en cadenas de conexión en servidores de aplicaciones
- Tokens SVN/Git en archivos de configuración de repositorios

**Infraestructura en la Nube:**
- Tokens de clave AWS en políticas de bucket S3 (señuelo)
- Tokens DNS en plantillas CloudFormation/Terraform
- Tokens HTTP en variables de entorno de funciones Lambda
- Tokens de sitio clonado imitando consolas de administración en la nube

## Ejemplos

### Script de Despliegue Completo

```python
# Deploy a comprehensive canary token network
python scripts/agent.py --action full_deploy \
    --email soc@company.com \
    --webhook https://hooks.slack.com/services/T.../B.../xxx \
    --output deployment_report.json
```

### Monitorear Tokens Activados

```python
# Check for triggered alerts
python scripts/agent.py --action monitor \
    --console-domain yourcompany \
    --api-key YOUR_AUTH_TOKEN
```

### Generar Inventario de Tokens

```python
# Create inventory of all deployed tokens
python scripts/agent.py --action inventory \
    --output token_inventory.json
```

## Lista de Verificación de Validación

- [ ] Los tokens DNS resuelven correctamente y generan alertas en menos de 60 segundos
- [ ] Los tokens HTTP devuelven una respuesta válida y registran la IP de origen
- [ ] Los tokens de clave AWS activan alertas al usarse con `aws sts get-caller-identity`
- [ ] Las alertas webhook llegan a Slack/Teams/SIEM con latencia aceptable
- [ ] Los campos memo de los tokens contienen contexto suficiente para triaje del SOC
- [ ] Las ubicaciones de despliegue están documentadas en el inventario de tokens
- [ ] Los procedimientos de escalado de alertas están definidos y probados
- [ ] Los tokens no interfieren con operaciones legítimas
- [ ] La instancia autohospedada de Canarytokens (si se usa) está endurecida y monitoreada
- [ ] Se ha establecido un cronograma de rotación de tokens (se recomienda trimestral)

## Referencias

- Canarytokens Documentation: https://docs.canarytokens.org/guide/
- Thinkst Canary Platform: https://canary.tools/
- Thinkst Canary API: https://docs.canary.tools/canarytokens/actions.html
- Canarytokens Open Source: https://github.com/thinkst/canarytokens
- Zeltser Honeytoken Setup Guide: https://zeltser.com/honeytokens-canarytokens-setup/
- Grafana Canary Token Case Study: https://grafana.com/blog/2025/08/25/canary-tokens-learn-all-about-the-unsung-heroes-of-security-at-grafana-labs/
- AWS Infrastructure Canarytoken: https://blog.thinkst.com/2025/09/introducing-the-aws-infrastructure-canarytoken.html
