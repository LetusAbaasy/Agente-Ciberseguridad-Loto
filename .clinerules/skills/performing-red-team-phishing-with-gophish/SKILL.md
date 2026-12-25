---
name: phishing-red-team-con-gophish
description: Automatiza campañas de simulación de phishing con GoPhish utilizando la librería de Python gophish, creando plantillas de correo con píxeles de seguimiento, configurando perfiles de envío SMTP, construyendo grupos objetivo desde CSV, lanzando campañas y analizando resultados como tasas de apertura, clics y estadísticas de envío de credenciales. Úsese al ejecutar una simulación autorizada de phishing o evaluación de concienciación en seguridad mediante GoPhish.
domain: cybersecurity
subdomain: security-operations
tags:
- red-teaming
- simulacion-de-phishing
- gophish
- ingenieria-social
- automatizacion-de-campanas
- concienciacion-de-seguridad
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1003
- T1110
mitre_f3:
  tactics:
  - resource-development
  - reconnaissance
  - initial-access
  techniques:
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1583.001
    name: 'Acquire Infrastructure: Domains'
    tactic: resource-development
    source: attack
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
---


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren phishing de red team con GoPhish
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización apropiada para cualquier actividad de prueba

## Instrucciones

1. Instale dependencias: `pip install gophish requests`
2. Despliegue el servidor GoPhish y obtenga una clave API desde Settings.
3. Use la librería de Python `gophish` para automatizar la configuración de campañas:
   - Cree plantillas de correo con cuerpo HTML y seguimiento
   - Configure perfiles de envío SMTP
   - Importe grupos objetivo desde CSV
   - Cree páginas de aterrizaje para captura de credenciales
   - Lance y monitoree campañas
4. Analice los resultados de la campaña: aperturas, clics, datos enviados y reportes.

```bash
# For authorized penetration testing and lab environments only
python scripts/agent.py --gophish-url https://localhost:3333 --api-key <key> --campaign-name "Q1 Awareness" --output phishing_report.json
```

## Ejemplos

### Crear Campaña mediante API
```python
from gophish import Gophish
from gophish.models import Campaign, Template, Group, SMTP, Page
api = Gophish("api_key", host="https://localhost:3333", verify=False)  # Self-signed cert on localhost lab
campaign = Campaign(name="Q1 Test", groups=[Group(name="Sales Team")],
    template=Template(name="IT Password Reset"), smtp=SMTP(name="Internal SMTP"),
    page=Page(name="Credential Page"))
api.campaigns.post(campaign)
```
