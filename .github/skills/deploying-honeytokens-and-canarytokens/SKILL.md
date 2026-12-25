---
name: despliegue-de-honeytokens-y-canarytokens
description: Planta artefactos señuelo basados en Canarytokens (credenciales miel, tokens DNS, URLs web-bug, claves AWS, documentos, kubeconfigs) utilizando el proyecto de código abierto Canarytokens de Thinkst y alerta por correo electrónico o webhook cuando se toca un token. Úsala para detección de intrusiones de alta fidelidad en áreas de baja telemetría como recursos compartidos de archivos o almacenes de credenciales, o para capturar volcado de credenciales y preparación de robo de datos.
domain: ciberseguridad
subdomain: tecnologia-de-engano
tags:
- tecnologia-de-engano
- canarytokens
- honeytokens
- deteccion-de-brechas
- deteccion-de-amenazas
- d3fend
- credenciales-senuelo
- deteccion-de-intrusiones
nist_csf:
- DE.CM-01
mitre_attack:
- T1556
---
# Despliegue de Honeytokens y Canarytokens

> **Solo Uso Autorizado:** Los activos de engaño descritos aquí son controles defensivos desplegados dentro de tu propio entorno. Desplegar tokens, credenciales señuelo o honeypots en infraestructura que no posees o administras, o usarlos para incitar a terceros, puede violar leyes de uso indebido de computadoras y privacidad. Despliega únicamente en activos que poseas o estés explícitamente autorizado a instrumentar, y enruta todos los datos de alerta a través de canales de monitoreo aprobados.

## Descripción General

Los honeytokens (también conocidos como canarytokens) son artefactos señuelo —credenciales, archivos, URLs, claves API, nombres DNS, cadenas de conexión a bases de datos, documentos— que no tienen uso operativo legítimo. Debido a que ningún usuario o proceso autorizado debería tocarlos jamás, **cualquier** interacción es una señal de alta fidelidad de intrusión, uso interno indebido o reconocimiento. A diferencia de la detección basada en firmas o anomalías, los honeytokens generan casi cero falsos positivos: la alerta *es* el compromiso.

El proyecto de código abierto **Canarytokens** de Thinkst (https://canarytokens.org y la versión autohospedable `thinkst/canarytokens-docker`) genera docenas de tipos de tokens que "llaman a casa" cuando se activan: una URL HTTP/web-bug que se dispara con un GET, una clave API de AWS que se dispara al usarse contra AWS, un documento de MS Word/PDF que se dispara al abrirse, un token DNS que se dispara al resolverse, un token API de Slack, un `kubeconfig` de Kubernetes, un certificado de inicio de sesión de Azure, una carga útil `log4shell` y más. Cada token está vinculado a un `memo` único (para saber *dónde* fue plantado) más un canal de alerta (correo electrónico y/o webhook).

Esta habilidad se mapea a las técnicas de MITRE D3FEND **Decoy File (D3-DF)**, **Decoy User Credential (D3-DUC)** y **Honeytoken**. Desde la perspectiva de ATT&CK, una credencial miel activada evidencia con mayor frecuencia intentos adversarios de abusar o modificar material de autenticación (**T1556 – Modify Authentication Process** y actividad relacionada de acceso a credenciales), brindando al SOC un cable trampa temprano e inequívoco en la profundidad de la cadena de ataque —típicamente tras el acceso inicial pero antes de que se complete el movimiento lateral.

## Cuándo Usar

- Cuando necesites detección de intrusiones de alta fidelidad en segmentos donde la telemetría tradicional es escasa (recursos compartidos de archivos, bóvedas de contraseñas, repositorios de código, cuentas en la nube).
- Al validar que un atacante que alcanza un host o almacén de documentos crítico ("joya de la corona") sea detectado, no solo bloqueado en el perímetro.
- Al sembrar credenciales señuelo en memoria accesible por LSASS, almacenes de navegador, `.aws/credentials` o gestores de contraseñas para detectar volcado y reutilización de credenciales.
- Al instrumentar documentos, repositorios o wikis para detectar robo de datos y preparación de ransomware.
- Al construir una capa de engaño alineada con MITRE D3FEND como parte de un programa de defensa en profundidad o confianza cero.

## Prerrequisitos

- Docker Engine y Docker Compose v2 para autohospedaje (`docker compose version`).
- Un dominio registrado que controles más delegación DNS para tokens basados en DNS (registros NS apuntando a tu host switchboard).
- Una dirección IPv4 pública accesible en 80/443 (tokens HTTP) y 53/udp (tokens DNS).
- Un relé SMTP o cuenta de Mailgun, y/o una URL de webhook de Slack/Teams/genérico para entrega de alertas.
- Python 3.8+ para el script auxiliar:
  ```bash
  python3 -m pip install requests
  ```
- Para uso rápido sin hospedaje, un token sin cuenta del servicio público en https://canarytokens.org.

## Objetivos

- Levantar una instancia autohospedada de Canarytokens (o usar el servicio público) con alertas funcionales.
- Generar los principales tipos de tokens (HTTP, DNS, clave AWS, MS Word/PDF, Slack, kubeconfig) con memos descriptivos.
- Plantar credenciales señuelo y archivos señuelo en ubicaciones realistas y monitoreadas.
- Validar que cada token se dispare y que las alertas lleguen al canal del SOC.
- Catalogar los tokens desplegados y mapearlos a MITRE D3FEND/ATT&CK para seguimiento de cobertura.

## Mapeo MITRE ATT&CK

| ID | Nombre Oficial de la Técnica | Relevancia |
|----|------------------------------|------------|
| T1556 | Modify Authentication Process | Una credencial miel activada revela que un adversario recolecta o abusa de material de autenticación; el señuelo proporciona un cable trampa de detección para actividad de abuso de credenciales. |

**Técnicas defensivas relacionadas de MITRE D3FEND** (el contramapeo para este control):

| ID D3FEND | Técnica | Rol |
|-----------|---------|-----|
| D3-DF | Decoy File | Documentos canario, configuraciones falsas y archivos señuelo colocados y monitoreados. |
| D3-DUC | Decoy User Credential | Credenciales miel (claves AWS, cuentas AD, kubeconfig) integradas con un activo señuelo monitoreado. |
| D3-DO | Decoy Object | Categoría general para honeytokens/canarytokens como artefactos señuelo monitoreados. |

## Flujo de Trabajo

### 1. Desplegar un switchboard Canarytokens autohospedado
Clona el repositorio oficial de Docker y crea los dos archivos de entorno a partir de sus plantillas distribuidas:
```bash
git clone https://github.com/thinkst/canarytokens-docker
cd canarytokens-docker
cp switchboard.env.dist switchboard.env
cp frontend.env.dist frontend.env
```
Configura las variables principales. En `frontend.env`:
```ini
CANARY_DOMAINS=canary.example.com          # general-purpose token domains (comma-separated)
CANARY_NXDOMAINS=nx.example.com            # domains reserved for PDF/DNS tokens
CANARY_PUBLIC_IP=203.0.113.10              # public IP of this host
```
En `switchboard.env`:
```ini
CANARY_PUBLIC_DOMAIN=canary.example.com
CANARY_MAILGUN_DOMAIN_NAME=mg.example.com
CANARY_MAILGUN_API_KEY=key-xxxxxxxxxxxxxxxx
CANARY_ALERT_EMAIL_FROM_ADDRESS=canary@example.com
CANARY_ALERT_EMAIL_FROM_DISPLAY=Canarytokens
CANARY_ALERT_EMAIL_SUBJECT=Canarytoken Triggered
# WireGuard token seed:
# dd bs=32 count=1 if=/dev/urandom 2>/dev/null | base64
CANARY_WG_PRIVATE_KEY_SEED=<base64-seed>
```

### 2. Levantar el stack
```bash
docker compose up -d
# HTTPS with automatic Let's Encrypt certs (after editing certbot.env):
# docker compose -f docker-compose-letsencrypt.yml up -d
docker compose ps
docker compose logs -f frontend
```
El frontend (interfaz generadora de tokens) ahora se sirve en tu `CANARY_PUBLIC_DOMAIN`; el switchboard escucha en 80/443 y 53/udp para recibir activaciones.

### 3. Generar un token HTTP (web-bug) mediante la API
Tanto el servicio público como un frontend autohospedado exponen un endpoint `POST /generate`. Crea un token HTTP que se dispare en cualquier GET:
```bash
curl -s https://canarytokens.org/generate \
  -F 'type=http' \
  -F 'email=soc@example.com' \
  -F 'memo=Internal wiki - IT admin passwords page' \
  -F 'webhook_url=https://hooks.slack.com/services/T000/B000/XXXX'
# Response JSON includes: token, auth, hostname, url, url_components
```
La `url` devuelta es el enlace trampa; colócala donde solo un intruso la encontraría (un marcador falso, un enlace oculto en una página wiki, una firma de correo electrónico).

### 4. Generar un honeytoken de credencial en la nube (clave API de AWS)
```bash
curl -s https://canarytokens.org/generate \
  -F 'type=aws_keys' \
  -F 'email=soc@example.com' \
  -F 'memo=Decoy AWS keys - jenkins build host /root/.aws/credentials'
# Response contains access_key_id and secret_access_key plus a downloadable
# credentials file via /download?token=<token>&auth=<auth>&fmt=aws_keys
```
Coloca las claves en un `~/.aws/credentials` plausible en un host monitoreado. Cualquier `sts:GetCallerIdentity` u otra llamada de AWS que las utilice activa una alerta con la IP de origen y el agente de usuario.

### 5. Generar un token de documento (MS Word / PDF) para detección de robo de datos
```bash
# MS Word
curl -s https://canarytokens.org/generate \
  -F 'type=msword' \
  -F 'email=soc@example.com' \
  -F 'memo=Q4-Layoffs-DRAFT.docx on FILESERVER01\\HR$' \
  -o token-meta.json
# Download the weaponized document:
curl -s "https://canarytokens.org/download?fmt=msword&token=<token>&auth=<auth>" -o Q4-Layoffs-DRAFT.docx
```
Para PDFs usa `type=adobe_pdf`. El documento llama a casa al abrirse (callback DNS/HTTP), exponiendo la IP del lector.

### 6. Plantar un token DNS para cables trampa a nivel de resolutor
```bash
curl -s https://canarytokens.org/generate \
  -F 'type=dns' \
  -F 'email=soc@example.com' \
  -F 'memo=DNS canary referenced in backup script comments'
# Response 'hostname' is a unique FQDN; any resolution of it fires an alert.
```
Incrusta el nombre de host en scripts, configuraciones o comentarios de `/etc/hosts`. Dado que la resolución por sí sola lo activa, los tokens DNS detectan reconocimiento incluso cuando el tráfico HTTP saliente está bloqueado.

### 7. Generar tokens de infraestructura (Slack, kubeconfig, Azure)
```bash
# Slack API token canary (fires when the fake token is used against Slack)
curl -s https://canarytokens.org/generate -F 'type=slack_api' \
  -F 'email=soc@example.com' -F 'memo=Decoy Slack bot token in repo .env'

# Kubeconfig canary (fires when used against the kube API)
curl -s https://canarytokens.org/generate -F 'type=kubeconfig' \
  -F 'email=soc@example.com' -F 'memo=Decoy kubeconfig in /home/deploy/.kube/config'
```
Confirma archivos `.env` / `kubeconfig` señuelo únicamente en repositorios y hosts que instrumentes, nunca en repositorios públicos.

### 8. Plantar credenciales miel de Active Directory (usuario señuelo)
Crea una cuenta de AD de apariencia no privilegiada pero nunca usada cuya autenticación genere alerta. Configura un SPN para que parezca cebo Kerberoastable y reenvía los Event ID 4768/4769/4625 para ella a tu SIEM:
```powershell
New-ADUser -Name "svc_backup_legacy" -SamAccountName "svc_backup_legacy" `
  -AccountPassword (ConvertTo-SecureString 'C0mpl3xDecoy!2026' -AsPlainText -Force) `
  -Enabled $true -Description "Legacy backup service (do not use)"
Set-ADUser svc_backup_legacy -ServicePrincipalNames @{Add="MSSQLSvc/decoy.example.com:1433"}
```
Agrega una ACL/SACL de auditoría de Windows o una regla de correlación SIEM para que cualquier 4768/4769 de `svc_backup_legacy` alerte al SOC —ningún inicio de sesión legítimo debería ocurrir jamás.

### 9. Validar y catalogar
Activa cada token desde un host controlado y confirma que llegue la alerta:
```bash
# HTTP token
curl -s "https://canary.example.com/<token-url>" >/dev/null
# DNS token
dig +short <unique-hostname>
# AWS key token
AWS_ACCESS_KEY_ID=<id> AWS_SECRET_ACCESS_KEY=<secret> aws sts get-caller-identity
```
Registra cada token desplegado (tipo, memo, ubicación, canal de alerta, mapeo D3FEND) en un inventario. Usa el script auxiliar a continuación para generar en lote y exportar este inventario como JSON.

## Herramientas y Recursos

| Herramienta / Recurso | Propósito | Enlace |
|-----------------------|-----------|--------|
| Canarytokens (público) | Generación gratuita de tokens hospedada | https://canarytokens.org |
| canarytokens-docker | Switchboard + frontend autohospedados | https://github.com/thinkst/canarytokens-docker |
| canarytokens (núcleo) | Código fuente del motor de tokens | https://github.com/thinkst/canarytokens |
| Documentación de Canarytokens | Guías de uso por tipo de token | https://docs.canarytokens.org |
| MITRE D3FEND | Taxonomía de técnicas defensivas (D3-DF, D3-DUC) | https://d3fend.mitre.org |
| MITRE ATT&CK T1556 | Modify Authentication Process | https://attack.mitre.org/techniques/T1556/ |

## Referencia de Tipos de Tokens

| Valor `type` | Token | Se dispara cuando |
|--------------|-------|-------------------|
| `http` | URL Web-bug | Se solicita la URL (GET) |
| `dns` | Nombre DNS | Se resuelve el nombre de host |
| `aws_keys` | Clave API de AWS | Las claves se usan contra AWS |
| `msword` / `adobe_pdf` | Documento Office/PDF | Se abre el documento |
| `slack_api` | Token API de Slack | El token se usa contra Slack |
| `kubeconfig` | Configuración de Kubernetes | Se usa contra la API de kube |
| `azure_id` | Certificado de inicio de sesión Azure | Se usa el certificado para autenticarse en Azure |
| `qr_code` | Código QR | Se solicita la URL codificada |
| `web_image` | Imagen web-bug | Se carga la imagen |
| `log4shell` | Cadena JNDI de Log4j | Un logger vulnerable la evalúa |
| `cmd` | Comando sensible (Windows) | Se ejecuta el proceso/comando |

## Criterios de Validación

- [ ] Switchboard autohospedado (o servicio público) desplegado y accesible en 80/443 y 53/udp.
- [ ] Canal de alerta (correo electrónico y/o webhook) configurado y alerta de prueba recibida.
- [ ] Al menos uno de cada tipo de token (HTTP, DNS, credencial en la nube y documento) generado con memos descriptivos.
- [ ] Credenciales señuelo plantadas en ubicaciones realistas y monitoreadas (sin secretos de producción colocalizados).
- [ ] Cuenta miel de AD creada con regla SACL/SIEM que se dispare ante cualquier autenticación.
- [ ] Cada token validado mediante una activación controlada; alerta confirmada de extremo a extremo.
- [ ] Inventario de tokens exportado (tipo, memo, ubicación, canal de alerta, mapeo D3-DF/D3-DUC).
- [ ] Ningún token confirmado en repositorios públicos ni plantado en sistemas fuera de alcance.
