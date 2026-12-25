---
name: analyzing-indicators-of-compromise
description: 'Analizar indicadores de compromiso (IOCs) incluidos direcciones IP, dominios,
  hashes de archivos, URLs y artefactos de correo electrónico para determinar la confianza en su malicia,
  atribución de campaña y prioridad de bloqueo. Utiliza cuando se triage IOCs de correos electrónicos de phishing,
  alertas de seguridad o feeds externos de amenazas; enriqueciendo IOCs brutos con inteligencia multi-fuente;
  o tomando decisiones sobre bloquear/supervisar/blanquear. Se activa para solicitudes que involucran VirusTotal,
  AbuseIPDB, MalwareBazaar, MISP o pipelines de enriquecimiento de IOCs.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- IOC
- VirusTotal
- AbuseIPDB
- MalwareBazaar
- MISP
- threat-intelligence
- STIX
- NIST-CSF
atlas_techniques:
- AML.T0052
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1071
- T1105
- T1041
- T1567
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  techniques:
  - id: T1598
    nombre: Phishing para información
    táctica: reconnaissance
    fuente: attack
  - id: T1660
    nombre: Phishing
    táctica: initial-access
    fuente: attack
  - id: T1583.001
    nombre: 'Acquire Infrastructure: dominios'
    táctica: resource-development
    fuente: attack
  - id: F1020.002
    nombre: 'Crea Fake Materials: Fake Website'
    táctica: resource-development
    fuente: f3
---
# Análisis de Indicadores de Compromiso

## Cuándo usarlo

Usa esta habilidad cuando:
- Un correo electrónico de phishing o alerta genera IOCs (URLs, direcciones IP, hashes de archivos) que requieren triaje rápido
- feeds automatizados entregan grandes volúmenes de IOCs que necesitan puntuación de confianza antes de su ingestión en controles de bloqueo
- Una investigación de incidente requiere enriquecimiento contextual de artefactos observados en la red

**No uses** esta habilidad aislada para decisiones críticas de bloqueo — combina siempre el enriquecimiento automatizado con juicio del analista, especialmente para infraestructura compartida (CDNs, proveedores en la nube).

## Requisitos previos

- Clave API de VirusTotal (gratuita o Enterprise) para búsquedas multi-AV y sandbox
- Clave API de AbuseIPDB para comprobación de reputación de IPs
- Instancia de MISP o TIP para cruzar referencias con campañas conocidas
- Python con las bibliotecas `requests` and `vt-py`, o plataforma SOAR con conectores pre-construidos

## Flujo de trabajo

### Paso 1: Normalizar y Clasificar Tipos de IOC

Antes de enriquecer, clasifica cada IOC:
- **Dirección IPv4/IPv6**: Comprobar si es privada según RFC 1918 (omitir enriquecimiento externo), validar formato
- **Dominio/FQDN**: Defang para manejo seguro (`evil[.]com`), extraer dominio registrado mediante tldextract
- **URL**: Extrae dominio y ruta por separado; comprobar redirecciones
- **Hash de archivo**: Identificar tipo de hash (MD5/SHA-1/SHA-256); prefieren SHA-256 para unicidad
- **Dirección de correo electrónico**: Dividir en dominio (comprobar MX/DMARC) y parte local para análisis de patrones

Defang los IOCs en documentación (reemplazar `.` con `[.]` y `://` con `[://]`) para prevenir clics accidentales.

### Paso 2: Enriquecimiento Multi-Fuente

**VirusTotal (hashes de archivos, URLs, IPs, dominios)**:
```python
import vt

client = vt.Client("YOUR_VT_API_KEY")

# File hash lookup
file_obj = client.get_object(f"/files/{sha256_hash}")
detections = file_obj.last_analysis_stats
print(f"Malicious: {detections['malicious']}/{sum(detections.values())}")

# Domain analysis
domain_obj = client.get_object(f"/domains/{domain}")
print(domain_obj.last_analysis_stats)
print(domain_obj.reputation)
client.close()
```

**AbuseIPDB (direcciones IP)**:
```python
import requests

response = requests.get(
    "https://api.abuseipdb.com/api/v2/check",
    headers={"Key": "YOUR_KEY", "Accept": "application/json"},
    params={"ipAddress": "1.2.3.4", "maxAgeInDays": 90}
)
data = response.json()["data"]
print(f"Confidence: {data['abuseConfidenceScore']}%, Reports: {data['totalReports']}")
```

**MalwareBazaar (hashes de archivos)**:
```python
response = requests.post(
    "https://mb-api.abuse.ch/api/v1/",
    data={"query": "get_info", "hash": sha256_hash}
)
result = response.json()
if result["query_status"] == "ok":
    print(result["data"][0]["tags"], result["data"][0]["signature"])
```

### Paso 3: Contextualizar con Atribución de Campaña

Consulta MISP para eventos existentes que coincidan con el IOC:
```python
from pymisp import PyMISP

misp = PyMISP("https://misp.example.com", "API_KEY")
results = misp.search(value="evil-domain.com", type_attribute="domain")
for event in results:
    print(event["Event"]["info"], event["Event"]["threat_level_id"])
```

Comprobar Shodan para contexto del IP (proveedor de hosting, puertos abiertos, banners) para identificar si el IP pertenece a un proveedor bulletproof o a un proveedor en la nube legítimo (riesgo de falsos positivos).

### Paso 4: Asignar Puntuación de Confianza y Disposición

Aplica un marco de decisión jerárquico:
- **Bloquear (alta confianza ≥70%)**: ≥15 detecciones en VT, puntuación AbuseIPDB ≥70, coincidencia con familia conocida de malware o campaña
- **Supervisar/Alerta (media 40–69%)**: 5–14 detecciones AV, puntuación moderada de AbuseIPDB, sin atribución de campaña
- **Blanquear/Investigar (baja <40%)**: ≤4 detecciones AV, sin informes de abuso, servicio legítimo (Google, IPs CDN Cloudflare)
- **Falso Positivo**: Servicio empresarial legítimo incorrectamente marcado como malicioso; documenta y exclúyelo de alertas futuras

### Paso 5: Documentar y Distribuir

Registra hallazgos en TIP/MISP con:
- todos los datos de enriquecimiento recopilados (timestamps, fuente, puntuación)
- decisión de disposición y razonamiento
- acciones de bloqueo realizadas (firewall, proxy, sinkhole DNS)
- número de ticket del incidente relacionado

Exporta un objeto STIX con el campo `confidence` establecido adecuadamente.

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **IOC** | Indicador de Compromiso — observable en red o host que indica posible compromiso |
| **Enriquecimiento** | Proceso de agregar datos contextuales a un IOC bruto provenientes de múltiples fuentes de inteligencia |
| **Defanging** | Modificar IOCs (reemplazar `.` con `[.]`) para prevenir activación accidental en documentación |
| **Tasa de Falsos Positivos** | Porcentaje de artefactos benignos incorrectamente marcados como maliciosos; crítico para ajustar umbrales de bloqueo |
| **Sinkhole** | Servidor DNS que redirige búsquedas de dominios maliciosos a una IP benéfica, permitiendo detección sin bloquear completamente el tráfico |
| **TTL** | Tiempo de vida para un IOC en controles de bloqueo; IPs deben expirar después de 30 días, dominios después de 90 días |

## Herramientas y Sistemas

- **VirusTotal**: Plataforma de escaneo multi-engines de malware e inteligencia de amenazas con más de 70 motores AV, informes sandbox y comentarios comunitarios
- **AbuseIPDB**: Base de datos de reputación IP mantenida por la comunidad con historial de abuso de 90 días
- **MalwareBazaar (abuse.ch)**: Repositorio gratuito de hashes de malware con asociaciones a reglas YARA y etiquetado de familias de malware
- **URLScan.io**: Servicio gratuito de análisis de URLs que captura pantallas, DOM y solicitudes de red para triaje de URLs de phishing
- **Shodan**: Datos de escaneo global de Internet proporcionando información del proveedor de hosting, puertos abiertos y banners para enriquecimiento IP

## Errores Comunes

- **Bloquear infraestructura compartida**: IPs CDN (Cloudflare 104.21.x.x, AWS CloudFront) pueden hospedar contenido malicioso legítimamente, pero bloquear el IP interrumpe miles de sitios legítimos.
- **Obsesión por puntuación VT**: Una baja cantidad de detecciones en VT no significa benignidad — malware cero día y herramientas APT personalizadas a menudo obtienen 0 inicialmente. Comprueba comportamiento sandbox, MISP y DNS pasivo.
- **Falta de defanging**: Pegar IOCs residuales en correos electrónicos o documentos Confluence puede activar escáneres automatizados de URLs o herramientas de phishing.
- **Ausencia de política de expiración**: IOCs sin TTLs se acumulan indefinidamente en listas de bloqueo, generando falsos positivos cuando la infraestructura es reutilizada por usuarios legítimos.
- **Dependencia excesiva de una sola fuente**: VirusTotal agrega opiniones de AV — todas pueden estar equivocadas o rezagadas frente a malware emergente. Usa 3+ fuentes independientes para decisiones críticas.