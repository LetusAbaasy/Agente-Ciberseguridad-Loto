---
name: performing-dark-web-monitoring-for-threats
description: La supervisión de la dark web consiste en explorar sistemáticamente los servicios ocultos de Tor,
  los foros clandestinos, los sitios de pegado y los mercados de la dark web para identificar amenazas dirigidas
  contra una organización, incluidas credenciales filtradas
domain: cybersecurity
subdomain: threat-intelligence
tags:
- threat-intelligence
- cti
- ioc
- mitre-attack
- stix
- dark-web
- tor
- threat-monitoring
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
---
# Realización de supervisión de la dark web para detectar amenazas

## Descripción general

La supervisión de la dark web consiste en explorar sistemáticamente los servicios ocultos de Tor, los foros clandestinos, los sitios de pegado y los mercados de la dark web para identificar amenazas dirigidas contra una organización, incluidas credenciales filtradas, filtraciones de datos, conversaciones de actores de amenazas, herramientas para explotar vulnerabilidades y ataques planificados. Esta habilidad abarca la configuración de infraestructura de supervisión, el uso de herramientas de recopilación basadas en Tor, la implementación de alertas automatizadas para menciones de la marca y filtraciones de credenciales, y el análisis de inteligencia de la dark web para obtener indicadores de amenazas accionables.


## Cuándo utilizarla

- Al realizar evaluaciones de seguridad que impliquen supervisar la dark web para detectar amenazas
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar pruebas de seguridad programadas o actividades de auditoría
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Tor Browser y proxy de Tor (SOCKS5 en el puerto 9050)
- Python 3.9+ con las bibliotecas `requests`, `stem`, `beautifulsoup4`, `stix2`
- Comprensión de la arquitectura de servicios ocultos de Tor (dominios .onion)
- Acceso mediante API a servicios de supervisión de la dark web (Flare, SpyCloud, DarkOwl, Intel 471)
- Conocimiento de los límites legales y éticos de la investigación en la dark web
- Máquina virtual aislada para navegar por la dark web (sin filtración de identidad personal o corporativa)

## Conceptos clave

### Fuentes de inteligencia de la dark web
- **Foros clandestinos**: foros de hacking donde los actores de amenazas debaten TTPs, venden exploits y comparten herramientas
- **Sitios de pegado**: plataformas para compartir datos robados, credenciales y fragmentos de código
- **Mercados**: mercados de la dark web que venden datos robados, RaaS, kits de explotación y acceso
- **Telegram/Discord**: canales de comunicación alternativos para grupos de ciberdelincuentes
- **Sitios de filtraciones de ransomware**: blogs donde los grupos de ransomware publican datos robados a las víctimas

### Métodos de recopilación
- **Rastreo automatizado**: rastreadores web basados en Tor que exploran servicios ocultos
- **Supervisión basada en API**: API comerciales de supervisión de la dark web (Flare, DarkOwl, Intel 471)
- **HUMINT manual**: investigación dirigida por analistas en foros y mercados específicos
- **Supervisión de credenciales**: supervisión de bases de datos de filtraciones y sitios de pegado para detectar credenciales filtradas

### OPSEC para la investigación en la dark web
- Utilizar máquinas virtuales dedicadas sin datos personales
- Enrutar todo el tráfico a través de Tor (se recomiendan Whonix o Tails)
- No utilizar nunca cuentas personales ni información identificable
- Utilizar direcciones de correo electrónico y personalidades independientes para registrarse en foros
- Deshabilitar JavaScript en Tor Browser para aumentar la seguridad
- No descargar ni ejecutar nunca archivos de fuentes de la dark web en sistemas de producción

## Flujo de trabajo

### Paso 1: Configurar el cliente HTTP basado en Tor

```python
import requests
from requests.adapters import HTTPAdapter

def create_tor_session():
    """Create a requests session routed through Tor SOCKS5 proxy."""
    session = requests.Session()
    session.proxies = {
        "http": "socks5h://127.0.0.1:9050",
        "https": "socks5h://127.0.0.1:9050",
    }
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0",
    })
    return session


def verify_tor_connection(session):
    """Verify that traffic is routed through Tor."""
    try:
        resp = session.get("https://check.torproject.org/api/ip", timeout=30)
        data = resp.json()
        return {
            "is_tor": data.get("IsTor", False),
            "ip": data.get("IP", ""),
        }
    except Exception as e:
        return {"error": str(e)}
```

### Paso 2: Supervisar sitios de pegado para detectar filtraciones de credenciales

```python
import re
from datetime import datetime

def monitor_paste_sites(session, organization_domains):
    """Monitor paste sites for leaked credentials matching organization domains."""
    findings = []

    # Check Have I Been Pwned API (clearnet)
    for domain in organization_domains:
        try:
            resp = requests.get(
                f"https://haveibeenpwned.com/api/v3/breaches",
                headers={"hibp-api-key": "YOUR_HIBP_KEY"},
                timeout=30,
            )
            if resp.status_code == 200:
                breaches = resp.json()
                for breach in breaches:
                    if domain.lower() in breach.get("Domain", "").lower():
                        findings.append({
                            "source": "HIBP",
                            "breach_name": breach["Name"],
                            "breach_date": breach.get("BreachDate"),
                            "data_classes": breach.get("DataClasses", []),
                            "pwn_count": breach.get("PwnCount", 0),
                            "domain": domain,
                        })
        except Exception as e:
            print(f"[-] HIBP error for {domain}: {e}")

    return findings


def search_for_keywords(session, keywords, onion_paste_urls):
    """Search dark web paste sites for specific keywords."""
    results = []

    for paste_url in onion_paste_urls:
        try:
            resp = session.get(paste_url, timeout=60)
            if resp.status_code == 200:
                content = resp.text.lower()
                for keyword in keywords:
                    if keyword.lower() in content:
                        results.append({
                            "url": paste_url,
                            "keyword": keyword,
                            "timestamp": datetime.utcnow().isoformat(),
                            "snippet": extract_context(content, keyword.lower()),
                        })
        except Exception as e:
            print(f"[-] Error fetching {paste_url}: {e}")

    return results


def extract_context(text, keyword, context_chars=200):
    """Extract text context around a keyword match."""
    idx = text.find(keyword)
    if idx == -1:
        return ""
    start = max(0, idx - context_chars)
    end = min(len(text), idx + len(keyword) + context_chars)
    return text[start:end]
```

### Paso 3: Supervisar sitios de filtraciones de ransomware

```python
def check_ransomware_leak_sites(session, organization_name):
    """Check known ransomware group leak sites for organization mentions."""
    # Use Ransomwatch API (clearnet aggregator of ransomware leak sites)
    try:
        resp = requests.get(
            "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json",
            timeout=30,
        )
        if resp.status_code == 200:
            posts = resp.json()
            matches = []
            for post in posts:
                post_title = post.get("post_title", "").lower()
                if organization_name.lower() in post_title:
                    matches.append({
                        "group": post.get("group_name", ""),
                        "title": post.get("post_title", ""),
                        "discovered": post.get("discovered", ""),
                        "url": post.get("post_url", ""),
                    })
            return matches
    except Exception as e:
        print(f"[-] Ransomwatch error: {e}")
    return []
```

### Paso 4: Generar un informe de inteligencia de la dark web

```python
def generate_dark_web_report(findings, organization):
    """Generate structured dark web intelligence report."""
    report = {
        "organization": organization,
        "report_date": datetime.utcnow().isoformat(),
        "executive_summary": "",
        "credential_leaks": [],
        "ransomware_mentions": [],
        "dark_web_mentions": [],
        "recommendations": [],
    }

    for finding in findings:
        if finding.get("source") == "HIBP":
            report["credential_leaks"].append(finding)
        elif finding.get("group"):
            report["ransomware_mentions"].append(finding)
        else:
            report["dark_web_mentions"].append(finding)

    # Generate executive summary
    cred_count = len(report["credential_leaks"])
    ransom_count = len(report["ransomware_mentions"])
    report["executive_summary"] = (
        f"Monitoring identified {cred_count} credential leak sources "
        f"and {ransom_count} ransomware group mentions for {organization}."
    )

    if ransom_count > 0:
        report["recommendations"].append(
            "CRITICAL: Organization mentioned on ransomware leak site. "
            "Initiate incident response immediately."
        )
    if cred_count > 0:
        report["recommendations"].append(
            "HIGH: Leaked credentials detected. Force password resets for "
            "affected accounts and enable MFA."
        )

    return report
```

## Criterios de validación

- Conexión Tor establecida y verificada mediante check.torproject.org
- La supervisión de filtraciones de credenciales devuelve resultados de HIBP y sitios de pegado
- La supervisión de sitios de filtraciones de ransomware identifica menciones relevantes
- Informe de inteligencia de la dark web generado con recomendaciones accionables
- Toda la supervisión se realiza dentro de los límites legales y éticos
- OPSEC mantenida: sin exposición de identidad personal o corporativa

## Referencias

- [Tor Project](https://www.torproject.org/)
- [Have I Been Pwned API](https://haveibeenpwned.com/API/v3)
- [Ransomwatch](https://github.com/joshhighet/ransomwatch)
- [DarkOwl](https://www.darkowl.com/)
- [Intel 471](https://intel471.com/)
- [Flare Systems](https://flare.io/)