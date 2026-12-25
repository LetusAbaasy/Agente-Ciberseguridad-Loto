---
name: seguimiento-de-infraestructura-de-actores-de-amenazas
description: Descubre y mapea infraestructura controlada por adversarios (servidores
  C2, dominios de phishing, hosts de kits de explotación, alojamiento a prueba de
  balas) pivotando entre DNS pasivo, registros de transparencia de certificados,
  escaneos de Shodan/Censys, registros WHOIS y huellas digitales de red (JARM/JA3S).
  Úselo al rastrear infraestructura de actores de amenazas, expandir un IOC conocido
  hacia activos relacionados o producir inteligencia de amenazas basada en STIX durante
  una investigación CTI.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- inteligencia-de-amenazas
- cti
- ioc
- mitre-attack
- stix
- seguimiento-de-infraestructura
- shodan
- censys
- dns-pasivo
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
- T1566
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  techniques:
  - id: T1593
    name: Search Open Websites/Domains
    tactic: reconnaissance
    source: attack
  - id: T1583.001
    name: 'Acquire Infrastructure: Domains'
    tactic: resource-development
    source: attack
  - id: T1583.008
    name: 'Acquire Infrastructure: Malvertising'
    tactic: resource-development
    source: attack
  - id: T1583.003
    name: 'Acquire Infrastructure: Virtual Private Network or Server'
    tactic: resource-development
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1608.006
    name: 'Stage Capabilities: SEO Poisoning'
    tactic: resource-development
    source: attack
---
# Seguimiento de infraestructura de actores de amenazas

## Descripción general

El seguimiento de infraestructura de actores de amenazas consiste en monitorear y mapear los activos controlados por adversarios, incluidos servidores de comando y control (C2), dominios de phishing, hosts de kits de explotación, alojamiento a prueba de balas (bulletproof hosting) y servidores de preparación. Esta habilidad cubre el uso de DNS pasivo, registros de transparencia de certificados, escaneos de Shodan/Censys, análisis WHOIS y huellas digitales de red para descubrir, rastrear y pivotar entre la infraestructura de actores de amenazas a lo largo del tiempo.

## Cuándo utilizar

- Al gestionar operaciones de seguridad que requieren el seguimiento de infraestructura de actores de amenazas
- Al mejorar la madurez del programa de seguridad y los procesos operativos
- Al establecer procedimientos estandarizados para los flujos de trabajo del equipo de seguridad
- Al integrar inteligencia de amenazas o datos de vulnerabilidades en las operaciones

## Requisitos previos

- Python 3.9+ con las bibliotecas `shodan`, `censys`, `requests` y `stix2`
- Claves API: Shodan, Censys, VirusTotal, SecurityTrails, PassiveTotal
- Comprensión de DNS, certificados TLS/SSL, asignación de IP y estructura ASN
- Familiaridad con conceptos de DNS pasivo y transparencia de certificados
- Acceso a servicios de consulta de registro de dominios (WHOIS)

## Conceptos clave

### Pivoteo de infraestructura
El pivoteo es la técnica de usar un indicador conocido para descubrir infraestructura relacionada. A partir de una dirección IP de C2 conocida, los analistas pueden pivotar mediante: DNS pasivo (encontrar dominios), WHOIS inverso (encontrar registros relacionados), certificados SSL (encontrar certificados compartidos), huellas digitales de claves SSH, huellas de respuestas HTTP, hashes JARM/JA3S y datos del registrante WHOIS.

### DNS pasivo
Las bases de datos de DNS pasivo registran los datos de consultas y respuestas DNS observados en resolutores recursivos. Esto permite a los analistas encontrar asignaciones históricas de dominio a IP, descubrir dominios alojados en una IP de C2 conocida e identificar comportamientos fast-flux o de algoritmos de generación de dominios (DGA).

### Transparencia de certificados
Los registros de Transparencia de Certificados (CT) registran públicamente todos los certificados SSL/TLS emitidos por las CA. Monitorear los registros CT revela nuevos certificados registrados para dominios sospechosos, lo que ayuda a identificar sitios de phishing e infraestructura C2 antes de que se activen.

### Huellas digitales de red
- **JARM**: Huella digital activa del servidor TLS (hash de las respuestas del apretón de manos TLS)
- **JA3S**: Huella digital pasiva del servidor TLS (hash de Server Hello)
- **Encabezados HTTP**: Banners del servidor, encabezados personalizados, patrones de respuesta
- **Hash de favicon**: Hash del favicon HTTP para identificación del servidor

## Flujo de trabajo

### Paso 1: Descubrimiento de infraestructura con Shodan

```python
import shodan

api = shodan.Shodan("YOUR_SHODAN_API_KEY")

def discover_infrastructure(ip_address):
    """Discover services and metadata for a target IP."""
    try:
        host = api.host(ip_address)
        return {
            "ip": host["ip_str"],
            "org": host.get("org", ""),
            "asn": host.get("asn", ""),
            "isp": host.get("isp", ""),
            "country": host.get("country_name", ""),
            "city": host.get("city", ""),
            "os": host.get("os"),
            "ports": host.get("ports", []),
            "vulns": host.get("vulns", []),
            "hostnames": host.get("hostnames", []),
            "domains": host.get("domains", []),
            "tags": host.get("tags", []),
            "services": [
                {
                    "port": svc.get("port"),
                    "transport": svc.get("transport"),
                    "product": svc.get("product", ""),
                    "version": svc.get("version", ""),
                    "ssl_cert": svc.get("ssl", {}).get("cert", {}).get("subject", {}),
                    "jarm": svc.get("ssl", {}).get("jarm", ""),
                }
                for svc in host.get("data", [])
            ],
        }
    except shodan.APIError as e:
        print(f"[-] Shodan error: {e}")
        return None

def search_c2_framework(framework_name):
    """Search Shodan for known C2 framework signatures."""
    c2_queries = {
        "cobalt-strike": 'product:"Cobalt Strike Beacon"',
        "metasploit": 'product:"Metasploit"',
        "covenant": 'http.html:"Covenant" http.title:"Covenant"',
        "sliver": 'ssl.cert.subject.cn:"multiplayer" ssl.cert.issuer.cn:"operators"',
        "havoc": 'http.html_hash:-1472705893',
    }

    query = c2_queries.get(framework_name.lower(), framework_name)
    results = api.search(query, limit=100)

    hosts = []
    for match in results.get("matches", []):
        hosts.append({
            "ip": match["ip_str"],
            "port": match["port"],
            "org": match.get("org", ""),
            "country": match.get("location", {}).get("country_name", ""),
            "asn": match.get("asn", ""),
            "timestamp": match.get("timestamp", ""),
        })

    return hosts
```

### Paso 2: Pivoteo de DNS pasivo

```python
import requests

def passive_dns_lookup(indicator, api_key, indicator_type="ip"):
    """Query SecurityTrails for passive DNS records."""
    base_url = "https://api.securitytrails.com/v1"
    headers = {"APIKEY": api_key, "Accept": "application/json"}

    if indicator_type == "ip":
        url = f"{base_url}/search/list"
        payload = {
            "filter": {"ipv4": indicator}
        }
        resp = requests.post(url, json=payload, headers=headers, timeout=30)
    else:
        url = f"{base_url}/domain/{indicator}/subdomains"
        resp = requests.get(url, headers=headers, timeout=30)

    if resp.status_code == 200:
        return resp.json()
    return None


def query_passive_total(indicator, user, api_key):
    """Query PassiveTotal for passive DNS and WHOIS data."""
    base_url = "https://api.passivetotal.org/v2"
    auth = (user, api_key)

    # Passive DNS
    pdns_resp = requests.get(
        f"{base_url}/dns/passive",
        params={"query": indicator},
        auth=auth,
        timeout=30,
    )

    # WHOIS
    whois_resp = requests.get(
        f"{base_url}/whois",
        params={"query": indicator},
        auth=auth,
        timeout=30,
    )

    results = {}
    if pdns_resp.status_code == 200:
        results["passive_dns"] = pdns_resp.json().get("results", [])
    if whois_resp.status_code == 200:
        results["whois"] = whois_resp.json()

    return results
```

### Paso 3: Monitoreo de transparencia de certificados

```python
import requests

def search_ct_logs(domain):
    """Search Certificate Transparency logs via crt.sh."""
    resp = requests.get(
        f"https://crt.sh/?q=%.{domain}&output=json",
        timeout=30,
    )

    if resp.status_code == 200:
        certs = resp.json()
        unique_domains = set()
        cert_info = []

        for cert in certs:
            name_value = cert.get("name_value", "")
            for name in name_value.split("\n"):
                unique_domains.add(name.strip())

            cert_info.append({
                "id": cert.get("id"),
                "issuer": cert.get("issuer_name", ""),
                "common_name": cert.get("common_name", ""),
                "name_value": name_value,
                "not_before": cert.get("not_before", ""),
                "not_after": cert.get("not_after", ""),
                "serial_number": cert.get("serial_number", ""),
            })

        return {
            "domain": domain,
            "total_certificates": len(certs),
            "unique_domains": sorted(unique_domains),
            "certificates": cert_info[:50],
        }
    return None


def monitor_new_certs(domains, interval_hours=1):
    """Monitor for newly issued certificates for a list of domains."""
    from datetime import datetime, timedelta

    cutoff = (datetime.utcnow() - timedelta(hours=interval_hours)).isoformat()
    new_certs = []

    for domain in domains:
        result = search_ct_logs(domain)
        if result:
            for cert in result.get("certificates", []):
                if cert.get("not_before", "") > cutoff:
                    new_certs.append({
                        "domain": domain,
                        "cert": cert,
                    })

    return new_certs
```

### Paso 4: Correlación de infraestructura y línea de tiempo

```python
from datetime import datetime

def build_infrastructure_timeline(indicators):
    """Build a timeline of infrastructure changes."""
    timeline = []

    for ind in indicators:
        if "passive_dns" in ind:
            for record in ind["passive_dns"]:
                timeline.append({
                    "timestamp": record.get("firstSeen", ""),
                    "event": "dns_resolution",
                    "source": record.get("resolve", ""),
                    "target": record.get("value", ""),
                    "record_type": record.get("recordType", ""),
                })

        if "certificates" in ind:
            for cert in ind["certificates"]:
                timeline.append({
                    "timestamp": cert.get("not_before", ""),
                    "event": "certificate_issued",
                    "domain": cert.get("common_name", ""),
                    "issuer": cert.get("issuer", ""),
                })

    timeline.sort(key=lambda x: x.get("timestamp", ""))
    return timeline
```

## Criterios de validación

- Las consultas de Shodan/Censys devuelven detalles de infraestructura para las IP de destino
- El DNS pasivo revela asignaciones históricas de dominio a IP
- La búsqueda de transparencia de certificados encuentra dominios asociados
- El pivoteo de infraestructura descubre nuevos indicadores relacionados
- La línea de tiempo muestra la evolución de la infraestructura a lo largo del tiempo
- Los resultados son exportables como objetos Infrastructure de STIX 2.1

## Referencias

- [Shodan API Documentation](https://developer.shodan.io/api)
- [Censys Search API](https://search.censys.io/api)
- [SecurityTrails API](https://securitytrails.com/corp/api)
- [crt.sh Certificate Transparency](https://crt.sh/)
- [PassiveTotal API](https://api.passivetotal.org/api/docs/)
- [JARM Fingerprinting](https://github.com/salesforce/jarm)
