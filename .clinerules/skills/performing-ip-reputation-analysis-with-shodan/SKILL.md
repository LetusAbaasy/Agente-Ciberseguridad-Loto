---
name: realizacion-analisis-reputacion-ip-con-shodan
description: Analiza la reputación de direcciones IP mediante la API de Shodan para
  identificar puertos abiertos, servicios en ejecución, vulnerabilidades conocidas y
  contexto de alojamiento para enriquecimiento de inteligencia de amenazas y triaje
  de incidentes.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- shodan
- reputacion-ip
- enriquecimiento
- inteligencia-de-amenazas
- reconocimiento
- vulnerabilidad
- api
- escaneo-de-internet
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
- T1595
---
# Realización de Análisis de Reputación de IP con Shodan

## Descripción General

Shodan es el primer motor de búsqueda del mundo para dispositivos conectados a internet, que escanea continuamente el espacio de direcciones IPv4 e IPv6 para catalogar puertos abiertos, servicios en ejecución, certificados SSL y vulnerabilidades conocidas. Esta habilidad cubre el uso de la API de Shodan y la API gratuita InternetDB para enriquecer direcciones IP a partir de alertas de seguridad, evaluar niveles de amenaza basados en servicios y vulnerabilidades expuestos, identificar patrones de infraestructura de alojamiento e integrar datos de reputación de IP en los flujos de trabajo de triaje del SOC e inteligencia de amenazas.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen análisis de reputación de IP con Shodan
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Python 3.9+ con la biblioteca `shodan` (`pip install shodan`)
- Clave de API de Shodan (nivel gratuito: consultas limitadas; planes de pago para límites más altos y transmisión en vivo)
- Comprensión de puertos TCP/UDP, servicios comunes e identificadores CVE
- Familiaridad con ASN, notación CIDR y conceptos de geolocalización de IP
- Conocimientos de seguridad de red para interpretar los resultados del escaneo

## Conceptos Clave

### Modelo de Datos de Shodan

Cada registro de IP en Shodan contiene: puertos abiertos y protocolos, datos de banner (respuestas de servicios), detalles de certificados SSL/TLS, vulnerabilidades CVE conocidas, nombre(s) de host y DNS inverso, información de ASN e ISP, ubicación geográfica, huella digital del sistema operativo y datos históricos de escaneo que muestran cambios a lo largo del tiempo.

### API de InternetDB

La API gratuita InternetDB de Shodan (`internetdb.shodan.io`) proporciona búsquedas rápidas de IP sin autenticación, devolviendo puertos abiertos, nombres de host, etiquetas, CPE y vulnerabilidades conocidas. Esto resulta útil para enriquecimientos de alto volumen en los que la API completa de Shodan alcanzaría los límites de frecuencia.

### Puntuación de Reputación

La reputación de una IP se evalúa combinando: cantidad y tipo de puertos abiertos (los puertos inusuales indican compromiso), servicios vulnerables (software sin parches con CVE conocidos), tipo de alojamiento (residencial, nube, VPN/proxy, alojamiento a prueba de balas), actividad histórica (asociaciones previas con malware, escaneo, spam) y contexto geográfico (países conocidos por actividad específica de amenazas).

## Flujo de Trabajo

### Paso 1: Enriquecimiento Básico de IP con la API de Shodan

```python
import shodan
import json
from datetime import datetime

class ShodanEnricher:
    def __init__(self, api_key):
        self.api = shodan.Shodan(api_key)
        self.info = self.api.info()
        print(f"[+] Shodan API initialized. Credits: {self.info.get('scan_credits', 0)}")

    def enrich_ip(self, ip_address):
        """Full enrichment of an IP address via Shodan."""
        try:
            host = self.api.host(ip_address)
            enrichment = {
                "ip": ip_address,
                "organization": host.get("org", ""),
                "asn": host.get("asn", ""),
                "isp": host.get("isp", ""),
                "country": host.get("country_name", ""),
                "country_code": host.get("country_code", ""),
                "city": host.get("city", ""),
                "latitude": host.get("latitude"),
                "longitude": host.get("longitude"),
                "os": host.get("os", ""),
                "ports": host.get("ports", []),
                "hostnames": host.get("hostnames", []),
                "domains": host.get("domains", []),
                "vulns": host.get("vulns", []),
                "tags": host.get("tags", []),
                "last_update": host.get("last_update", ""),
                "services": [],
            }

            for service in host.get("data", []):
                svc = {
                    "port": service.get("port", 0),
                    "transport": service.get("transport", "tcp"),
                    "product": service.get("product", ""),
                    "version": service.get("version", ""),
                    "module": service.get("_shodan", {}).get("module", ""),
                    "banner": service.get("data", "")[:200],
                }
                if "ssl" in service:
                    svc["ssl_subject"] = service["ssl"].get("cert", {}).get("subject", {})
                    svc["ssl_issuer"] = service["ssl"].get("cert", {}).get("issuer", {})
                    svc["ssl_expires"] = service["ssl"].get("cert", {}).get("expires", "")
                enrichment["services"].append(svc)

            # Calculate reputation score
            enrichment["reputation"] = self._calculate_reputation(enrichment)
            print(f"[+] {ip_address}: {len(enrichment['ports'])} ports, "
                  f"{len(enrichment['vulns'])} vulns, "
                  f"reputation: {enrichment['reputation']['level']}")
            return enrichment

        except shodan.APIError as e:
            print(f"[-] Shodan error for {ip_address}: {e}")
            return None

    def _calculate_reputation(self, data):
        """Calculate IP reputation score based on Shodan data."""
        score = 0
        factors = []

        # Vulnerability assessment
        vuln_count = len(data.get("vulns", []))
        if vuln_count > 10:
            score += 40
            factors.append(f"{vuln_count} known vulnerabilities")
        elif vuln_count > 5:
            score += 25
            factors.append(f"{vuln_count} known vulnerabilities")
        elif vuln_count > 0:
            score += 10
            factors.append(f"{vuln_count} known vulnerabilities")

        # Suspicious port analysis
        suspicious_ports = {4444, 5555, 6666, 8888, 9090, 1234, 31337,
                           6667, 6697, 8080, 8443, 3128, 1080}
        open_ports = set(data.get("ports", []))
        sus_found = open_ports.intersection(suspicious_ports)
        if sus_found:
            score += 15
            factors.append(f"suspicious ports: {sus_found}")

        # Tag-based assessment
        malicious_tags = {"self-signed", "cloud", "vpn", "proxy", "tor"}
        tags = set(data.get("tags", []))
        mal_tags = tags.intersection(malicious_tags)
        if mal_tags:
            score += 10
            factors.append(f"tags: {mal_tags}")

        # Too many open ports
        port_count = len(data.get("ports", []))
        if port_count > 20:
            score += 15
            factors.append(f"excessive open ports ({port_count})")

        level = (
            "critical" if score >= 50
            else "high" if score >= 35
            else "medium" if score >= 15
            else "low"
        )

        return {"score": score, "level": level, "factors": factors}

    def enrich_ip_free(self, ip_address):
        """Quick IP enrichment using free InternetDB API."""
        import requests
        resp = requests.get(f"https://internetdb.shodan.io/{ip_address}", timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            print(f"[+] InternetDB: {ip_address} -> "
                  f"{len(data.get('ports', []))} ports, "
                  f"{len(data.get('vulns', []))} vulns")
            return data
        return None

enricher = ShodanEnricher("YOUR_SHODAN_API_KEY")
result = enricher.enrich_ip("8.8.8.8")
print(json.dumps(result, indent=2, default=str))
```

### Paso 2: Comprobación de Reputación de IP por Lotes

```python
import time

def batch_ip_reputation(enricher, ip_list, output_file="ip_reputation.json"):
    """Check reputation for a list of IP addresses."""
    results = []
    for i, ip in enumerate(ip_list):
        result = enricher.enrich_ip(ip)
        if result:
            results.append(result)
        if (i + 1) % 10 == 0:
            print(f"  [{i+1}/{len(ip_list)}] Processed")
            time.sleep(1)  # Rate limiting

    # Sort by reputation score (highest risk first)
    results.sort(key=lambda x: x.get("reputation", {}).get("score", 0), reverse=True)

    with open(output_file, "w") as f:
        json.dump(results, f, indent=2, default=str)

    # Summary
    levels = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in results:
        level = r.get("reputation", {}).get("level", "low")
        levels[level] += 1

    print(f"\n=== Batch Reputation Summary ===")
    print(f"Total IPs: {len(results)}")
    for level, count in levels.items():
        print(f"  {level.upper()}: {count}")

    return results

suspicious_ips = ["203.0.113.1", "198.51.100.5", "192.0.2.100"]
results = batch_ip_reputation(enricher, suspicious_ips)
```

### Paso 3: Correlación de Infraestructura

```python
def correlate_infrastructure(enricher, ip_address):
    """Find related infrastructure based on shared attributes."""
    host_data = enricher.enrich_ip(ip_address)
    if not host_data:
        return {}

    correlations = {
        "same_org": [],
        "same_asn": [],
        "shared_ssl": [],
    }

    # Search for same organization
    org = host_data.get("organization", "")
    if org:
        try:
            results = enricher.api.search(f'org:"{org}"', limit=20)
            for match in results.get("matches", []):
                correlations["same_org"].append({
                    "ip": match.get("ip_str", ""),
                    "port": match.get("port", 0),
                    "product": match.get("product", ""),
                })
        except shodan.APIError:
            pass

    # Search for same SSL certificate
    for service in host_data.get("services", []):
        ssl_subject = service.get("ssl_subject", {})
        if ssl_subject:
            cn = ssl_subject.get("CN", "")
            if cn:
                try:
                    results = enricher.api.search(f'ssl.cert.subject.CN:"{cn}"', limit=20)
                    for match in results.get("matches", []):
                        correlations["shared_ssl"].append({
                            "ip": match.get("ip_str", ""),
                            "cn": cn,
                        })
                except shodan.APIError:
                    pass

    print(f"[+] Infrastructure correlations for {ip_address}:")
    print(f"  Same org: {len(correlations['same_org'])} hosts")
    print(f"  Shared SSL: {len(correlations['shared_ssl'])} hosts")
    return correlations
```

## Criterios de Validación

- La API de Shodan fue consultada correctamente con la autenticación adecuada
- El enriquecimiento de IP devuelve puertos, servicios, vulnerabilidades y geolocalización
- La puntuación de reputación clasifica las IP por nivel de amenaza
- El enriquecimiento por lotes gestiona correctamente la limitación de frecuencia
- La correlación de infraestructura identifica hosts relacionados
- La API gratuita InternetDB se utiliza para búsquedas de alto volumen

## Referencias

- [Shodan Developer API](https://developer.shodan.io/api)
- [Shodan InternetDB API](https://internetdb.shodan.io/)
- [Shodan Python Library](https://github.com/achillean/shodan-python)
- [Query.ai: Leveraging Shodan for Security Research](https://www.query.ai/resources/blogs/leveraging-shodan-for-security-research/)
- [Torq: Shodan IP Enrichment Workflow](https://kb.torq.io/en/articles/9350284-shodan-ip-address-enrichment-with-cache-workflow-template)
- [Recorded Future: Shodan Integration](https://support.recordedfuture.com/hc/en-us/articles/115001403928-Shodan)
