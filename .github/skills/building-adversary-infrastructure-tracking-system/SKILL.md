---
name: building-adversary-infrastructure-tracking-system
description: Construye un sistema automatizado de seguimiento de infraestructura del adversario en Python (dnspython, python-whois, shodan, redx) que pivotea en todas las consultas DNS pasivas, registros de certificado transparency, datos WHOIS de registradores y enriquecimiento IP para mapear redes C2 de amenazas actor y flaggear nuevos dominios registrados coincidentes con patrones conocidos. Úsalo cuando pivotes desde indicadores conocidos para descubrir infraestructura relacionada de C2 o mantener un mapeo continuamente actualizado de las redes del actor amenaza.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- infrastructure-tracking
- passive-dns
- c2
- whois
- threat-actor
- pivoting
- threat-intelligence
- domain-analysis
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1583.001
- T1583.004
- T1596.001
- T1590.002
- T1071.001
---
# Construcción de sistema de seguimiento de infraestructura del adversario

## Descripción general

El sistema de seguimiento de infraestructura del adversario utiliza datos de registradores DNS pasivos, registros de certificado transparency, datos de registro WHOIS y enriquecimiento IP para descubrir, mapear y supervisar redes comando-and-control (C2) de amenazas actor. Los atacantes frecuentemente reutilizan proveedores de hosting, registradores, certificados SSL y patrones de nomenclatura en todas sus campañas, permitiendo a analistas pivotear desde indicadores conocidos para descubrir nueva infraestructura. Esta habilidad cubre la construcción de un sistema automatizado que identifique relaciones de infraestructura, detecte nuevos dominios registrados coincidentes con patrones del adversario y mantenga un mapeo continuamente actualizado de las redes del actor amenaza.

## Cuándo usarlo

- cuando estés desplegando o configurando capacidades de sistema de seguimiento de infraestructura del adversario en tu entorno
- cuando estés estableciendo controles de seguridad alineados con requisitos de cumplimiento
- cuando estés construyendo o mejorando la arquitectura de seguridad para este dominio
- cuando estés realizando evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Python 3.9+ con las bibliotecas `requests`, `dnspython`, `python-whois`, `shodan`, `networkx`
- Claves API: SecurityTrails, PassiveTotal/RiskIQ, Shodan, VirusTotal
- Acceso a fuentes de datos DNS pasivo
- Conocimiento de infraestructura DNS, hosting y registro de dominios
- Base de datos gráfica (Neo4j) o redX para visualización de relaciones

## Conceptos clave

### DNS Pasivo

El DNS pasivo captura datos históricos de resolución DNS, registrando qué dominios resolvieron a qué IPs y cuándo. A diferencia de consultas DNS activas, el DNS pasivo preserva relaciones históricas incluso después de cambios en registradores, permitiendo a analistas rastrear cambios en infraestructura, identificar patrones compartidos de hosting y descubrir dominios relacionados que resolvieron al mismo IP durante el tiempo.

### Pivoteo de Infraestructura

El pivoteo identifica infraestructura relacionada siguiendo conexiones: pivote por IP (encontrar todos los dominios en un IP), pivote por dominio (encontrar todos los IPs a los que resolvió un dominio), pivote WHOIS (encontrar dominios con mismo registrante), pivote certificado (encontrar hosts compartiendo certificados SSL) y pivote NS/MX (encontrar dominios usando mismos servidores de nombres o de correo).

### Patrones de Infraestructura del Adversario

Los actores amenaza muestran patrones: registradores preferidos (Namecheap, REG.RU, Tucows), proveedores de hosting preferidos (proveedores bulletproof, servicios en la nube), algoritmos generadores de dominios (DGA), patrones de nomenclatura consistentes y reutilización de certificados en todas las campañas.

## Flujo de trabajo

### Paso 1: Descubrimiento de infraestructura DNS pasivo

```python
import requests
import json
from collections import defaultdict
from datetime import datetime

class InfrastructureTracker:
    def __init__(self, securitytrails_key=None, vt_key=None, shodan_key=None):
        self.st_key = securitytrails_key
        self.vt_key = vt_key
        self.shodan_key = shodan_key
        self.infrastructure_graph = defaultdict(lambda: {"nodes": set(), "edges": []})

    def passive_dns_lookup(self, domain):
        """Query passive DNS for domain resolution history."""
        headers = {"apikey": self.st_key}
        url = f"https://api.securitytrails.com/v1/history/{domain}/dns/a"
        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code == 200:
            records = resp.json().get("records", [])
            history = []
            for record in records:
                for value in record.get("values", []):
                    history.append({
                        "domain": domain,
                        "ip": value.get("ip", ""),
                        "first_seen": record.get("first_seen", ""),
                        "last_seen": record.get("last_seen", ""),
                        "type": record.get("type", "a"),
                    })
            print(f"[+] Passive DNS for {domain}: {len(history)} records")
            return history
        return []

    def reverse_ip_lookup(self, ip_address):
        """Find all domains hosted on an IP address."""
        headers = {"apikey": self.st_key}
        url = f"https://api.securitytrails.com/v1/ips/nearby/{ip_address}"
        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code == 200:
            blocks = resp.json().get("blocks", [])
            domains = []
            for block in blocks:
                for site in block.get("sites", []):
                    domains.append(site)
            print(f"[+] Reverse IP for {ip_address}: {len(domains)} domains")
            return domains
        return []

    def whois_lookup(self, domain):
        """Get WHOIS registration data for pivoting."""
        headers = {"apikey": self.st_key}
        url = f"https://api.securitytrails.com/v1/domain/{domain}/whois"
        resp = requests.get(url, headers=headers, timeout=30)
        if resp.status_code == 200:
            data = resp.json()
            whois_data = {
                "domain": domain,
                "registrar": data.get("registrar", ""),
                "registrant_org": data.get("registrant_org", ""),
                "registrant_email": data.get("registrant_email", ""),
                "name_servers": data.get("nameServers", []),
                "created_date": data.get("createdDate", ""),
                "updated_date": data.get("updatedDate", ""),
                "expires_date": data.get("expiresDate", ""),
            }
            return whois_data
        return {}

    def pivot_from_seed(self, seed_indicator, indicator_type="domain", depth=2):
        """Recursively pivot from a seed indicator to discover infrastructure."""
        discovered = {"domains": set(), "ips": set(), "relationships": []}

        if indicator_type == "domain":
            discovered["domains"].add(seed_indicator)
            # Get IPs for domain
            pdns = self.passive_dns_lookup(seed_indicator)
            for record in pdns:
                ip = record["ip"]
                discovered["ips"].add(ip)
                discovered["relationships"].append({
                    "source": seed_indicator, "target": ip,
                    "type": "resolves_to",
                    "first_seen": record["first_seen"],
                    "last_seen": record["last_seen"],
                })

                if depth > 1:
                    # Reverse lookup on discovered IPs
                    reverse_domains = self.reverse_ip_lookup(ip)
                    for rd in reverse_domains[:20]:
                        discovered["domains"].add(rd)
                        discovered["relationships"].append({
                            "source": rd, "target": ip,
                            "type": "hosted_on",
                        })

        elif indicator_type == "ip":
            discovered["ips"].add(seed_indicator)
            domains = self.reverse_ip_lookup(seed_indicator)
            for domain in domains[:20]:
                discovered["domains"].add(domain)
                discovered["relationships"].append({
                    "source": domain, "target": seed_indicator,
                    "type": "hosted_on",
                })

        print(f"[+] Pivot from {seed_indicator}: "
              f"{len(discovered['domains'])} domains, "
              f"{len(discovered['ips'])} IPs, "
              f"{len(discovered['relationships'])} relationships")
        return discovered

tracker = InfrastructureTracker(
    securitytrails_key="YOUR_ST_KEY",
    vt_key="YOUR_VT_KEY",
)
```

### Paso 2: Construcción del grafo de infraestructura

```python
import networkx as nx

class InfrastructureGraph:
    def __init__(self):
        self.graph = nx.Graph()

    def add_discovery(self, discovery_data):
        """Add discovered infrastructure to graph."""
        for domain in discovery_data["domains"]:
            self.graph.add_node(domain, type="domain")
        for ip in discovery_data["ips"]:
            self.graph.add_node(ip, type="ip")
        for rel in discovery_data["relationships"]:
            self.graph.add_edge(
                rel["source"], rel["target"],
                relationship=rel["type"],
                first_seen=rel.get("first_seen", ""),
                last_seen=rel.get("last_seen", ""),
            )

    def find_clusters(self):
        """Identify infrastructure clusters."""
        components = list(nx.connected_components(self.graph))
        clusters = []
        for component in components:
            domains = [n for n in component if self.graph.nodes[n].get("type") == "domain"]
            ips = [n for n in component if self.graph.nodes[n].get("type") == "ip"]
            clusters.append({
                "size": len(component),
                "domains": sorted(domains),
                "ips": sorted(ips),
                "domain_count": len(domains),
                "ip_count": len(ips),
            })
        clusters.sort(key=lambda x: x["size"], reverse=True)
        print(f"[+] Infrastructure clusters: {len(clusters)}")
        return clusters

    def find_hub_nodes(self, top_n=10):
        """Find high-centrality nodes (shared infrastructure)."""
        centrality = nx.degree_centrality(self.graph)
        top_nodes = sorted(centrality.items(), key=lambda x: x[1], reverse=True)[:top_n]
        hubs = []
        for node, score in top_nodes:
            hubs.append({
                "node": node,
                "type": self.graph.nodes[node].get("type", "unknown"),
                "centrality": round(score, 4),
                "connections": self.graph.degree(node),
            })
        return hubs

    def export_graph(self, output_file="infrastructure_graph.json"):
        data = nx.node_link_data(self.graph)
        with open(output_file, "w") as f:
            json.dump(data, f, indent=2)
        print(f"[+] Graph exported: {self.graph.number_of_nodes()} nodes, "
              f"{self.graph.number_of_edges()} edges")

infra_graph = InfrastructureGraph()
discovery = tracker.pivot_from_seed("evil-domain.com", depth=2)
infra_graph.add_discovery(discovery)
clusters = infra_graph.find_clusters()
hubs = infra_graph.find_hub_nodes()
infra_graph.export_graph()
```

### Paso 3: Supervisión para nueva infraestructura

```python
import time

class InfrastructureMonitor:
    def __init__(self, tracker, known_indicators):
        self.tracker = tracker
        self.known = set(known_indicators)
        self.alerts = []

    def check_new_registrations(self, patterns):
        """Check for newly registered domains matching adversary patterns."""
        import re
        new_domains = []
        for pattern in patterns:
            # Query SecurityTrails for new domains matching pattern
            headers = {"apikey": self.tracker.st_key}
            url = "https://api.securitytrails.com/v1/domains/list"
            params = {"include_ips": "true", "page": 1}
            body = {"filter": {"keyword": pattern}}
            resp = requests.post(url, headers=headers, json=body, timeout=30)
            if resp.status_code == 200:
                records = resp.json().get("records", [])
                for record in records:
                    domain = record.get("hostname", "")
                    if domain not in self.known:
                        new_domains.append({
                            "domain": domain,
                            "pattern_matched": pattern,
                            "first_seen": datetime.now().isoformat(),
                        })
                        self.known.add(domain)

        if new_domains:
            print(f"[ALERT] {len(new_domains)} new domains matching patterns")
            self.alerts.extend(new_domains)
        return new_domains

    def generate_infrastructure_report(self, clusters, hubs):
        report = f"""# Adversary Infrastructure Tracking Report
Generated: {datetime.now().isoformat()}

## Summary
- Infrastructure clusters identified: {len(clusters)}
- Total domains tracked: {sum(c['domain_count'] for c in clusters)}
- Total IPs tracked: {sum(c['ip_count'] for c in clusters)}
- New domains detected: {len(self.alerts)}

## Top Infrastructure Hubs
| Node | Type | Connections | Centrality |
|------|------|-------------|------------|
"""
        for hub in hubs[:10]:
            report += (f"| {hub['node']} | {hub['type']} "
                       f"| {hub['connections']} | {hub['centrality']} |\n")

        report += "\n## Infrastructure Clusters\n"
        for i, cluster in enumerate(clusters[:5], 1):
            report += f"\n### Cluster {i} ({cluster['size']} nodes)\n"
            report += f"- Domains: {', '.join(cluster['domains'][:5])}\n"
            report += f"- IPs: {', '.join(cluster['ips'][:5])}\n"

        with open("infrastructure_report.md", "w") as f:
            f.write(report)
        print("[+] Infrastructure report saved")

monitor = InfrastructureMonitor(tracker, known_indicators=set())
```

## Criterios de validación

- Las consultas DNS pasivo devuelven datos históricos de resolución
- Las búsquedas inversas por IP descubren dominios alojados juntos
- El pivoteo de infraestructura expande desde indicadores semillas
- El análisis gráfico identifica clusters y nodos centrales
- La nueva infraestructura es detectada mediante supervisión de patrones
- Los informes generados incluyen recomendaciones accionables

## References

- [Juniper: Caza amenazas con DNS pasivo](https://blogs.juniper.net/en-us/threat-research/threat-hunting-with-passive-dns-discovering-the-attacker-infrastructure)
- [Censys: Seguimiento persistente avanzado de infraestructura](https://censys.com/blog/advanced-persistent-infrastructure-tracking)
- [Embee Research: Infraestructura maliciosa con pivoteo DNS](https://www.embeeresearch.io/infrastructure-analysis-with-dns-pivoting/)
- [Validin: Caza amenazas con DNS pasivo](https://www.validin.com/blog/announcing_validin_threat_hunting_platform/)
- [API de SecurityTrails](https://securitytrails.com/corp/api)
- [Hunt.io: Descubrimiento de infraestructura maliciosa](https://hunt.io/blog/practical-guide-unconvering-malicious-infrastructure)