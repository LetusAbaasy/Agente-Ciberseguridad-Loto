---
name: implementing-attack-surface-management
description: 'Implementa la gestión de superficie de ataque externa (EASM) usando Shodan, Censys
  y herramientas de ProjectDiscovery (subfinder, httpx, nuclei) para descubrimiento de activos,
  enumeración de subdominios, identificación de servicios y puntuación de exposición. Incluye un
  algoritmo de puntuación de riesgo ponderado basado en la metodología de análisis de superficie
  de ataque de OWASP y el Relative Attack Surface Quotient (RSQ). Úsalo al construir programas
  continuos de ASM o realizar reconocimiento externo para evaluaciones de seguridad.

  '
domain: cybersecurity
subdomain: offensive-security
tags:
- attack-surface
- reconnaissance
- shodan
- censys
- subfinder
- nuclei
- asset-discovery
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1078
- T1190
- T1059
- T1595
- T1592
---

# Implementación de Gestión de Superficie de Ataque

## Cuándo Usar

- Al construir un programa de gestión de superficie de ataque externa (EASM) desde cero
- Al realizar reconocimiento externo autorizado para pruebas de penetración
- Al monitorear continuamente la exposición organizacional en activos expuestos a Internet
- Al puntuar y priorizar riesgos de la superficie de ataque externa para remediación
- Al integrar múltiples herramientas de descubrimiento en una tubería ASM automatizada

## Prerrequisitos

- Python 3.8+ con las bibliotecas requests, shodan y censys instaladas
- Clave API de Shodan (el nivel gratuito ofrece 100 consultas/mes)
- ID y Secret de la API de Censys (nivel gratuito disponible)
- Herramientas de ProjectDiscovery instaladas: subfinder, httpx, nuclei
- Go 1.21+ para compilar herramientas de ProjectDiscovery desde el código fuente
- Autorización adecuada para todas las actividades de escaneo externo
- Dominios objetivo y rangos IP con documentación de alcance por escrito

## Instrucciones

### Fase 1: Enumeración de Subdominios con Múltiples Fuentes

Usa subfinder para el descubrimiento pasivo de subdominios aprovechando docenas de fuentes de datos,
incluidos registros de transparencia de certificados, conjuntos de datos DNS y motores de búsqueda.

```bash
# Install ProjectDiscovery tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Basic subdomain enumeration
subfinder -d example.com -o subdomains.txt

# Verbose with all sources and recursive enumeration
subfinder -d example.com -all -recursive -o subdomains_full.txt

# Multi-domain enumeration from file
subfinder -dL domains.txt -o all_subdomains.txt

# Using OWASP Amass for deeper enumeration
amass enum -d example.com -passive -o amass_subdomains.txt

# Merge and deduplicate results
cat subdomains.txt amass_subdomains.txt | sort -u > combined_subdomains.txt
```

### Fase 2: Descubrimiento de Hosts Activos y Huella de Servicios

Sondea los subdominios descubiertos para identificar hosts activos, tecnologías y servicios.

```bash
# HTTP probing with technology detection
cat combined_subdomains.txt | httpx -sc -cl -ct -title -tech-detect \
    -follow-redirects -json -o httpx_results.json

# Detailed service fingerprinting
cat combined_subdomains.txt | httpx -sc -cl -ct -title -tech-detect \
    -favicon -hash sha256 -jarm -cdn -cname \
    -follow-redirects -json -o httpx_detailed.json
```

### Fase 3: Descubrimiento de Activos con Shodan

Consulta Shodan para encontrar servicios expuestos, puertos abiertos y vulnerabilidades conocidas
asociadas con los activos descubiertos.

```python
import shodan

api = shodan.Shodan("YOUR_SHODAN_API_KEY")

# Search by organization
results = api.search("org:\"Example Corp\"")
for service in results["matches"]:
    print(f"{service['ip_str']}:{service['port']} - {service.get('product', 'unknown')}")
    if service.get("vulns"):
        for cve in service["vulns"]:
            print(f"  CVE: {cve}")

# Search by hostname
results = api.search("hostname:example.com")

# Search by SSL certificate
results = api.search("ssl.cert.subject.cn:example.com")

# Get host details with all services
host = api.host("93.184.216.34")
print(f"IP: {host['ip_str']}")
print(f"Ports: {host['ports']}")
print(f"Vulns: {host.get('vulns', [])}")
```

### Fase 4: Descubrimiento de Activos con Censys

Usa Censys para descubrir activos expuestos a Internet mediante búsqueda de certificados y hosts.

```python
from censys.search import CensysHosts, CensysCerts

# Host search
hosts = CensysHosts()
query = hosts.search("services.tls.certificates.leaf.subject.common_name: example.com")
for page in query:
    for host in page:
        print(f"IP: {host['ip']}")
        for service in host.get("services", []):
            print(f"  Port: {service['port']} Protocol: {service['transport_protocol']}")
            print(f"  Service: {service.get('service_name', 'unknown')}")

# Certificate transparency search
certs = CensysCerts()
query = certs.search("parsed.names: example.com")
for page in query:
    for cert in page:
        print(f"Fingerprint: {cert['fingerprint_sha256']}")
        print(f"Names: {cert.get('parsed', {}).get('names', [])}")
```

### Fase 5: Escaneo de Vulnerabilidades con Nuclei

Ejecuta escaneos de vulnerabilidades específicos contra los activos descubiertos usando plantillas de Nuclei.

```bash
# Update nuclei templates
nuclei -ut

# Scan with all templates
cat combined_subdomains.txt | httpx -silent | nuclei -o nuclei_results.txt

# Scan with specific severity
cat combined_subdomains.txt | httpx -silent | \
    nuclei -severity critical,high -o critical_findings.txt

# Scan with specific template categories
cat combined_subdomains.txt | httpx -silent | \
    nuclei -tags cve,misconfig,exposure -o categorized_findings.txt

# Scan for exposed panels and sensitive files
cat combined_subdomains.txt | httpx -silent | \
    nuclei -tags panel,exposure,config -o exposed_panels.txt
```

### Fase 6: Algoritmo de Puntuación de Exposición

Puntúa cada activo según los principios de análisis de superficie de ataque de OWASP, usando
una fórmula ponderada derivada del Relative Attack Surface Quotient (RSQ)
y la relación entre daño potencial y esfuerzo.

El algoritmo de puntuación considera:
1. **Puertos y servicios abiertos** - ponderados por riesgo del servicio (los puertos de administración puntúan más alto)
2. **Vulnerabilidades conocidas** - ponderadas por puntuación CVSS
3. **Antigüedad de la tecnología** - el software desactualizado aumenta la puntuación
4. **Nivel de exposición** - expuesto a Internet frente a acceso autenticado
5. **Sensibilidad de los datos** - según el tipo de servicio e indicadores de contenido

```python
# Exposure Score = sum of weighted factors, normalized to 0-100
# See agent.py for the full implementation
```

## Ejemplos

```bash
# Run complete ASM pipeline against a target domain
python agent.py \
    --domain example.com \
    --action full_scan \
    --shodan-key YOUR_KEY \
    --censys-id YOUR_ID \
    --censys-secret YOUR_SECRET \
    --output asm_report.json

# Subdomain enumeration only
python agent.py \
    --domain example.com \
    --action enumerate \
    --output subdomains.json

# Exposure scoring on previously discovered assets
python agent.py \
    --domain example.com \
    --action score \
    --input previous_scan.json \
    --output scored_assets.json

# Multi-domain scan from file
python agent.py \
    --domain-list targets.txt \
    --action full_scan \
    --output multi_domain_report.json
```
