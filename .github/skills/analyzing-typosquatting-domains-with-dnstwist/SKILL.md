---
name: analizando-dominiostyposquatting-con-dnstwist
description: Genera permutaciones de dominio con dnstwist y verifica la resolución DNS para detectar typosquatting, phishing por homógrafos y riesgos de impersonación de marca contra tu organización. Úsalo cuando se te solicite supervisar dominios similares, investigar dominios de phishing o evaluar el riesgo de impersonación de marca.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- dnstwist
- typosquatting
- phishing
- domain-monitoring
- brand-protection
- homograph
- dns
- threat-intelligence
atlas_techniques:
- AML.T0073
- AML.T0052
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1583.001
- T1566.002
- T1598.003
- T1583.006
mitre_f3:
  tactics:
  - resource-development
  - reconnaissance
  - initial-access
  techniques:
  - id: T1583.001
    nombre: 'Adquirir Infraestructura: dominios'
    táctica: resource-development
    fuente: attack
  - id: F1020.002
    nombre: 'Crear Materiales Falsos: Sitio Web Falso'
    táctica: resource-development
    fuente: f3
  - id: T1598
    nombre: Phishing para información
    táctica: reconnaissance
    fuente: attack
  - id: T1593
    nombre: Buscar Sitios Web Abiertos/dominios
    táctica: reconnaissance
    fuente: attack
  - id: T1660
    nombre: Phishing
    táctica: initial-access
    fuente: attack
---
# Análisis de dominios Typosquatting con DNSTwist

## Descripción general

DNSTwist es un motor de permutación de nombres de dominio que genera nombres de dominio similares para detectar typosquatting, ataques de phishing por homógrafos y impersonación de marca. Crea miles de permutaciones de dominios mediante técnicas como sustitución de caracteres, transposición, inserción, omisión y reemplazo de homógrafos, luego verifica registros DNS (A, AAAA, NS, MX), calcula similitud de páginas web mediante hashing fuzzy (ssdeep) y perceptual (pHash), e identifica dominios registrados potencialmente maliciosos.

## Cuándo usarlo

- Cuando se investigue incidentes de seguridad que requieran análisis de dominios typosquatting con dnstwist
- Cuando se construyan reglas de detección o consultas de búsqueda de amenazas para este tipo de dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se valide la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Python 3.9+ con `dnstwist` instalado (`pip install dnstwist[full]`)
- opcional: Base de datos GeoIP para geolocalización de IPs
- opcional: Clave API de Shodan para enriquecimiento
- acceso a red para realizar consultas DNS
- Conocimiento de tipos de registradores DNS y registro de dominios

## Conceptos clave

### Técnicas de permutación de dominio

DNSTwist genera permutaciones mediante: adición (añadir caracteres), bitsquatting (errores de inversión de bits), homógrafos (caracteres Unicode visualmente similares como rn vs m), hífenación (añadir guiones), inserción (insertar caracteres), omisión (eliminar caracteres), repetición (repetir caracteres), reemplazo (reemplazar con teclas adyacentes del teclado), subdominio (insertar puntos), transposición (intercambiar caracteres adyacentes), intercambio de vocales (cambiar vocales) y basado en diccionario (añadir palabras comunes).

### Hashing fuzzy y similitud visual

DNSTwist utiliza ssdeep (hash sensible a localidad) para comparar contenido HTML y pHash (hash perceptual) para comparar capturas de pantalla de páginas web. Esto ayuda a identificar sitios de phishing clonados que imitan visualmente el sitio legítimo. Una alta puntuación de similitud indica una página de phishing probable.

### Flujo de detección

El flujo típico es: generar permutaciones de dominio → resolver registros DNS → verificar dominios registrados → comparar similitud de páginas web → marcar dominios sospechosos → alertar al equipo de seguridad → solicitar takedown. Para un dominio corporativo típico, dnstwist genera 5,000-10,000 permutaciones.

## Flujo de trabajo

### Paso 1: Escaneo básico de permutación de dominios

```python
import subprocess
import json
import csv
from datetime import datetime

def run_dnstwist_scan(domain, output_file=None):
    """Run dnstwist scan against a target domain."""
    cmd = [
        "dnstwist",
        "--registered",     # Only show registered domains
        "--format", "json", # Output in JSON
        "--nameservers", "8.8.8.8,1.1.1.1",
        "--threads", "50",
        "--mxcheck",        # Check MX records
        "--ssdeep",         # Fuzzy hash comparison
        "--geoip",          # GeoIP lookup
        domain,
    ]

    print(f"[*] Scanning permutations for: {domain}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)

    if result.returncode == 0:
        results = json.loads(result.stdout)
        registered = [r for r in results if r.get("dns_a") or r.get("dns_aaaa")]
        print(f"[+] Found {len(registered)} registered lookalike domains")

        if output_file:
            with open(output_file, "w") as f:
                json.dump(registered, f, indent=2)
            print(f"[+] Results saved to {output_file}")

        return registered
    else:
        print(f"[-] dnstwist error: {result.stderr}")
        return []

results = run_dnstwist_scan("example.com", "typosquat_results.json")
```

### Paso 2: Analizar y priorizar resultados

```python
def analyze_results(results, legitimate_ips=None):
    """Analyze dnstwist results and prioritize threats."""
    legitimate_ips = legitimate_ips or set()
    high_risk = []
    medium_risk = []
    low_risk = []

    for entry in results:
        domain = entry.get("domain", "")
        fuzzer = entry.get("fuzzer", "")
        dns_a = entry.get("dns_a", [])
        dns_mx = entry.get("dns_mx", [])
        ssdeep_score = entry.get("ssdeep_score", 0)

        risk_score = 0
        risk_factors = []

        # High similarity to legitimate site
        if ssdeep_score and ssdeep_score > 50:
            risk_score += 40
            risk_factors.append(f"high web similarity ({ssdeep_score}%)")

        # Has MX records (can receive email / phishing)
        if dns_mx:
            risk_score += 20
            risk_factors.append("has MX records (email capable)")

        # Recently registered (if whois data available)
        whois_created = entry.get("whois_created", "")
        if whois_created:
            try:
                created = datetime.fromisoformat(whois_created.replace("Z", "+00:00"))
                age_days = (datetime.now(created.tzinfo) - created).days
                if age_days < 30:
                    risk_score += 30
                    risk_factors.append(f"recently registered ({age_days} days)")
                elif age_days < 90:
                    risk_score += 15
                    risk_factors.append(f"registered {age_days} days ago")
            except (ValueError, TypeError):
                pass

        # Homoglyph attacks are highest risk
        if fuzzer == "homoglyph":
            risk_score += 25
            risk_factors.append("homoglyph (visually identical)")
        elif fuzzer in ("addition", "replacement", "transposition"):
            risk_score += 10
            risk_factors.append(f"permutation type: {fuzzer}")

        # Not pointing to legitimate infrastructure
        if dns_a and not set(dns_a).intersection(legitimate_ips):
            risk_score += 10
            risk_factors.append("different IP from legitimate")

        entry["risk_score"] = risk_score
        entry["risk_factors"] = risk_factors

        if risk_score >= 50:
            high_risk.append(entry)
        elif risk_score >= 25:
            medium_risk.append(entry)
        else:
            low_risk.append(entry)

    high_risk.sort(key=lambda x: x["risk_score"], reverse=True)
    medium_risk.sort(key=lambda x: x["risk_score"], reverse=True)

    print(f"\n=== Typosquatting Analysis ===")
    print(f"High Risk: {len(high_risk)}")
    print(f"Medium Risk: {len(medium_risk)}")
    print(f"Low Risk: {len(low_risk)}")

    if high_risk:
        print(f"\n--- High Risk Domains ---")
        for entry in high_risk[:10]:
            print(f"  {entry['domain']} (score: {entry['risk_score']})")
            for factor in entry['risk_factors']:
                print(f"    - {factor}")

    return {"high": high_risk, "medium": medium_risk, "low": low_risk}

analysis = analyze_results(results, legitimate_ips={"93.184.216.34"})
```

### Paso 3: Pipeline de supervisión continua

```python
import time
import hashlib

class TyposquatMonitor:
    def __init__(self, domains, known_domains_file="known_typosquats.json"):
        self.domains = domains
        self.known_file = known_domains_file
        self.known_domains = self._load_known()

    def _load_known(self):
        try:
            with open(self.known_file, "r") as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def _save_known(self):
        with open(self.known_file, "w") as f:
            json.dump(self.known_domains, f, indent=2)

    def scan_all_domains(self):
        """Scan all monitored domains for new typosquats."""
        new_findings = []
        for domain in self.domains:
            results = run_dnstwist_scan(domain)
            for entry in results:
                domain_key = entry.get("domain", "")
                if domain_key not in self.known_domains:
                    entry["first_seen"] = datetime.now().isoformat()
                    entry["monitored_domain"] = domain
                    self.known_domains[domain_key] = entry
                    new_findings.append(entry)
                    print(f"  [NEW] {domain_key} ({entry.get('fuzzer', '')})")

        self._save_known()
        print(f"\n[+] New typosquatting domains found: {len(new_findings)}")
        return new_findings

    def generate_alert(self, findings):
        """Generate alert for new high-risk typosquatting domains."""
        analysis = analyze_results(findings)
        alerts = []
        for entry in analysis["high"]:
            alerts.append({
                "severity": "HIGH",
                "domain": entry["domain"],
                "target": entry.get("monitored_domain", ""),
                "risk_score": entry["risk_score"],
                "risk_factors": entry["risk_factors"],
                "dns_a": entry.get("dns_a", []),
                "dns_mx": entry.get("dns_mx", []),
                "timestamp": datetime.now().isoformat(),
            })
        return alerts

monitor = TyposquatMonitor(["mycompany.com", "mycompany.org"])
new_findings = monitor.scan_all_domains()
alerts = monitor.generate_alert(new_findings)
```

### Paso 4: Exportar para listas negras y solicitudes de takedown

```python
def export_blocklist(analysis, output_file="blocklist.txt"):
    """Export high-risk domains as blocklist for firewall/proxy."""
    domains = []
    for entry in analysis["high"] + analysis["medium"]:
        domain = entry.get("domain", "")
        if domain:
            domains.append(domain)

    with open(output_file, "w") as f:
        f.write(f"# Typosquatting blocklist generated {datetime.now().isoformat()}\n")
        for d in sorted(set(domains)):
            f.write(f"{d}\n")

    print(f"[+] Blocklist saved: {len(domains)} domains -> {output_file}")
    return domains

def generate_takedown_report(high_risk_domains):
    """Generate takedown request report."""
    report = f"""# Domain Takedown Request
Generated: {datetime.now().isoformat()}

## Summary
{len(high_risk_domains)} domains identified as potential typosquatting/phishing.

## Domains Requiring Takedown
"""
    for entry in high_risk_domains:
        report += f"""
### {entry['domain']}
- **Permutation Type**: {entry.get('fuzzer', 'unknown')}
- **IP Address**: {', '.join(entry.get('dns_a', ['N/A']))}
- **MX Records**: {', '.join(entry.get('dns_mx', ['N/A']))}
- **Risk Score**: {entry.get('risk_score', 0)}
- **Risk Factors**: {'; '.join(entry.get('risk_factors', []))}
- **Web Similarity**: {entry.get('ssdeep_score', 'N/A')}%
"""
    with open("takedown_report.md", "w") as f:
        f.write(report)
    print("[+] Takedown report generated: takedown_report.md")

export_blocklist(analysis)
generate_takedown_report(analysis["high"])
```

## Criterios de validación

- DNSTwist genera permutaciones de dominio para el objetivo dominio
- La resolución DNS identifica dominios similares registrados
- El scoring de similitud web detecta páginas de phishing clonadas
- El scoring de riesgo prioriza dominios por nivel de amenaza
- La supervisión continua detecta nuevos typosquats registrados
- Se generan correctamente informes de listas negras y takedown

## Referencias

- [Repositorio GitHub de dnstwist](https://github.com/elceef/dnstwist)
- [Servicio en línea DNSTwister](https://dnstwister.report/)
- [HawkEye: Detectar Typosquatting con DNSTwist](https://hawk-eye.io/2022/11/how-to-detect-typosquatting-using-dnstwist/)
- [Darktrace: Supervisión de dominios Typosquatting](https://www.darktrace.com/blog/vigilance-in-action-monitoring-typosquatting-domains)
- [Seguridad Risk Advisors: Supervisión de dominio](https://sra.io/blog/domain-monitoring-fast-and-cheap/)
- [Conscia: Cómo detectar Typosquatting](https://conscia.com/blog/diving-deep-how-to-detect-typosquatting/)