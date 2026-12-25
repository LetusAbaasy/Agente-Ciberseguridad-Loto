---
name: analisis-de-inteligencia-de-sitios-de-fuga-de-ransomware
description: Supervisar de forma segura los sitios de fuga de datos (DLS) alojados en Tor que mantienen grupos de ransomware, para recopilar y extraer datos estructurados de publicaciones de víctimas, rastrear tendencias de actividad del grupo a lo largo del tiempo, y generar evaluaciones de riesgo específicas por sector y geografía. Utilizar cuando se realice la recolección de inteligencia de amenazas en grupos activos de ransomware o al construir informes proactivos de defensa basados en la actividad de los sitios de fuga.
domain: ciberseguridad
subdomain: inteligencia-de-amenaza
tags:
- ransomware
- sitio-de-fuga
- datos-de-fuga
- extorsión
- inteligencia-de-amenaza
- monitoreo-de-sitios-de-fuga
- dls
- rastreo-de-víctimas
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1657
- T1486
- T1567.002
- T1591
mitre_f3:
  tactics:
  - monetización
  - reconocimiento
  techniques:
  - id: F1018
    nombre: Convertir en criptomoneda
    táctica: monetización
    fuente: f3
  - id: F1029
    nombre: Recopilar información del cliente
    táctica: reconocimiento
    fuente: f3
  - id: T1593
    nombre: Buscar sitios web/dominios abiertos
    táctica: reconocimiento
    fuente: attack
  - id: F1025.003
    nombre: 'Transferencia electrónica de fondos: Transferencia bancaria'
    táctica: monetización
    fuente: f3
---
# Análisis de Inteligencia de Sitios de Fuga de Ransomware

## Descripción general

Los grupos de ransomware que operan bajo modelos de doble extorsión mantienen sitios de fuga de datos (DLS) en servicios ocultos de Tor donde publican nombres de víctimas, muestras de datos robados y temporizadores de cuenta regresiva para presionar el pago. En H1 2025, 96 grupos únicos de ransomware estuvieron activos, listando aproximadamente 535 víctimas por mes. Supervisar estos sitios proporciona inteligencia sobre grupos de amenaza activos, sectores objetivo, patrones geográficos y familias emergentes de ransomware. Esta habilidad cubre la recopilación segura de inteligencia de DLS, extracción de datos estructurados, seguimiento de tendencias de actividad del grupo y generación de evaluaciones de riesgo específicas por sector.

## Cuándo usarlo

- Cuando se investiguen incidentes de seguridad que requieran análisis de inteligencia de sitios de fuga de ransomware
- Cuando se construyan reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se valide la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Python 3.9+ con las bibliotecas `requests`, `beautifulsoup4`, `pandas`, `matplotlib`
- Proxy Tor (SOCKS5) para acceder a sitios .onion o feeds comerciales de supervisión de DLS
- Conocimiento del modelo empresarial de doble extorsión de ransomware
- Familiaridad con las principales familias de ransomware (Qilin, Akira, LockBit, BlackCat, Clop)
- Acceso a feeds de seguimiento de ransomware (Ransomwatch, RansomLook, DarkFeed)

## Conceptos clave

### Modelo de doble extorsión

Los grupos modernos de ransomware cifran los datos de la víctima y exfiltra antes de la cifrado. Los sitios de fuga sirven como presión pública: las víctimas se listan con un temporizador de cuenta regresiva, muestras parciales de datos y árboles de archivos. Si el rescate no se paga, los datos completos se publican. Algunos grupos han pasado a triple extorsión, añadiendo amenazas de DDoS o contactando directamente a clientes de las víctimas.

### Valor de la inteligencia de sitios de fuga

Los sitios de fuga proporcionan: identificación de víctima (nombre de empresa, sector, país), cronología del ataque (cuándo se listó, plazo final, cuándo se publicaron los datos), estimaciones de volumen de datos, evaluación de capacidad del grupo (sectores objetivo, frecuencia de ataques, ritmo operativo) y análisis de tendencias (grupos emergentes, rebranding, caídas por parte de las fuerzas del orden).

### Prácticas seguras de recopilación

Nunca acceda directamente a los sitios de fuga en entornos de producción. Utilice servicios de supervisión especializados (Ransomwatch, DarkFeed, KELA, Flashpoint), máquinas virtuales de investigación aisladas con Tor, plataformas comerciales de inteligencia de amenazas o conjuntos de datos mantenidos por la comunidad. Todo análisis debe realizarse en entornos aislados con autorización adecuada.

## Flujo de trabajo

### Paso 1: Ingesta de datos de sitios de fuga de ransomware desde feeds públicos

```python
import requests
import json
import pandas as pd
from datetime import datetime, timedelta
from collections import Counter

class RansomwareIntelCollector:
    """Collect ransomware DLS intelligence from public tracking sources."""

    RANSOMWATCH_API = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"
    RANSOMWATCH_GROUPS = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json"

    def __init__(self):
        self.posts = []
        self.groups = []

    def fetch_ransomwatch_data(self):
        """Fetch ransomware victim posts from ransomwatch."""
        resp = requests.get(self.RANSOMWATCH_API, timeout=30)
        if resp.status_code == 200:
            self.posts = resp.json()
            print(f"[+] Loaded {len(self.posts)} victim posts from ransomwatch")
        else:
            print(f"[-] Failed to fetch posts: {resp.status_code}")

        resp = requests.get(self.RANSOMWATCH_GROUPS, timeout=30)
        if resp.status_code == 200:
            self.groups = resp.json()
            print(f"[+] Loaded {len(self.groups)} ransomware group profiles")

        return self.posts

    def get_recent_victims(self, days=30):
        """Get victims posted in the last N days."""
        cutoff = datetime.now() - timedelta(days=days)
        recent = []
        for post in self.posts:
            try:
                discovered = datetime.fromisoformat(
                    post.get("discovered", "").replace("Z", "+00:00")
                )
                if discovered.replace(tzinfo=None) >= cutoff:
                    recent.append(post)
            except (ValueError, TypeError):
                continue
        print(f"[+] {len(recent)} victims in last {days} days")
        return recent

    def get_group_activity(self, group_name):
        """Get all posts by a specific ransomware group."""
        group_posts = [
            p for p in self.posts
            if p.get("group_name", "").lower() == group_name.lower()
        ]
        print(f"[+] {group_name}: {len(group_posts)} total victims")
        return group_posts

collector = RansomwareIntelCollector()
collector.fetch_ransomwatch_data()
recent = collector.get_recent_victims(days=30)
```

### Paso 2: Análisis de actividad del grupo y tendencias

```python
def analyze_group_trends(posts, top_n=15):
    """Analyze ransomware group activity trends."""
    group_counts = Counter(p.get("group_name", "unknown") for p in posts)
    monthly_activity = {}

    for post in posts:
        try:
            date = datetime.fromisoformat(
                post.get("discovered", "").replace("Z", "+00:00")
            )
            month_key = date.strftime("%Y-%m")
            group = post.get("group_name", "unknown")
            if month_key not in monthly_activity:
                monthly_activity[month_key] = Counter()
            monthly_activity[month_key][group] += 1
        except (ValueError, TypeError):
            continue

    analysis = {
        "total_posts": len(posts),
        "unique_groups": len(group_counts),
        "top_groups": group_counts.most_common(top_n),
        "monthly_totals": {
            month: sum(counts.values())
            for month, counts in sorted(monthly_activity.items())
        },
        "monthly_top_groups": {
            month: counts.most_common(5)
            for month, counts in sorted(monthly_activity.items())
        },
    }

    print(f"\n=== Ransomware Group Activity ===")
    print(f"Total victims tracked: {analysis['total_posts']}")
    print(f"Active groups: {analysis['unique_groups']}")
    print(f"\nTop {top_n} Groups:")
    for group, count in analysis["top_groups"]:
        print(f"  {group}: {count} victims")

    return analysis

trends = analyze_group_trends(collector.posts)
```

### Paso 3: Evaluación de riesgo por sector y geografía

```python
def assess_sector_risk(posts, target_sector=None, target_country=None):
    """Assess ransomware risk for specific sector or geography."""
    sector_data = {}
    country_data = {}

    for post in posts:
        # Extract sector if available (not all feeds include this)
        sector = post.get("sector", post.get("industry", "unknown"))
        country = post.get("country", "unknown")

        if sector not in sector_data:
            sector_data[sector] = {"count": 0, "groups": Counter(), "recent": []}
        sector_data[sector]["count"] += 1
        sector_data[sector]["groups"][post.get("group_name", "")] += 1

        if country not in country_data:
            country_data[country] = {"count": 0, "groups": Counter()}
        country_data[country]["count"] += 1
        country_data[country]["groups"][post.get("group_name", "")] += 1

    # Sector risk scoring
    total = len(posts)
    risk_assessment = {
        "total_victims": total,
        "sectors": {},
        "countries": {},
    }

    for sector, data in sorted(sector_data.items(), key=lambda x: -x[1]["count"]):
        pct = (data["count"] / total * 100) if total > 0 else 0
        risk_assessment["sectors"][sector] = {
            "victim_count": data["count"],
            "percentage": round(pct, 1),
            "top_groups": data["groups"].most_common(5),
            "risk_level": (
                "critical" if pct > 15
                else "high" if pct > 8
                else "medium" if pct > 3
                else "low"
            ),
        }

    for country, data in sorted(country_data.items(), key=lambda x: -x[1]["count"]):
        pct = (data["count"] / total * 100) if total > 0 else 0
        risk_assessment["countries"][country] = {
            "victim_count": data["count"],
            "percentage": round(pct, 1),
            "top_groups": data["groups"].most_common(5),
        }

    return risk_assessment

risk = assess_sector_risk(collector.posts)
```

### Paso 4: Seguimiento de grupos emergentes y rebranding

```python
def track_new_groups(posts, lookback_days=90):
    """Identify newly emerged ransomware groups."""
    group_first_seen = {}
    for post in posts:
        group = post.get("group_name", "")
        try:
            date = datetime.fromisoformat(
                post.get("discovered", "").replace("Z", "+00:00")
            )
            if group not in group_first_seen or date < group_first_seen[group]["first_seen"]:
                group_first_seen[group] = {
                    "first_seen": date,
                    "first_victim": post.get("post_title", ""),
                }
        except (ValueError, TypeError):
            continue

    cutoff = datetime.now() - timedelta(days=lookback_days)
    new_groups = {
        group: info for group, info in group_first_seen.items()
        if info["first_seen"].replace(tzinfo=None) >= cutoff
    }

    # Count total victims per new group
    for group in new_groups:
        victims = [p for p in posts if p.get("group_name") == group]
        new_groups[group]["total_victims"] = len(victims)
        new_groups[group]["avg_per_month"] = round(
            len(victims) / max(1, lookback_days / 30), 1
        )

    print(f"\n=== New Groups (last {lookback_days} days) ===")
    for group, info in sorted(new_groups.items(), key=lambda x: -x[1]["total_victims"]):
        print(f"  {group}: {info['total_victims']} victims, "
              f"first seen {info['first_seen'].strftime('%Y-%m-%d')}")

    return new_groups

new_groups = track_new_groups(collector.posts, lookback_days=90)
```

### Paso 5: Generación de informes de inteligencia

```python
def generate_ransomware_intel_report(trends, risk, new_groups):
    """Generate ransomware threat intelligence report."""
    report = f"""# Ransomware Threat Intelligence Report
Generated: {datetime.now().isoformat()}

## Executive Summary
- **Total victims tracked**: {trends['total_posts']}
- **Active ransomware groups**: {trends['unique_groups']}
- **New groups (last 90 days)**: {len(new_groups)}

## Top Active Groups
| Rank | Group | Victims |
|------|-------|---------|
"""
    for i, (group, count) in enumerate(trends["top_groups"][:10], 1):
        report += f"| {i} | {group} | {count} |\n"

    report += "\n## New Emerging Groups\n"
    for group, info in sorted(new_groups.items(), key=lambda x: -x[1]["total_victims"])[:10]:
        report += f"- **{group}**: {info['total_victims']} victims since {info['first_seen'].strftime('%Y-%m-%d')}\n"

    report += "\n## Sector Risk Assessment\n"
    report += "| Sector | Victims | % | Risk Level |\n|--------|---------|---|------------|\n"
    for sector, data in list(risk["sectors"].items())[:10]:
        report += f"| {sector} | {data['victim_count']} | {data['percentage']}% | {data['risk_level'].upper()} |\n"

    report += """
## Recommendations
1. Monitor DLS feeds daily for your organization and supply chain partners
2. Prioritize patching vulnerabilities exploited by top active groups
3. Implement offline backup strategy to reduce extortion leverage
4. Conduct tabletop exercises for ransomware scenario response
5. Share indicators with sector ISACs and threat sharing communities
"""
    with open("ransomware_intel_report.md", "w") as f:
        f.write(report)
    print("[+] Report saved: ransomware_intel_report.md")
    return report

generate_ransomware_intel_report(trends, risk, new_groups)
```

## Criterios de validación

- Datos de víctimas de ransomware ingesta desde feeds públicos de seguimiento
- Tendencias de actividad del grupo analizadas con desglose mensual
- Evaluación de riesgo por sector y geografía generada
- Grupos nuevos y emergentes identificados con métricas de actividad
- Informe de inteligencia generado con recomendaciones accionables
- Todas las recopilaciones realizadas mediante fuentes públicas autorizadas

## Referencias

- [GitHub de Ransomwatch](https://github.com/joshhighet/ransomwatch)
- [SOCRadar: Estadísticas principales de ransomware 2025](https://socradar.io/blog/top-20-ransomware-statistics-to-know-2025/)
- [Bitsight: Tendencias de ransomware y Deep Web](https://www.bitsight.com/underground/ransomware)
- [Sophos: Informes de inteligencia de amenazas 2025](https://www.sophos.com/en-us/blog/threat-intelligence-executive-report-volume-2025-number-6)
- [H-ISAC: Informe sobre sitios de fuga de datos de ransomware](https://www.aha.org/h-isac-green-reports/2025-08-26-h-isac-tlp-ransomware-data-leak-sites-report-august-26-2025)
- [CYFIRMA: Informes semanales de inteligencia](https://www.cyfirma.com/news/weekly-intelligence-report-16-january-2026/)