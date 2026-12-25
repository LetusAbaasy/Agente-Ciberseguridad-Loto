---
name: triaje-de-vulnerabilidades-con-el-marco-ssvc
description: Realiza triaje y priorización de vulnerabilidades con el árbol de
  decisión Stakeholder-Specific Vulnerability Categorization (SSVC) de CISA,
  ponderando el estado de explotación (mediante el catálogo KEV de CISA y la API
  EPSS de FIRST), el impacto técnico, la automatizabilidad y la prevalencia en la
  misión para emitir decisiones Track/Track*/Attend/Act. Úselo al priorizar
  resultados de escaneos de vulnerabilidades (OpenVAS, Nessus, Qualys) para la
  planificación de remediación más allá de las puntuaciones CVSS sin procesar.
domain: cybersecurity
subdomain: vulnerability-management
tags:
- ssvc
- triaje-de-vulnerabilidades
- cisa
- priorizacion-de-vulnerabilidades
- arbol-de-decision
- cvss
- remediacion
- gestion-de-riesgos
nist_csf:
- ID.RA-01
- ID.RA-02
- ID.IM-02
- ID.RA-06
mitre_attack:
- T1190
- T1203
- T1068
---

# Triaje de vulnerabilidades con el marco SSVC

## Descripción general

El marco Stakeholder-Specific Vulnerability Categorization (SSVC), desarrollado por el Software Engineering Institute (SEI) de la Universidad Carnegie Mellon en colaboración con CISA, proporciona una metodología estructurada de árbol de decisión para la priorización de vulnerabilidades. A diferencia de CVSS por sí solo, SSVC considera el estado de explotación, el impacto técnico, la automatizabilidad, la prevalencia en la misión y el impacto en el bienestar público para producir uno de cuatro resultados accionables: **Track**, **Track***, **Attend** o **Act**.

## Cuándo utilizar

- Al gestionar operaciones de seguridad que requieren triaje de vulnerabilidades con el marco SSVC
- Al mejorar la madurez del programa de seguridad y los procesos operativos
- Al establecer procedimientos estandarizados para los flujos de trabajo del equipo de seguridad
- Al integrar inteligencia de amenazas o datos de vulnerabilidades en las operaciones

## Requisitos previos

- Python 3.9+ con las bibliotecas `requests`, `pandas` y `jinja2`
- Acceso a la API del catálogo KEV de CISA y a la API EPSS de FIRST
- Clave API de NVD (opcional, para límites de tasa más altos)
- Resultados de escaneos de vulnerabilidades de herramientas como OpenVAS, Nessus o Qualys

## Puntos de decisión SSVC

### 1. Estado de explotación
Evalúe la actividad de explotación actual:
- **None** - No hay evidencia de explotación activa
- **PoC** - Existe una prueba de concepto públicamente
- **Active** - Se observa explotación activa en la naturaleza (revise CISA KEV)

```bash
# Check if a CVE is in CISA Known Exploited Vulnerabilities catalog
curl -s "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" | \
  python3 -c "import sys,json; data=json.load(sys.stdin); cves=[v['cveID'] for v in data['vulnerabilities']]; print('Active' if 'CVE-2024-3400' in cves else 'Check PoC/None')"
```

### 2. Impacto técnico
Determine el alcance del compromiso si se explota:
- **Partial** - Limitado a un subconjunto de la funcionalidad o datos del sistema
- **Total** - Control total del sistema afectado, acceso completo a los datos

### 3. Automatizabilidad
Evalúe si la explotación puede automatizarse a escala:
- **No** - Requiere explotación manual y dirigida por víctima
- **Yes** - Puede automatizarse con scripts o propagarse tipo gusano

### 4. Prevalencia en la misión
Qué tan extendido está el producto afectado en su entorno:
- **Minimal** - Despliegue limitado, sistemas no críticos
- **Support** - Apoya indirectamente funciones críticas para la misión
- **Essential** - Habilita directamente capacidades centrales de la misión

### 5. Impacto en el bienestar público
Consecuencias potenciales para la seguridad física y el bienestar público:
- **Minimal** - Impacto insignificante en la seguridad o los servicios públicos
- **Material** - Degradación notable de los servicios públicos
- **Irreversible** - Pérdida de vidas, daños materiales graves o fallo de infraestructura crítica

## Resultados de decisión SSVC

| Resultado | Acción requerida | SLA |
|-----------|------------------|-----|
| **Track** | Monitorear, remediar en el ciclo normal de parches | 90 días |
| **Track*** | Monitorear de cerca, priorizar en la siguiente ventana de parches | 60 días |
| **Attend** | Escalar a la alta dirección, acelerar la remediación | 14 días |
| **Act** | Aplicar mitigaciones de inmediato, conocimiento a nivel ejecutivo | 48 horas |

## Flujo de trabajo

### Paso 1: Ingerir datos de vulnerabilidades
```python
import requests
import json

# Fetch CISA KEV catalog
kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
kev_data = requests.get(kev_url).json()
kev_cves = {v['cveID'] for v in kev_data['vulnerabilities']}

# Fetch EPSS scores for context
epss_url = "https://api.first.org/data/v1/epss"
epss_response = requests.get(epss_url, params={"cve": "CVE-2024-3400"}).json()
```

### Paso 2: Evaluar cada punto de decisión
```python
def evaluate_exploitation(cve_id, kev_set):
    """Determine exploitation status from CISA KEV and EPSS data."""
    if cve_id in kev_set:
        return "active"
    epss = requests.get(
        "https://api.first.org/data/v1/epss",
        params={"cve": cve_id}
    ).json()
    if epss.get("data"):
        score = float(epss["data"][0].get("epss", 0))
        if score > 0.5:
            return "poc"
    return "none"

def evaluate_technical_impact(cvss_vector):
    """Parse CVSS vector for scope and impact metrics."""
    if "S:C" in cvss_vector or "C:H/I:H/A:H" in cvss_vector:
        return "total"
    return "partial"

def evaluate_automatability(cvss_vector, cve_description):
    """Check if attack vector is network-based with low complexity."""
    if "AV:N" in cvss_vector and "AC:L" in cvss_vector and "UI:N" in cvss_vector:
        return "yes"
    return "no"
```

### Paso 3: Aplicar el árbol de decisión SSVC
```python
def ssvc_decision(exploitation, tech_impact, automatability, mission_prevalence, public_wellbeing):
    """CISA SSVC decision tree implementation."""
    if exploitation == "active":
        if tech_impact == "total" or automatability == "yes":
            return "Act"
        if mission_prevalence in ("essential", "support"):
            return "Act"
        return "Attend"
    if exploitation == "poc":
        if automatability == "yes" and tech_impact == "total":
            return "Attend"
        if mission_prevalence == "essential":
            return "Attend"
        return "Track*"
    # exploitation == "none"
    if tech_impact == "total" and mission_prevalence == "essential":
        return "Track*"
    return "Track"
```

### Paso 4: Generar informe de triaje
```bash
# Run the SSVC triage script against scan results
python3 scripts/process.py --input scan_results.csv --output ssvc_triage_report.json

# View summary
cat ssvc_triage_report.json | python3 -m json.tool | head -50
```

## Integración con escáneres de vulnerabilidades

### Importar desde CSV de Nessus
```bash
# Export Nessus scan as CSV, then process
python3 scripts/process.py \
  --input nessus_export.csv \
  --format nessus \
  --output ssvc_results.json
```

### Importar desde OpenVAS
```bash
# Export OpenVAS results as XML
python3 scripts/process.py \
  --input openvas_report.xml \
  --format openvas \
  --output ssvc_results.json
```

## Validación y pruebas

```bash
# Test SSVC decision logic with known CVEs
python3 -c "
from scripts.process import ssvc_decision
# CVE-2024-3400 - Palo Alto PAN-OS command injection (KEV listed)
assert ssvc_decision('active', 'total', 'yes', 'essential', 'material') == 'Act'
# CVE-2024-21887 - Ivanti Connect Secure (PoC available)
assert ssvc_decision('poc', 'total', 'yes', 'support', 'minimal') == 'Attend'
print('All SSVC decision tests passed')
"
```

## Referencias

- [CISA SSVC Framework](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc)
- [CERT/CC SSVC Documentation](https://certcc.github.io/SSVC/)
- [CISA SSVC Guide PDF](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf)
- [FIRST EPSS API](https://www.first.org/epss/)
- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
