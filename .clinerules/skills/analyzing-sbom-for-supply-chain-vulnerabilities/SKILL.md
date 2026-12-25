---
name: analisis-de-sbom-para-vulnerabilidades-en-la-cadena-de-suministro
description: 'Analiza Software Bill de Materials (SBOM) en formatos CycloneDX y SPDX JSON
  para identificar vulnerabilidades en la cadena de suministro al correlacionar componentes
  contra la base de datos NVD CVE mediante la API NVD 2.0. Construye grafos de dependencias,
  calcula puntuaciones de riesgo, identifica rutas transitivas de vulnerabilidad, y genera informes
  de cumplimiento. Se activa para solicitudes que involucren análisis de SBOM, análisis de composición
  de software, evaluación de seguridad en la cadena de suministro, escaneo de vulnerabilidades
  de dependencias, parseo de CycloneDX/SPDX, o correlación CVE.

  '
domain: ciberseguridad
subdomain: seguridad-en-la-cadena-de-suministro
tags:
- SBOM
- CycloneDX
- SPDX
- NVD
- CVE
- cadena-de-suministro
- analisis-de-dependencias
- syft
- grype
atlas_techniques:
- AML.T0010Z
nist_ai_rmf:
- GOVERN-5.2
- MAP-1.6
- MANAGE-2.2
- GOVERN-1.1
- GOVERN-4.2
nist_csf:
- GV.SC-01
- GV.SC-03
- GV.SC-06
- GV.SC-07
mitre_attack:
- T1195.001
- T1195.002
- T1554
- T1190
---
# Análisis de SBOM para Vulnerabilidades en la Cadena de Suministro

## Cuándo usarlo

- Un nuevo requisito regulatorio (EO 14028, EU CRA) exige el análisis de SBOM para entregas de software
- El equipo de seguridad necesita evaluar riesgos de terceros al escanear SBOMs proporcionados por proveedores
- La pipeline CI/CD requiere un escaneo automatizado de vulnerabilidades contra SBOMs generados
- En respuesta a incidentes, se necesita determinar si una CVE recientemente revelada afecta software desplegado
- El equipo de adquisición requiere evaluación del riesgo en la cadena de suministro para la adquisición de software

**No usar** para el escaneo de vulnerabilidades en sistemas en ejecución; utilizar herramientas de escaneo de contenedores (Trivy, Grype CLI) o escáneres basados en host (Nessus, Qualys) en su lugar.

## Requisitos previos

- Archivo SBOM en formato JSON de CycloneDX (v1.4+) o SPDX (v2.3+)
- Python 3.9+ con las bibliotecas `requests`, `networkx` y `packaging` instaladas
- Clave API de NVD (gratuita, de https://nvd.nist.gov/developers/request-an-api-key) para límites de tasa más altos
- Acceso a la API NVD (https://services.nvd.nist.gov/rest/json/cves/2.0)
- Opcionalmente: syft para generar SBOMs, grype para validación cruzada

## Flujo de trabajo

### Paso 1: Generar SBOM (si no se proporciona)

Usa syft para crear un SBOM desde una imagen de contenedor o directorio del proyecto:

```bash
# Generate CycloneDX JSON from a container image
syft alpine:latest -o cyclonedx-json > sbom-cyclonedx.json

# Generate SPDX JSON from a project directory
syft dir:/path/to/project -o spdx-json > sbom-spdx.json

# Generate from a running container
syft docker:my-app-container -o cyclonedx-json > sbom.json
```

Syft admite más de 30 ecosistemas de paquetes, incluido npm, PyPI, Maven, módulos Go, apt, apk y RPM. El SBOM generado incluye nombres de paquetes, versiones, licencias, identificadores CPE y referencias PURL (Package URL).

### Paso 2: Parsear el SBOM y Extraer Componentes

Parsea el SBOM para extraer todos los componentes de software con sus identificadores:

**Estructura JSON CycloneDX:**
```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {
      "type": "library",
      "name": "lodash",
      "version": "4.17.20",
      "purl": "pkg:npm/lodash@4.17.20",
      "cpe": "cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*",
      "licenses": [{"license": {"id": "MIT"}}]
    }
  ],
  "dependencies": [
    {"ref": "pkg:npm/express@4.18.2", "dependsOn": ["pkg:npm/lodash@4.17.20"]}
  ]
}
```

**Estructura JSON SPDX:**
```json
{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {
      "name": "lodash",
      "versionInfo": "4.17.20",
      "externalRefs": [
        {"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.20"},
        {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*"}
      ],
      "licenseConcluded": "MIT"
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-express", "relatedSpdxElement": "SPDXRef-lodash",
     "relationshipType": "DEPENDS_ON"}
  ]
}
```

### Paso 3: Correlacionar Componentes con la Base de Datos NVD CVE

Consulta la API NVD 2.0 para encontrar vulnerabilidades conocidas para cada componente:

```python
import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def search_cves_by_cpe(cpe_name, api_key=None):
    params = {"cpeName": cpe_name, "resultsPerPage": 50}
    headers = {"apiKey": api_key} if api_key else {}
    resp = requests.get(NVD_API, params=params, headers=headers, timeout=30)
    resp.raise_for_status()
    return resp.json().get("vulnerabilities", [])

def search_cves_by_keyword(keyword, version=None, api_key=None):
    params = {"keywordSearch": keyword, "resultsPerPage": 50}
    headers = {"apiKey": api_key} if api_key else {}
    resp = requests.get(NVD_API, params=params, headers=headers, timeout=30)
    resp.raise_for_status()
    return resp.json().get("vulnerabilities", [])
```

La API NVD admite búsquedas por nombre CPE (más precisa), palabra clave, ID CVE y rangos de fechas. Límites de tasa: 5 solicitudes/30 segundos sin clave API, 50 solicitudes/30 segundos con clave.

### Paso 4: Construir Grafo de Dependencias e Identificar Riesgos Transitivos

Construye un grafo dirigido de dependencias para rastrear la propagación de vulnerabilidades:

```python
import networkx as nx

def build_dependency_graph(sbom):
    G = nx.DiGraph()
    # Add nodes for each component
    for comp in sbom["components"]:
        G.add_node(comp["purl"], name=comp["name"], version=comp["version"])
    # Add edges from dependency relationships
    for dep in sbom.get("dependencies", []):
        for child in dep.get("dependsOn", []):
            G.add_edge(dep["ref"], child)
    return G
```

El análisis de dependencias transitivas identifica componentes que no están incluidos directamente pero se obtienen mediante cadenas de dependencias. Una vulnerabilidad en una dependencia transitiva profundamente anidada (por ejemplo, a 4 niveles) sigue representando riesgo, aunque pueda ser más difícil de remediar.

Métricas clave del grafo para evaluación de riesgo:
- **In-degree**: cuántos componentes dependen de este uno (alto in-degree = alto blast radius)
- **Distancia al punto de entrada**: distancia desde el punto de entrada de la aplicación (más cercano = más explotable)
- **Centralidad entre nodos**: Componentes que se sitúan en muchas rutas de dependencias (riesgo de punto de bloqueo)

### Paso 5: Calcular Puntuaciones de Riesgo

Agrupa los datos de vulnerabilidad en componentes y puntuaciones de riesgo globales:

```
Risk Score Calculation:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
Component Risk = max(CVSS scores of all CVEs affecting the component)

Weighted Risk = Component Risk * Dependency Factor
  where Dependency Factor = 1.0 + (0.1 * in_degree)
  (more dependents = higher organizational impact)

Overall SBOM Risk = weighted average of all component risks
  weighted by dependency centrality

Risk Levels:
  CRITICAL: CVSS >= 9.0 or known exploited (CISA KEV)
  HIGH:     CVSS >= 7.0
  MEDIUM:   CVSS >= 4.0
  LOW:      CVSS < 4.0
```

### Paso 6: Validación Cruzada con Grype

Usa grype para escanear independientemente el SBOM y comparar hallazgos:

```bash
# Scan CycloneDX SBOM with grype
grype sbom:sbom-cyclonedx.json -o json > grype-results.json

# Scan SPDX SBOM
grype sbom:sbom-spdx.json -o table

# Filter by severity
grype sbom:sbom-cyclonedx.json --only-fixed --fail-on critical
```

Grype obtiene datos de vulnerabilidad desde NVD, advisories de seguridad de GitHub, SecDB de Alpine, bases de datos de Red Hat, Debian, Ubuntu, Amazon Linux y Oracle, proporcionando una cobertura más amplia que NVD sola.

### Paso 7: Generar Informe de Cumplimiento

Produce un informe estructurado adecuado para cumplimiento regulatorio:

```
SBOM VULNERABILITY ANALYSIS REPORT
====================================
SBOM File:         app-sbom-cyclonedx.json
Format:            CycloneDX v1.5
Analysis Date:     2026-03-19
Total Components:  247
Total Dependencies: 1,842 (direct: 34, transitive: 213)

VULNERABILITY SUMMARY
  Critical:  3 components / 5 CVEs
  High:      11 components / 18 CVEs
  Medium:    27 components / 41 CVEs
  Low:       8 components / 12 CVEs

CRITICAL FINDINGS
1. lodash@4.17.20
   CVE-2021-23337 (CVSS 7.2) - Command Injection via template
   CVE-2020-28500 (CVSS 5.3) - ReDoS in trimEnd
   Dependents: 14 components (high blast radius)
   Fix: Upgrade to 4.17.21+

2. log4j-core@2.14.1
   CVE-2021-44228 (CVSS 10.0) - Log4Shell RCE [CISA KEV]
   CVE-2021-45046 (CVSS 9.0) - Incomplete fix bypass
   Dependents: 8 components
   Fix: Upgrade to 2.17.1+

DEPENDENCY GRAPH RISKS
  Most depended-on: core-util@1.2.3 (47 dependents)
  Deepest chain: app -> framework -> adapter -> codec -> zlib (5 levels)
  Bottleneck components: 3 components on >50% of dependency paths

LICENSE COMPLIANCE
  Copyleft licenses found: 2 (GPL-3.0 in libxml2, AGPL-3.0 in mongodb-driver)
  Review required for commercial distribution
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **SBOM** | Software Bill of Materials; inventario formal de todos los componentes, bibliotecas y dependencias en un producto de software |
| **CycloneDX** | Estándar de SBOM mantenido por OWASP que soporta formatos JSON, XML y protobuf con gráficos de dependencias y datos de vulnerabilidad |
| **SPDX** | Estándar de SBOM de la Linux Foundation enfocado en cumplimiento de licencias con soporte para detalles a nivel de paquete, archivo y snippet |
| **PURL** | Package URL; esquema estandarizado para identificar paquetes de software entre ecosistemas (por ejemplo, pkg:npm/lodash@4.17.21) |
| **CPE** | Common Platform Enumeration; esquema de nomenclatura de NIST para productos IT usado para correlacionar con datos CVE de NVD |
| **NVD** | National Vulnerability Database; repositorio gubernamental de Estados Unidos de datos de vulnerabilidad indexados por identificadores CVE |
| **Dependencia Transitiva** | Una dependencia que no está declarada directamente pero se obtiene mediante la cadena de dependencias de las dependencias directas |
| **CISA KEV** | Catálogo de Vulnerabilidades Exploitadas Confirmadas por CISA; CVEs confirmados como explotados activamente en el entorno real |

## Herramientas y Sistemas

- **syft** (Anchore): Generador abierto de SBOM que soporta más de 30 ecosistemas de paquetes y salida en formatos CycloneDX/SPDX
- **grype** (Anchore): Escáner de vulnerabilidades que acepta SBOMs como entrada y correlaciona contra múltiples bases de datos de advisories
- **cyclonedx-python-lib**: Biblioteca Python para crear, parsear y validar SBOMs CycloneDX programáticamente
- **lib4sbom**: Biblioteca Python para parsear ambos formatos SBOM: SPDX y CycloneDX
- **nvdlib**: Wrapper en Python de la API NVD 2.0 que soporta consultas CVE y CPE con gestión de límites de tasa
- **OWASP Dependency-Track**: Plataforma para análisis continuo de SBOM, seguimiento de vulnerabilidades y cumplimiento de políticas