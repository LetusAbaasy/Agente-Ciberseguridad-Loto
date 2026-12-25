---
name: inventario-y-descubrimiento-de-apis
description: Realice inventario y descubrimiento de APIs para identificar todos los puntos finales de API en el entorno de una organización, incluyendo APIs documentadas, no documentadas, fantasma (shadow), zombi y obsoletas. El evaluador utiliza análisis pasivo de tráfico, escaneo activo, enumeración DNS, análisis de JavaScript e inventario de recursos en la nube para construir un catálogo completo de APIs. Mapea a OWASP API9:2023 Gestión inadecuada del inventario.
domain: cybersecurity
subdomain: api-security
tags:
- seguridad-de-api
- owasp
- descubrimiento-de-api
- shadow-api
- inventario
- superficie-de-ataque
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1552.001
- T1078.004
- T1530
---

# Inventario y descubrimiento de APIs

## Cuándo utilizarlo

- Al mapear la superficie completa de ataque de API de una organización antes de una evaluación de seguridad.
- Al identificar APIs fantasma (shadow APIs) desplegadas por equipos de desarrollo sin revisión de seguridad.
- Al descubrir versiones de API obsoletas o zombi que siguen accesibles pero sin mantenimiento.
- Al encontrar puntos finales de API no documentados expuestos a través de aplicaciones móviles, SPA o microservicios.
- Al construir un inventario de APIs para requisitos de cumplimiento (PCI-DSS, SOC2, GDPR).

**No utilizar** sin autorización escrita. El descubrimiento de APIs implica escanear infraestructura de red y analizar tráfico.

## Requisitos previos

- Autorización escrita que especifique los dominios objetivo y rangos de red.
- Capacidad de captura pasiva de tráfico (tap de red, proxy o duplicación de tráfico en la nube).
- Herramientas de escaneo activo: Amass, `subfinder`, `httpx` y `nuclei`.
- Herramientas de análisis de JavaScript: LinkFinder, JS-Miner o analizadores personalizados.
- Acceso a la consola en la nube (AWS, Azure, GCP) para inventario de API Gateway.
- Burp Suite Professional para descubrimiento pasivo de puntos finales de API.

## Flujo de trabajo

### Paso 1: Descubrimiento pasivo de APIs a partir del análisis de tráfico

```python
import re
import json
from collections import defaultdict

# Parse HAR file from browser developer tools or proxy
def analyze_har_for_apis(har_file_path):
    """Extract API endpoints from HTTP Archive (HAR) file."""
    with open(har_file_path) as f:
        har = json.load(f)

    api_endpoints = defaultdict(lambda: {
        "methods": set(), "content_types": set(),
        "auth_types": set(), "count": 0
    })

    for entry in har["log"]["entries"]:
        url = entry["request"]["url"]
        method = entry["request"]["method"]

        # Identify API patterns
        api_patterns = [
            r'/api/', r'/v\d+/', r'/graphql', r'/rest/',
            r'/ws/', r'/rpc/', r'/grpc', r'/json',
        ]

        if any(re.search(p, url) for p in api_patterns):
            # Normalize the URL (remove query params and IDs)
            normalized = re.sub(r'\?.*$', '', url)
            normalized = re.sub(r'/\d+(/|$)', '/{id}\\1', normalized)
            normalized = re.sub(
                r'/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
                '/{uuid}', normalized)

            ep = api_endpoints[normalized]
            ep["methods"].add(method)
            ep["count"] += 1

            # Detect authentication type
            for header in entry["request"]["headers"]:
                name = header["name"].lower()
                if name == "authorization":
                    if "bearer" in header["value"].lower():
                        ep["auth_types"].add("Bearer/JWT")
                    elif "basic" in header["value"].lower():
                        ep["auth_types"].add("Basic")
                elif name == "x-api-key":
                    ep["auth_types"].add("API Key")

            # Detect content type
            content_type = next(
                (h["value"] for h in entry["request"]["headers"]
                 if h["name"].lower() == "content-type"), None)
            if content_type:
                ep["content_types"].add(content_type.split(";")[0])

    print(f"Discovered {len(api_endpoints)} unique API endpoints:\n")
    for url, info in sorted(api_endpoints.items()):
        methods = ", ".join(sorted(info["methods"]))
        auth = ", ".join(info["auth_types"]) or "None"
        print(f"  [{methods}] {url}")
        print(f"    Auth: {auth} | Requests: {info['count']}")

    return api_endpoints
```

### Paso 2: Descubrimiento activo de puntos finales de API

```bash
# DNS enumeration for API subdomains
amass enum -d example.com -o amass_results.txt
subfinder -d example.com -o subfinder_results.txt

# Filter for API-related subdomains
grep -iE '(api|rest|graphql|ws|gateway|backend|internal|staging|dev|v1|v2)' \
    amass_results.txt subfinder_results.txt | sort -u > api_subdomains.txt

# Check which subdomains are alive
cat api_subdomains.txt | httpx -status-code -content-length -title \
    -tech-detect -o live_apis.txt

# Probe common API paths on each live subdomain
cat api_subdomains.txt | while read domain; do
    for path in /api /api/v1 /api/v2 /graphql /swagger.json /openapi.json \
                /api-docs /docs /health /status /metrics /actuator; do
        curl -s -o /dev/null -w "%{http_code} %{url_effective}\n" \
            "https://${domain}${path}" 2>/dev/null | grep -v "^404"
    done
done
```

```python
import requests
import concurrent.futures

def discover_api_endpoints(base_domains):
    """Actively probe for API endpoints across discovered domains."""

    # Common API paths to test
    API_PATHS = [
        "/api", "/api/v1", "/api/v2", "/api/v3",
        "/graphql", "/gql", "/query",
        "/rest", "/json", "/rpc",
        "/swagger.json", "/swagger/v1/swagger.json",
        "/openapi.json", "/openapi.yaml", "/api-docs",
        "/docs", "/redoc", "/explorer",
        "/.well-known/openid-configuration",
        "/health", "/healthz", "/ready",
        "/status", "/info", "/version",
        "/metrics", "/prometheus",
        "/actuator", "/actuator/health", "/actuator/info",
        "/admin", "/admin/api", "/internal",
        "/debug", "/debug/vars", "/debug/pprof",
        "/ws", "/websocket", "/socket.io",
        "/grpc", "/twirp",
    ]

    discovered = []

    def check_endpoint(domain, path):
        for scheme in ["https", "http"]:
            url = f"{scheme}://{domain}{path}"
            try:
                resp = requests.get(url, timeout=5, allow_redirects=False,
                                  verify=False)  # TLS verification disabled for discovery; enable in production
                if resp.status_code not in (404, 502, 503):
                    return {
                        "url": url,
                        "status": resp.status_code,
                        "content_type": resp.headers.get("Content-Type", ""),
                        "server": resp.headers.get("Server", ""),
                        "size": len(resp.content),
                    }
            except requests.exceptions.RequestException:
                pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        futures = {}
        for domain in base_domains:
            for path in API_PATHS:
                future = executor.submit(check_endpoint, domain, path)
                futures[future] = (domain, path)

        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                discovered.append(result)
                print(f"  [FOUND] {result['url']} -> {result['status']} ({result['content_type']})")

    return discovered
```

### Paso 3: Análisis de código fuente JavaScript para puntos finales de API

```python
import re
import requests

def extract_apis_from_javascript(js_urls):
    """Extract API endpoints from JavaScript source files."""
    api_pattern = re.compile(
        r'''(?:['"`])((?:/api/|/v[0-9]+/|/graphql|/rest/)[^'"`\s<>{}]+)(?:['"`])''',
        re.IGNORECASE
    )
    url_pattern = re.compile(
        r'''(?:['"`])(https?://[a-zA-Z0-9._-]+(?:\.[a-zA-Z]{2,})+(?:/[^'"`\s<>{}]*)?)(?:['"`])'''
    )
    fetch_pattern = re.compile(
        r'''(?:fetch|axios|ajax|XMLHttpRequest|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*(?:['"`])([^'"`]+)'''
    )

    all_endpoints = set()

    for js_url in js_urls:
        try:
            resp = requests.get(js_url, timeout=10)
            content = resp.text

            # Extract relative API paths
            for match in api_pattern.findall(content):
                all_endpoints.add(("relative", match))

            # Extract absolute URLs
            for match in url_pattern.findall(content):
                if any(kw in match.lower() for kw in ["/api", "/v1", "/v2", "graphql"]):
                    all_endpoints.add(("absolute", match))

            # Extract from fetch/axios calls
            for match in fetch_pattern.findall(content):
                all_endpoints.add(("fetch", match))

        except requests.exceptions.RequestException:
            pass

    print(f"\nAPI endpoints discovered from JavaScript ({len(all_endpoints)}):")
    for source, endpoint in sorted(all_endpoints):
        print(f"  [{source}] {endpoint}")

    return all_endpoints

# Find JavaScript files from the target domain
def find_js_files(domain):
    """Discover JavaScript files from a web application."""
    resp = requests.get(f"https://{domain}", timeout=10)
    js_files = re.findall(r'src=["\']([^"\']+\.js[^"\']*)', resp.text)
    full_urls = []
    for js in js_files:
        if js.startswith("http"):
            full_urls.append(js)
        elif js.startswith("//"):
            full_urls.append(f"https:{js}")
        elif js.startswith("/"):
            full_urls.append(f"https://{domain}{js}")
    return full_urls
```

### Paso 4: Inventario de API Gateway en la nube

```python
import boto3

def inventory_aws_apis():
    """Inventory all APIs in AWS API Gateway."""
    apigw = boto3.client('apigateway')
    apigwv2 = boto3.client('apigatewayv2')

    apis = []

    # REST APIs (API Gateway v1)
    rest_apis = apigw.get_rest_apis()
    for api in rest_apis['items']:
        resources = apigw.get_resources(restApiId=api['id'])
        stages = apigw.get_stages(restApiId=api['id'])

        for stage in stages['item']:
            for resource in resources['items']:
                for method in resource.get('resourceMethods', {}).keys():
                    apis.append({
                        "type": "REST",
                        "name": api['name'],
                        "stage": stage['stageName'],
                        "path": resource['path'],
                        "method": method,
                        "url": f"https://{api['id']}.execute-api.{boto3.session.Session().region_name}.amazonaws.com/{stage['stageName']}{resource['path']}",
                        "created": str(api.get('createdDate', '')),
                    })

    # HTTP APIs (API Gateway v2)
    http_apis = apigwv2.get_apis()
    for api in http_apis['Items']:
        routes = apigwv2.get_routes(ApiId=api['ApiId'])
        stages = apigwv2.get_stages(ApiId=api['ApiId'])

        for route in routes['Items']:
            apis.append({
                "type": "HTTP",
                "name": api['Name'],
                "route": route['RouteKey'],
                "api_id": api['ApiId'],
                "protocol": api['ProtocolType'],
            })

    print(f"\nAWS API Inventory ({len(apis)} endpoints):")
    for api in apis:
        print(f"  [{api['type']}] {api.get('name')} - {api.get('method', '')} {api.get('path', api.get('route', ''))}")

    return apis
```

### Paso 5: Detección de versiones de API y shadow APIs

```python
def detect_shadow_and_zombie_apis(discovered_endpoints, documented_endpoints):
    """Compare discovered APIs against documented inventory."""

    # Normalize endpoints for comparison
    def normalize(ep):
        ep = re.sub(r'/v\d+/', '/vX/', ep)
        ep = re.sub(r'/\d+', '/{id}', ep)
        return ep.lower().rstrip('/')

    documented_normalized = {normalize(ep) for ep in documented_endpoints}

    shadow_apis = []  # Discovered but not documented
    zombie_apis = []  # Old versions still accessible

    for ep in discovered_endpoints:
        normalized = normalize(ep["url"])

        if normalized not in documented_normalized:
            # Check if it is an old version of a documented API
            if re.search(r'/v[0-9]+/', ep["url"]):
                zombie_apis.append(ep)
            else:
                shadow_apis.append(ep)

    print(f"\nShadow APIs (undocumented): {len(shadow_apis)}")
    for api in shadow_apis:
        print(f"  [SHADOW] {api['url']} -> {api['status']}")

    print(f"\nZombie APIs (deprecated versions): {len(zombie_apis)}")
    for api in zombie_apis:
        print(f"  [ZOMBIE] {api['url']} -> {api['status']}")

    # Check if zombie APIs lack security controls
    for api in zombie_apis:
        resp = requests.get(api["url"], timeout=5)
        if resp.status_code not in (401, 403):
            print(f"  [CRITICAL] Zombie API accessible without auth: {api['url']}")

    return shadow_apis, zombie_apis
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Shadow API (API fantasma)** | API desplegada por un equipo de desarrollo sin pasar por el proceso oficial de gestión o revisión de seguridad. |
| **Zombie API** | Versión antigua u obsoleta de una API que sigue activa y accesible, pero sin mantenimiento ni monitoreo. |
| **Inventario de APIs** | Catálogo integral de todas las APIs de una organización, incluyendo URLs, responsables, versiones, autenticación y clasificación de datos. |
| **Gestión inadecuada del inventario** | OWASP API9:2023: falta de mantenimiento de un inventario preciso de APIs, generando puntos finales no monitoreados ni protegidos. |
| **Superficie de ataque** | Conjunto total de puntos finales, métodos y parámetros de API con los que un atacante puede interactuar potencialmente. |
| **Proliferación de APIs (API Sprawl)** | Expansión descontrolada de APIs en una organización, habitualmente por adopción de microservicios sin gobernanza centralizada. |

## Herramientas y sistemas

- **Amass**: herramienta de OWASP para mapear superficie de ataque mediante enumeración DNS, scraping web y descubrimiento de APIs.
- **httpx**: herramienta rápida de sondeo HTTP para validar dominios descubiertos e identificar puntos finales de API activos.
- **nuclei**: escáner basado en plantillas para detectar documentación de API expuesta, endpoints de depuración y servicios mal configurados.
- **Swagger UI Detector**: herramienta para encontrar instancias públicas de documentación Swagger/OpenAPI en la organización.
- **Akto**: plataforma de seguridad de API que descubre APIs mediante análisis de tráfico y mantiene un inventario automatizado.

## Escenarios comunes

### Escenario: Evaluación empresarial de superficie de ataque de API

**Contexto**: una gran empresa cuenta con más de 200 equipos de desarrollo que usan microservicios. El equipo de seguridad sospecha que hay muchas APIs no documentadas expuestas a Internet y necesita un inventario integral para una auditoría.

**Enfoque**:
1. La enumeración DNS descubre 340 subdominios; 45 contienen palabras clave relacionadas con API (`api`, `rest`, `gateway`, `backend`).
2. El sondeo activo de todos los subdominios con listas de rutas de API descubre 127 puntos finales activos.
3. El análisis de JavaScript de la aplicación web principal revela 34 puntos finales de API, 8 de los cuales apuntan a servicios internos no documentados.
4. El inventario de AWS API Gateway muestra 67 APIs REST y 23 APIs HTTP en 12 cuentas.
5. El cruce con el catálogo oficial revela 31 shadow APIs (no documentadas) y 14 zombie APIs (versiones obsoletas).
6. 3 zombie APIs carecen de autenticación y exponen datos de clientes en endpoints que debían haberse dado de baja.
7. 2 shadow APIs exponen funciones administrativas internas a Internet sin autorización.

**Errores comunes**:
- Revisar solo los puntos finales documentados y pasar por alto shadow APIs desplegadas fuera del API gateway.
- No analizar paquetes de JavaScript donde las aplicaciones frontend codifican URLs de API.
- Omitir APIs en puertos no estándar o subrutas.
- No revisar múltiples versiones de API donde versiones anteriores pueden carecer de controles de seguridad.
- Asumir que todas las APIs pasan por el API gateway cuando algunas pueden estar expuestas directamente.

## Formato de salida

```
## API Inventory and Discovery Report

**Organization**: Example Corp
**Assessment Date**: 2024-12-15
**Domains Scanned**: 340

### Summary

| Category | Count |
|----------|-------|
| Total APIs Discovered | 127 |
| Documented APIs | 82 |
| Shadow APIs (undocumented) | 31 |
| Zombie APIs (deprecated) | 14 |
| APIs Without Authentication | 8 |
| APIs Exposing Sensitive Data | 5 |

### Critical Findings

1. **Zombie API**: api-v1.example.com/api/v1/users - Deprecated in 2022,
   still accessible, no authentication required, returns full user data
2. **Shadow API**: internal-tools.example.com/api/admin - Admin functions
   exposed to internet without authorization
3. **Exposed Documentation**: 12 Swagger UI instances accessible publicly,
   revealing full API schema and endpoint details
```
