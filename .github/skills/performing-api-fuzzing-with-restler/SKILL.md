---
name: fuzzing-de-api-con-restler
description: Utilice Microsoft RESTler para realizar fuzzing con estado (stateful) en APIs REST: compile una especificación OpenAPI/Swagger en una gramática RESTler, configure la autenticación y ejecute los modos test, fuzz-lean y fuzz que generan secuencias de solicitudes que ejercitan dependencias productor-consumidor, detectando errores 500, omisiones de autenticación, fugas de recursos y errores de inyección.
domain: cybersecurity
subdomain: api-security
tags:
- seguridad-de-api
- fuzzing
- restler
- pruebas-automatizadas
- openapi
- pruebas-con-estado
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1552.001
- T1055
- T1059
---

# Fuzzing de API con RESTler

## Cuándo utilizarlo

- Al realizar pruebas de seguridad automatizadas de APIs REST a partir de sus especificaciones OpenAPI/Swagger.
- Al descubrir errores que solo se manifiestan mediante secuencias específicas de llamadas API (pruebas con estado).
- Al localizar respuestas `500 Internal Server Error` que indiquen excepciones no controladas o fallos críticos.
- Al probar la validación de entradas de API enviando payloads malformados, de borde y de inyección.
- Al ejecutar pruebas continuas de regresión de seguridad en pipelines CI/CD para cambios de API.

**No utilizar** contra entornos de producción sin autorización explícita y monitoreo. RESTler crea y elimina recursos de forma agresiva durante el fuzzing.

## Requisitos previos

- Autorización escrita que especifique la API objetivo y el alcance aceptable de pruebas.
- Python 3.12+ y runtime .NET 8.0 instalados.
- RESTler descargado desde `https://github.com/microsoft/restler-fuzzer`.
- Especificación OpenAPI/Swagger (v2 o v3) para la API objetivo.
- Credenciales de autenticación de la API (tokens, claves API u OAuth).
- Entorno aislado de pruebas/staging (RESTler puede crear miles de recursos por hora).

## Flujo de trabajo

### Paso 1: Instalación y configuración de RESTler

```bash
# Clone and build RESTler
git clone https://github.com/microsoft/restler-fuzzer.git
cd restler-fuzzer

# Build RESTler
python3 ./build-restler.py --dest_dir /opt/restler

# Verify installation
/opt/restler/restler/Restler --help

# Alternative: Use pre-built release
# Download from https://github.com/microsoft/restler-fuzzer/releases
```

### Paso 2: Compilar la especificación de la API

```bash
# Compile the OpenAPI spec into a RESTler fuzzing grammar
/opt/restler/restler/Restler compile \
    --api_spec /path/to/openapi.yaml

# Output directory structure:
# Compile/
#   grammar.py          - Generated fuzzing grammar
#   grammar.json        - Grammar in JSON format
#   dict.json           - Custom dictionary for fuzzing values
#   engine_settings.json - Engine configuration
#   config.json         - Compilation config
```

**Diccionario personalizado para fuzzing dirigido (`dict.json`):**
```json
{
    "restler_fuzzable_string": [
        "fuzzstring",
        "' OR '1'='1",
        "\" OR \"1\"=\"1",
        "<script>alert(1)</script>",
        "../../../etc/passwd",
        "${7*7}",
        "{{7*7}}",
        "a]UNION SELECT 1,2,3--",
        "\"; cat /etc/passwd; echo \"",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    ],
    "restler_fuzzable_int": [
        "0",
        "-1",
        "999999999",
        "2147483647",
        "-2147483648"
    ],
    "restler_fuzzable_bool": ["true", "false", "null", "1", "0"],
    "restler_fuzzable_datetime": [
        "2024-01-01T00:00:00Z",
        "0000-00-00T00:00:00Z",
        "9999-12-31T23:59:59Z",
        "invalid-date"
    ],
    "restler_fuzzable_uuid4": [
        "00000000-0000-0000-0000-000000000000",
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    ],
    "restler_custom_payload": {
        "/users/{userId}": ["1", "0", "-1", "admin", "' OR 1=1--"],
        "/orders/{orderId}": ["1", "0", "999999999"]
    }
}
```

### Paso 3: Configurar la autenticación

```python
# authentication_token.py - RESTler authentication module
import requests
import json
import time

class AuthenticationProvider:
    def __init__(self):
        self.token = None
        self.token_expiry = 0
        self.auth_url = "https://target-api.example.com/api/v1/auth/login"
        self.credentials = {
            "email": "fuzzer@test.com",
            "password": "FuzzerPass123!"
        }

    def get_token(self):
        """Get or refresh authentication token."""
        current_time = time.time()
        if self.token and current_time < self.token_expiry - 60:
            return self.token

        resp = requests.post(self.auth_url, json=self.credentials)
        if resp.status_code == 200:
            data = resp.json()
            self.token = data["access_token"]
            self.token_expiry = current_time + 3600  # Assume 1-hour TTL
            return self.token
        else:
            raise Exception(f"Authentication failed: {resp.status_code}")

    def get_auth_header(self):
        """Return the authentication header for RESTler."""
        token = self.get_token()
        return f"Authorization: Bearer {token}"

# Export the token refresh command for RESTler
auth = AuthenticationProvider()
print(auth.get_auth_header())
```

**Configuración del motor para autenticación (`engine_settings.json`):**
```json
{
    "authentication": {
        "token": {
            "token_refresh_interval": 300,
            "token_refresh_cmd": "python3 /path/to/authentication_token.py"
        }
    },
    "max_combinations": 20,
    "max_request_execution_time": 30,
    "global_producer_timing_delay": 2,
    "no_ssl": false,
    "host": "target-api.example.com",
    "target_port": 443,
    "garbage_collection_interval": 300,
    "max_sequence_length": 10
}
```

### Paso 4: Ejecutar RESTler en modo test (prueba de humo)

```bash
# Test mode: Quick validation that all endpoints are reachable
/opt/restler/restler/Restler test \
    --grammar_file Compile/grammar.py \
    --dictionary_file Compile/dict.json \
    --settings Compile/engine_settings.json \
    --no_ssl \
    --target_ip target-api.example.com \
    --target_port 443

# Review test results
cat Test/ResponseBuckets/runSummary.json
```

```python
# Parse test results
import json

with open("Test/ResponseBuckets/runSummary.json") as f:
    summary = json.load(f)

print("Test Mode Summary:")
print(f"  Total requests: {summary.get('total_requests_sent', {}).get('num_requests', 0)}")
print(f"  Successful (2xx): {summary.get('num_fully_valid', 0)}")
print(f"  Client errors (4xx): {summary.get('num_invalid', 0)}")
print(f"  Server errors (5xx): {summary.get('num_server_error', 0)}")

# Identify uncovered endpoints
covered = summary.get('covered_endpoints', [])
total = summary.get('total_endpoints', [])
uncovered = set(total) - set(covered)
if uncovered:
    print(f"\nUncovered endpoints ({len(uncovered)}):")
    for ep in uncovered:
        print(f"  - {ep}")
```

### Paso 5: Ejecutar el modo fuzz-lean

```bash
# Fuzz-lean: One pass through all endpoints with security checkers enabled
/opt/restler/restler/Restler fuzz-lean \
    --grammar_file Compile/grammar.py \
    --dictionary_file Compile/dict.json \
    --settings Compile/engine_settings.json \
    --target_ip target-api.example.com \
    --target_port 443 \
    --time_budget 1  # 1 hour max

# Checkers automatically enabled in fuzz-lean:
# - UseAfterFree: Tests accessing resources after deletion
# - NamespaceRule: Tests accessing resources across namespaces/tenants
# - ResourceHierarchy: Tests child resources with wrong parent IDs
# - LeakageRule: Tests for information disclosure in error responses
# - InvalidDynamicObject: Tests with malformed dynamic object IDs
```

### Paso 6: Ejecutar el modo de fuzzing completo

```bash
# Full fuzz mode: Extended fuzzing for comprehensive coverage
/opt/restler/restler/Restler fuzz \
    --grammar_file Compile/grammar.py \
    --dictionary_file Compile/dict.json \
    --settings Compile/engine_settings.json \
    --target_ip target-api.example.com \
    --target_port 443 \
    --time_budget 4 \
    --enable_checkers UseAfterFree NamespaceRule ResourceHierarchy LeakageRule InvalidDynamicObject PayloadBody

# Analyze fuzzing results
python3 <<'EOF'
import json
import os

results_dir = "Fuzz/ResponseBuckets"
bugs_dir = "Fuzz/bug_buckets"

# Parse bug buckets
if os.path.exists(bugs_dir):
    for bug_file in os.listdir(bugs_dir):
        if bug_file.endswith(".txt"):
            with open(os.path.join(bugs_dir, bug_file)) as f:
                content = f.read()
            print(f"\n=== Bug: {bug_file} ===")
            print(content[:500])

# Parse response summary
summary_file = os.path.join(results_dir, "runSummary.json")
if os.path.exists(summary_file):
    with open(summary_file) as f:
        summary = json.load(f)
    print(f"\nFuzz Summary:")
    print(f"  Duration: {summary.get('time_budget_hours', 0)} hours")
    print(f"  Total requests: {summary.get('total_requests_sent', {}).get('num_requests', 0)}")
    print(f"  Bugs found: {summary.get('num_bugs', 0)}")
    print(f"  500 errors: {summary.get('num_server_error', 0)}")
EOF
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Fuzzing con estado (Stateful Fuzzing)** | Fuzzing de API que mantiene estado entre solicitudes utilizando respuestas anteriores como entradas para llamadas posteriores, probando flujos de varios pasos. |
| **Dependencias productor-consumidor** | Inferencia de RESTler de que un valor producido por una llamada API (p. ej., un ID de recurso creado) debe ser consumido por una llamada posterior. |
| **Gramática de fuzzing** | Representación compilada de la especificación de API que define cómo generar solicitudes válidas e inválidas para cada punto final. |
| **Checker** | Regla de seguridad de RESTler que evalúa patrones específicos de vulnerabilidad como uso tras liberación, aislamiento de espacios de nombres o fuga de información. |
| **Bug Bucket** | Categorización de RESTler de errores descubiertos por tipo y punto final, agrupando fallos similares para una clasificación eficiente. |
| **Recolección de basura** | Limpieza periódica de recursos creados durante el fuzzing para evitar el agotamiento de recursos en el sistema objetivo. |

## Herramientas y sistemas

- **RESTler**: herramienta de Microsoft Research para fuzzing con estado de APIs REST que compila especificaciones OpenAPI en gramáticas de fuzzing.
- **Schemathesis**: herramienta de pruebas basada en propiedades que genera casos de prueba a partir de esquemas OpenAPI/GraphQL.
- **Dredd**: herramienta de pruebas que valida implementaciones de API frente a documentación OpenAPI/API Blueprint.
- **Fuzz-lightyear**: fuzzer sin estado de Yelp enfocado en detectar vulnerabilidades de autenticación y autorización.
- **API Fuzzer**: herramienta de OWASP para fuzzing de puntos finales de API con diccionarios de payloads personalizables.

## Escenarios comunes

### Escenario: Campaña de fuzzing de API de microservicios

**Contexto**: una empresa fintech cuenta con 12 APIs de microservicios con especificaciones OpenAPI. Antes de una versión importante, el equipo de seguridad ejecuta fuzzing con RESTler contra cada servicio en staging para detectar errores.

**Enfoque**:
1. Recopilar especificaciones OpenAPI para los 12 servicios y compilar cada una en una gramática de RESTler.
2. Configurar la autenticación para cada servicio con credenciales específicas.
3. Ejecutar modo `test` en cada servicio para validar accesibilidad y corregir problemas de gramática.
4. Ejecutar modo `fuzz-lean` (1 hora por servicio) para identificar hallazgos rápidos.
5. Encontrar 23 errores en `fuzz-lean`: 8 errores 500 no controlados, 5 patrones use-after-free, 4 fallos de aislamiento de espacio de nombres y 6 fugas de información en respuestas de error.
6. Ejecutar modo `fuzz` completo (4 horas por servicio) en los 5 servicios con más errores.
7. Descubrir 47 errores adicionales, incluyendo una omisión crítica de autenticación donde eliminar un usuario y reutilizar su token aún permitía acceso.
8. Generar informes de errores y gestionar la remediación mediante integración con Jira.

**Errores comunes**:
- Ejecutar RESTler contra producción sin tener en cuenta que crea y elimina miles de recursos.
- No configurar correctamente la autenticación, provocando que RESTler pruebe solo acceso no autenticado.
- Usar el diccionario predeterminado sin añadir payloads de inyección específicos de la aplicación.
- No establecer un límite de tiempo (`time_budget`), dejando que RESTler se ejecute indefinidamente.
- Ignorar advertencias de compilación que indican puntos finales inalcanzables por problemas de dependencia.

## Formato de salida

```
## RESTler API Fuzzing Report

**Target**: User Service API (staging.example.com)
**Specification**: OpenAPI 3.0 (42 endpoints)
**Duration**: 4 hours (full fuzz mode)
**Total Requests**: 145,832

### Bug Summary

| Category | Count | Severity |
|----------|-------|----------|
| 500 Internal Server Error | 12 | High |
| Use After Free | 3 | Critical |
| Namespace Rule Violation | 5 | Critical |
| Information Leakage | 8 | Medium |
| Resource Leak | 4 | Low |

### Critical Findings

**1. Use-After-Free: Deleted user token still valid**
- Sequence: POST /users -> DELETE /users/{id} -> GET /users/{id}
- After deleting user, GET with the deleted user's token returns 200
- Impact: Deleted accounts can still access the API

**2. Namespace Violation: Cross-tenant data access**
- Sequence: POST /users (tenant A) -> GET /users/{id} (tenant B token)
- User created by tenant A is accessible with tenant B's credentials
- Impact: Multi-tenant isolation breach

**3. 500 Error: Unhandled integer overflow**
- Request: POST /orders {"quantity": 2147483648}
- Response: 500 Internal Server Error with stack trace
- Impact: DoS potential, information disclosure via stack trace

### Coverage

- Endpoints covered: 38/42 (90.5%)
- Uncovered: POST /admin/migrate, DELETE /admin/cache,
  PUT /config/advanced, POST /webhooks/test
```
