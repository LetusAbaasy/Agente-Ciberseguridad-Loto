---
name: pruebas-de-exposicion-de-datos-sensibles
description: Identificación de vulnerabilidades de exposición de datos sensibles,
  incluida la filtración de claves API, PII en respuestas, almacenamiento inseguro
  y transmisión de datos sin protección durante evaluaciones de seguridad.
domain: cybersecurity
subdomain: web-application-security
tags:
- pruebas-de-penetracion
- exposicion-de-datos
- pii
- owasp
- seguridad-web
- claves-api
- secretos
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1505.003
- T1083
---

# Pruebas de exposición de datos sensibles

## Cuándo utilizar

- Durante pruebas de penetración autorizadas al evaluar controles de protección de datos
- Al evaluar aplicaciones para el cumplimiento de GDPR, PCI DSS, HIPAA u otras normativas de protección de datos
- Para identificar claves API, credenciales, tokens y secretos filtrados en las respuestas de la aplicación
- Al probar si los datos sensibles están debidamente cifrados en tránsito y en reposo
- Durante evaluaciones de seguridad de APIs que manejan PII, datos financieros o registros médicos

## Requisitos previos

- **Autorización**: Acuerdo escrito de pruebas de penetración con alcance de manejo de datos
- **Burp Suite Professional**: Para interceptar y analizar respuestas en busca de datos sensibles
- **trufflehog**: Herramienta de escaneo de secretos (`pip install trufflehog`)
- **gitleaks**: Escáner de secretos en repositorios Git (`go install github.com/gitleaks/gitleaks/v8@latest`)
- **curl/httpie**: Para pruebas manuales de endpoints
- **DevTools del navegador**: Para examinar almacenamiento local, almacenamiento de sesión y datos en caché
- **testssl.sh**: Herramienta de prueba de configuración TLS

## Flujo de trabajo

### Paso 1: Escanear secretos en el código del lado del cliente

Busque archivos JavaScript, código fuente HTML y otros recursos del lado del cliente en busca de secretos expuestos.

```bash
# Download and search JavaScript files for secrets
curl -s "https://target.example.com/" | \
  grep -oP 'src="[^"]*\.js[^"]*"' | \
  grep -oP '"[^"]*"' | tr -d '"' | while read js; do
    echo "=== Scanning: $js ==="
    # Handle relative URLs
    if [[ "$js" == /* ]]; then
      curl -s "https://target.example.com$js"
    else
      curl -s "$js"
    fi | grep -inE \
      "(api[_-]?key|apikey|api[_-]?secret|aws[_-]?access|aws[_-]?secret|private[_-]?key|password|secret|token|auth|credential|AKIA[0-9A-Z]{16})" \
      | head -20
done

# Search for common secret patterns
curl -s "https://target.example.com/static/app.js" | grep -nP \
  "(AIza[0-9A-Za-z-_]{35}|AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{48}|ghp_[a-zA-Z0-9]{36}|xox[bpsa]-[0-9a-zA-Z-]{10,})"

# Check source maps for exposed source code
curl -s "https://target.example.com/static/app.js.map" | head -c 500
# Source maps may contain original source code with embedded secrets

# Search HTML source for exposed data
curl -s "https://target.example.com/" | grep -inE \
  "(api_key|secret|password|token|private_key|database_url|smtp_password)" | head -20

# Check for exposed .env or configuration files
for file in .env .env.local .env.production config.json settings.json \
  .aws/credentials .docker/config.json; do
  status=$(curl -s -o /dev/null -w "%{http_code}" \
    "https://target.example.com/$file")
  if [ "$status" == "200" ]; then
    echo "FOUND: $file ($status)"
  fi
done
```

### Paso 2: Analizar respuestas de API en busca de sobreexposición de datos

Compruebe si los endpoints de la API devuelven más datos de los necesarios.

```bash
# Fetch user profile and examine response fields
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/users/me" | jq .

# Look for sensitive fields that should not be exposed:
# - password, password_hash, password_salt
# - ssn, social_security_number, national_id
# - credit_card_number, card_cvv, card_expiry
# - api_key, secret_key, access_token, refresh_token
# - internal_id, database_id
# - ip_address, session_id
# - date_of_birth, drivers_license

# Check list endpoints for excessive data
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/users" | jq '.[0] | keys'

# Compare public vs authenticated responses
echo "=== Public ==="
curl -s "https://target.example.com/api/users/1" | jq 'keys'
echo "=== Authenticated ==="
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/users/1" | jq 'keys'

# Check error responses for information leakage
curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"invalid": "data"}' \
  "https://target.example.com/api/users" | jq .
# Look for: stack traces, database queries, internal paths, version info

# Test for PII in search/autocomplete responses
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/search?q=john" | jq .
# May return full user records instead of just names
```

### Paso 3: Probar la seguridad de transmisión de datos

Verifique que los datos sensibles se cifren durante la transmisión.

```bash
# Check TLS configuration
# Using testssl.sh
./testssl.sh "https://target.example.com"

# Quick TLS checks with curl
curl -s -v "https://target.example.com/" 2>&1 | grep -E "(SSL|TLS|cipher|subject)"

# Check for HTTP (non-HTTPS) endpoints
curl -s -I "http://target.example.com/" | head -5
# Should redirect to HTTPS

# Check for mixed content (HTTP resources on HTTPS pages)
curl -s "https://target.example.com/" | grep -oP "http://[^\"'> ]+" | head -20

# Check if sensitive forms submit over HTTPS
curl -s "https://target.example.com/login" | grep -oP 'action="[^"]*"'
# Form action should use HTTPS

# Check for sensitive data in URL parameters (query string)
# URLs are logged in browser history, server logs, proxy logs, Referer headers
# Look for: /login?username=admin&password=secret
# /api/data?ssn=123-45-6789
# /search?credit_card=4111111111111111

# Check WebSocket encryption
curl -s "https://target.example.com/" | grep -oP "(ws|wss)://[^\"'> ]+"
# ws:// is unencrypted; should only use wss://
```

### Paso 4: Examinar el almacenamiento del navegador en busca de datos sensibles

Revise almacenamiento local, almacenamiento de sesión, cookies y respuestas en caché.

```bash
# Check what cookies are set and their security attributes
curl -s -I "https://target.example.com/login" | grep -i "set-cookie"

# In browser DevTools (Application tab):
# 1. Local Storage: Check for stored tokens, PII, credentials
# 2. Session Storage: Check for temporary sensitive data
# 3. IndexedDB: Check for cached application data
# 4. Cache Storage: Check for cached API responses containing PII
# 5. Cookies: Check for sensitive data in cookie values

# Common insecure storage patterns:
# localStorage.setItem('access_token', 'eyJ...');  // XSS can steal
# localStorage.setItem('user', JSON.stringify({email: '...', ssn: '...'}));
# sessionStorage.setItem('credit_card', '4111...');

# Check for autocomplete on sensitive forms
curl -s "https://target.example.com/login" | \
  grep -oP '<input[^>]*(password|credit|ssn|card)[^>]*>' | \
  grep -v 'autocomplete="off"'
# Password and credit card fields should have autocomplete="off"

# Check Cache-Control headers on sensitive pages
for page in /account/profile /api/users/me /transactions /billing; do
  echo -n "$page: "
  curl -s -I "https://target.example.com$page" \
    -H "Authorization: Bearer $TOKEN" | \
    grep -i "cache-control" | tr -d '\r'
  echo
done
# Sensitive pages should have: Cache-Control: no-store
```

### Paso 5: Escanear repositorios Git y código fuente en busca de secretos

Busque secretos confirmados accidentalmente en el control de versiones.

```bash
# Check for exposed .git directory
curl -s "https://target.example.com/.git/config"
curl -s "https://target.example.com/.git/HEAD"

# If .git is exposed, use git-dumper to download
# pip install git-dumper
git-dumper https://target.example.com/.git /tmp/target-repo

# Scan downloaded repository with trufflehog
trufflehog filesystem /tmp/target-repo

# Scan with gitleaks
gitleaks detect --source /tmp/target-repo -v

# If GitHub/GitLab repository is available (authorized scope)
trufflehog github --org target-organization --token $GITHUB_TOKEN
gitleaks detect --source https://github.com/org/repo -v

# Common secrets found in repositories:
# - AWS access keys (AKIA...)
# - Database connection strings
# - API keys (Google, Stripe, Twilio, SendGrid)
# - Private SSH keys
# - JWT signing secrets
# - OAuth client secrets
# - SMTP credentials

# Search for secrets in Docker images
# docker save target-image:latest | tar x -C /tmp/docker-layers
# Search each layer for credentials
```

### Paso 6: Probar el enmascaramiento y la redacción de datos

Verifique que los datos sensibles estén correctamente enmascarados en la aplicación.

```bash
# Check if credit card numbers are fully displayed
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/payment-methods" | jq .
# Should show: **** **** **** 4242, not full number

# Check if SSN/national ID is masked
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/users/me" | jq '.ssn'
# Should show: ***-**-6789, not full SSN

# Check API responses for password hashes
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/users" | jq '.[].password // empty'
# Should return nothing; password hashes should never be in API responses

# Check export/download features for unmasked data
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/users/export?format=csv" | head -5
# CSV exports often contain unmasked PII

# Check logging endpoints for sensitive data
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://target.example.com/api/admin/logs" | \
  grep -iE "(password|token|secret|credit_card|ssn)" | head -10
# Logs should not contain sensitive data in plaintext

# Test for sensitive data in error messages
curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"email":"duplicate@test.com"}' \
  "https://target.example.com/api/register"
# Should not reveal: "User with email duplicate@test.com already exists"
# Should show: "Registration failed" (generic)
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| **Exposición de datos sensibles** | Divulgación no intencionada de PII, credenciales, datos financieros o registros médicos |
| **Sobreexposición de datos** | API que devuelve más campos de datos de los que necesita el cliente |
| **Filtración de secretos** | Claves API, tokens o credenciales expuestos en código del cliente o registros |
| **Datos en reposo** | Datos sensibles almacenados en bases de datos, archivos o respaldos sin cifrado |
| **Datos en tránsito** | Datos sensibles transmitidos por la red sin cifrado TLS |
| **Enmascaramiento de datos** | Reemplazo de datos sensibles por valores redactados (p. ej., mostrar últimos 4 dígitos de la tarjeta) |
| **PII** | Información de identificación personal: datos que permiten identificar a un individuo |
| **Fuga de información** | Mensajes de error excesivos, trazas de pila o información de depuración en respuestas |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| **Burp Suite Professional** | Análisis de respuestas y escaneo basado en expresiones regulares para datos sensibles |
| **trufflehog** | Detección de secretos en repositorios Git, sistemas de archivos y almacenamiento en la nube |
| **gitleaks** | Escaneo de repositorios Git en busca de secretos codificados |
| **testssl.sh** | Evaluación de configuración TLS/SSL |
| **git-dumper** | Descarga de directorios `.git` expuestos en servidores web |
| **SecretFinder** | Análisis de archivos JavaScript en busca de claves API y tokens expuestos |
| **Retire.js** | Detección de bibliotecas JavaScript con vulnerabilidades conocidas |

## Escenarios comunes

### Escenario 1: Clave API en paquete JavaScript
El paquete JavaScript de la aplicación contiene una clave API de Google Maps y una clave publicable de Stripe codificadas. La clave de Stripe tiene permisos excesivamente amplios, permitiendo al atacante crear cargos.

### Escenario 2: API de usuario devuelve hashes de contraseña
El endpoint `/api/users` devuelve objetos de usuario completos incluidos hashes bcrypt de contraseñas. Los atacantes pueden extraer hashes e intentar descifrarlos sin conexión.

### Escenario 3: PII en respuestas API en caché
El endpoint de perfil de usuario devuelve el SSN y número de tarjeta completos sin enmascarar. El endpoint no establece `Cache-Control: no-store`, por lo que las respuestas quedan en caché del navegador y proxies.

### Escenario 4: Repositorio Git con credenciales de base de datos
El directorio `.git` es accesible en el servidor de producción. Usando git-dumper, el atacante descarga el historial del repositorio y encuentra credenciales de base de datos en un commit antiguo que luego fueron "eliminadas" pero siguen en el historial.

## Formato de salida

```
## Sensitive Data Exposure Assessment Report

**Target**: target.example.com
**Assessment Date**: 2024-01-15
**OWASP Category**: A02:2021 - Cryptographic Failures

### Findings Summary
| Finding | Severity | Data Type |
|---------|----------|-----------|
| API keys in JavaScript source | High | Credentials |
| Password hashes in API response | Critical | Authentication |
| Unmasked SSN in user profile | Critical | PII |
| Credit card number in export | High | Financial |
| .git directory exposed | Critical | Source code + secrets |
| Missing TLS on API endpoint | High | All data in transit |
| Sensitive data in error messages | Medium | Technical info |

### Critical: Exposed Secrets
| Secret Type | Location | Risk |
|-------------|----------|------|
| AWS Access Key (AKIA...) | /static/app.js line 342 | AWS resource access |
| Stripe Secret Key (sk_live_...) | .env (via .git exposure) | Payment processing |
| Database URL with credentials | .git history commit abc123 | Database access |
| JWT Signing Secret | config.json (via .git) | Token forgery |

### Data Over-Exposure in APIs
| Endpoint | Unnecessary Fields Returned |
|----------|-----------------------------|
| GET /api/users | password_hash, internal_id, created_ip |
| GET /api/users/{id} | ssn, credit_card_full, date_of_birth |
| GET /api/orders | customer_phone, customer_address |

### Recommendation
1. Remove all hardcoded secrets from client-side code; use backend proxies
2. Rotate all exposed credentials immediately
3. Remove .git directory from production web root
4. Implement response field filtering; return only required fields
5. Mask sensitive data (SSN, credit card) in all API responses
6. Add Cache-Control: no-store to all sensitive endpoints
7. Enable TLS 1.2+ on all endpoints; redirect HTTP to HTTPS
8. Implement secret scanning in CI/CD pipeline (trufflehog/gitleaks)
```
