---
name: auditoria-cabeceras-de-seguridad
description: Audita cabeceras de seguridad HTTP incluyendo CSP, HSTS, X-Frame-Options y atributos de cookies para identificar protecciones a nivel de navegador faltantes o mal configuradas.
domain: cybersecurity
subdomain: web-application-security
tags:
- pruebas-de-penetracion
- cabeceras-de-seguridad
- csp
- hsts
- owasp
- seguridad-web
- endurecimiento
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

# Auditoría de Cabeceras de Seguridad

## Cuándo Usar

- Durante evaluaciones autorizadas de seguridad de aplicaciones web como revisión estándar de configuración
- Al evaluar protecciones a nivel de navegador contra XSS, clickjacking y fuga de datos
- Para evaluaciones de cumplimiento que requieren implementación de cabeceras de seguridad (PCI DSS, SOC 2)
- Al realizar reconocimiento inicial para identificar mejoras de seguridad de rápida implementación
- Durante comprobaciones de seguridad en canalizaciones CI/CD para nuevos despliegues

## Requisitos Previos

- **Autorización**: Alcance por escrito para la aplicación objetivo (la revisión de cabeceras es de bajo riesgo)
- **curl**: Para obtener cabeceras de respuesta de los endpoints objetivo
- **SecurityHeaders.com**: Escáner en línea para evaluación rápida de cabeceras
- **Mozilla Observatory**: Herramienta de pruebas de seguridad web de Mozilla
- **Burp Suite**: Para análisis integral de cabeceras en múltiples páginas
- **Browser DevTools**: Para examinar cabeceras y violaciones de CSP en tiempo real

## Flujo de Trabajo

### Paso 1: Recopilar Cabeceras de Seguridad del Objetivo

Obtenga y catalogue todas las cabeceras de respuesta relacionadas con la seguridad.

```bash
# Fetch all response headers
curl -s -I "https://target.example.com/" | grep -iE \
  "(strict-transport|content-security|x-frame|x-content-type|x-xss|referrer-policy|permissions-policy|feature-policy|x-permitted|cross-origin|set-cookie|server|x-powered-by|cache-control)"

# Check headers across multiple pages
PAGES=("/" "/login" "/api/health" "/admin" "/account/settings" "/static/app.js")

for page in "${PAGES[@]}"; do
  echo "=== $page ==="
  curl -s -I "https://target.example.com$page" 2>/dev/null | grep -iE \
    "(strict-transport|content-security|x-frame|x-content-type|x-xss|referrer-policy|permissions-policy|set-cookie|server|x-powered)"
  echo
done

# Check both HTTP and HTTPS responses
echo "=== HTTP Response ==="
curl -s -I "http://target.example.com/" | head -20
echo "=== HTTPS Response ==="
curl -s -I "https://target.example.com/" | head -20
```

### Paso 2: Evaluar la Seguridad de Transporte (HSTS)

Evalúe la configuración de HTTP Strict Transport Security.

```bash
# Check HSTS header
curl -s -I "https://target.example.com/" | grep -i "strict-transport-security"

# Expected: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload

# Verify HSTS attributes:
# max-age: Should be >= 31536000 (1 year) for preload eligibility
# includeSubDomains: Protects all subdomains
# preload: Eligible for browser HSTS preload list

# Check if HTTP redirects to HTTPS
curl -s -I "http://target.example.com/" | head -5
# Should be 301/302 redirect to https://

# Check if HSTS is on the preload list
# Visit: https://hstspreload.org/?domain=target.example.com

# Test for HTTPS-only cookies
curl -s -I "https://target.example.com/login" | grep -i "set-cookie"
# All session cookies should have Secure flag

# Check for mixed content
curl -s "https://target.example.com/" | grep -oP "http://[^\"']+" | head -20
# HTTP resources loaded on HTTPS pages create mixed content vulnerabilities
```

### Paso 3: Auditar la Política de Seguridad de Contenido (CSP)

Analice las cabeceras CSP en busca de efectividad y posibles omisiones.

```bash
# Extract CSP header
CSP=$(curl -s -I "https://target.example.com/" | grep -i "content-security-policy" | cut -d: -f2-)
echo "$CSP"

# Check for dangerous directives:
# 'unsafe-inline' in script-src: Allows inline scripts (XSS risk)
# 'unsafe-eval' in script-src: Allows eval() (XSS risk)
# * in any directive: Allows loading from any origin
# data: in script-src: Allows data: URI scripts
# Missing default-src: No fallback policy

echo "$CSP" | tr ';' '\n' | while read directive; do
  echo "  $directive"
  if echo "$directive" | grep -q "unsafe-inline"; then
    echo "    WARNING: unsafe-inline allows inline script execution"
  fi
  if echo "$directive" | grep -q "unsafe-eval"; then
    echo "    WARNING: unsafe-eval allows eval() calls"
  fi
  if echo "$directive" | grep -q " \* "; then
    echo "    WARNING: wildcard allows loading from any origin"
  fi
done

# Check for CSP report-only (not enforcing)
curl -s -I "https://target.example.com/" | grep -i "content-security-policy-report-only"
# Report-only does NOT block violations, only logs them

# Test CSP with Google's evaluator
# https://csp-evaluator.withgoogle.com/
# Paste the CSP header for automated analysis

# Check for CSP bypass via whitelisted domains
# If CDN domains are whitelisted, check for JSONP endpoints or angular libraries
```

### Paso 4: Verificar Cabeceras de Protección de Marcos y Defensa contra Clics

Verifique los controles contra clickjacking e incrustación de iframes.

```bash
# X-Frame-Options
curl -s -I "https://target.example.com/" | grep -i "x-frame-options"
# Expected: DENY or SAMEORIGIN
# ALLOW-FROM is deprecated and not supported in modern browsers

# CSP frame-ancestors (supersedes X-Frame-Options)
curl -s -I "https://target.example.com/" | grep -i "content-security-policy" | grep -o "frame-ancestors[^;]*"
# Expected: frame-ancestors 'none' or frame-ancestors 'self'

# X-Content-Type-Options
curl -s -I "https://target.example.com/" | grep -i "x-content-type-options"
# Expected: nosniff (prevents MIME type sniffing)

# X-XSS-Protection (legacy, but still useful for older browsers)
curl -s -I "https://target.example.com/" | grep -i "x-xss-protection"
# Expected: 1; mode=block (or 0 if CSP is comprehensive)
# Note: Modern recommendation is 0 (disable) when CSP is present

# Referrer-Policy
curl -s -I "https://target.example.com/" | grep -i "referrer-policy"
# Expected: strict-origin-when-cross-origin or no-referrer
# Prevents sensitive URL data from leaking via Referer header
```

### Paso 5: Auditar Atributos de Seguridad de Cookies

Examine las cookies de sesión y autenticación en busca de banderas de seguridad.

```bash
# Fetch all Set-Cookie headers
curl -s -I -L "https://target.example.com/login" | grep -i "set-cookie"

# Check each cookie for required attributes:
# Secure: Only sent over HTTPS
# HttpOnly: Not accessible via JavaScript (prevents XSS cookie theft)
# SameSite: Controls cross-site cookie sending (Strict, Lax, None)
# Path: Restricts cookie scope
# Domain: Controls which domains receive the cookie
# Max-Age/Expires: Cookie lifetime

# Automated cookie check
curl -s -I "https://target.example.com/login" | grep -i "set-cookie" | while read line; do
  echo "Cookie: $(echo "$line" | grep -oP '[^:]+=[^;]+')"
  missing=""
  echo "$line" | grep -qi "secure" || missing="$missing Secure"
  echo "$line" | grep -qi "httponly" || missing="$missing HttpOnly"
  echo "$line" | grep -qi "samesite" || missing="$missing SameSite"
  if [ -n "$missing" ]; then
    echo "  MISSING:$missing"
  else
    echo "  All flags present"
  fi
done

# Check for __Host- and __Secure- cookie prefixes
# __Host- cookies must have Secure, Path=/, no Domain
# __Secure- cookies must have Secure flag
```

### Paso 6: Verificar Política de Permisos y Divulgación de Información

Revise los controles de funciones del navegador y las cabeceras de fuga de información.

```bash
# Permissions-Policy (formerly Feature-Policy)
curl -s -I "https://target.example.com/" | grep -i "permissions-policy"
# Controls browser features: camera, microphone, geolocation, etc.
# Expected: Restrict unused features
# Example: permissions-policy: camera=(), microphone=(), geolocation=()

# Cross-Origin headers
curl -s -I "https://target.example.com/" | grep -iE "(cross-origin-embedder|cross-origin-opener|cross-origin-resource)"
# COEP: Cross-Origin-Embedder-Policy: require-corp
# COOP: Cross-Origin-Opener-Policy: same-origin
# CORP: Cross-Origin-Resource-Policy: same-origin

# Information disclosure headers to flag
curl -s -I "https://target.example.com/" | grep -iE "(server|x-powered-by|x-aspnet|x-generator)"
# Server: Apache/2.4.52 (should be removed or generic)
# X-Powered-By: PHP/8.1.2 (should be removed)
# These headers reveal technology stack to attackers

# Cache-Control for sensitive pages
curl -s -I "https://target.example.com/account/settings" | grep -i "cache-control"
# Sensitive pages should have: Cache-Control: no-store, no-cache, must-revalidate
# Prevents browser caching of sensitive data

# Generate comprehensive report using online tools
echo "Scan with SecurityHeaders.com: https://securityheaders.com/?q=target.example.com"
echo "Scan with Mozilla Observatory: https://observatory.mozilla.org/analyze/target.example.com"
```

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| **HSTS** | Obliga a los navegadores a usar únicamente HTTPS para el dominio, previniendo ataques de degradación de protocolo |
| **CSP** | Restringe qué recursos (scripts, estilos, imágenes) pueden cargarse en la página |
| **X-Frame-Options** | Controla si la página puede incrustarse en iframes (defensa contra clickjacking) |
| **X-Content-Type-Options** | Evita la detección de tipos MIME (MIME sniffing); obliga al navegador a respetar el Content-Type declarado |
| **Referrer-Policy** | Controla cuánta información de referencia se envía en solicitudes entre orígenes |
| **Permissions-Policy** | Restringe las funciones del navegador (cámara, micrófono, geolocalización) disponibles para la página |
| **Cookie SameSite** | Controla cuándo se envían las cookies en contextos entre sitios (`Strict`, `Lax`, `None`) |
| **Precarga HSTS** | Inclusión fija de la política HSTS en el código fuente del navegador para protección desde la primera visita |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| **SecurityHeaders.com** | Escáner en línea que proporciona calificación por letras de las cabeceras de seguridad |
| **Mozilla Observatory** | Escáner integral de seguridad web con puntuación y recomendaciones |
| **CSP Evaluator (Google)** | Analiza la Política de Seguridad de Contenido en busca de debilidades y omisiones |
| **Burp Suite Professional** | Inspección de cabeceras de respuesta en todas las páginas de la aplicación |
| **securityheaders (CLI)** | Escáner de cabeceras de seguridad por línea de comandos |
| **Hardenize** | Servicio de monitoreo de TLS y cabeceras de seguridad |

## Escenarios Comunes

### Escenario 1: Ausencia Completa de Cabeceras
Una aplicación heredada no devuelve ninguna cabecera de seguridad. Sin HSTS, CSP, X-Frame-Options ni banderas de seguridad de cookies. Cada página es vulnerable a clickjacking, XSS no tiene mitigación a nivel de navegador y las cookies se envían por HTTP.

### Escenario 2: CSP Débil con `unsafe-inline`
La cabecera CSP incluye `script-src 'self' 'unsafe-inline'`. Aunque restringe la carga de scripts externos, la directiva `unsafe-inline` permite la ejecución de cualquier script en línea, dejando la CSP ineficaz contra XSS.

### Escenario 3: Cookie de Sesión sin Bandera `Secure`
La cookie de sesión se establece sin la bandera `Secure`. En sitios mixtos HTTP/HTTPS, el token de sesión puede ser interceptado por un atacante en la red mediante una solicitud HTTP en texto plano.

### Escenario 4: Ausencia de HSTS Habilitando SSL Stripping
No hay cabecera HSTS presente. Un atacante en la red puede realizar un ataque de SSL stripping, degradando la conexión HTTPS de la víctima a HTTP e interceptando todo el tráfico.

## Formato de Salida

```
## Security Headers Audit Report

**Target**: target.example.com
**Grade**: D (SecurityHeaders.com)
**Assessment Date**: 2024-01-15

### Headers Assessment
| Header | Status | Current Value | Recommended |
|--------|--------|---------------|-------------|
| Strict-Transport-Security | MISSING | - | max-age=31536000; includeSubDomains; preload |
| Content-Security-Policy | WEAK | script-src 'self' 'unsafe-inline' | script-src 'self' 'nonce-{random}' |
| X-Frame-Options | MISSING | - | DENY |
| X-Content-Type-Options | PRESENT | nosniff | nosniff (OK) |
| Referrer-Policy | MISSING | - | strict-origin-when-cross-origin |
| Permissions-Policy | MISSING | - | camera=(), microphone=(), geolocation=() |
| X-XSS-Protection | MISSING | - | 0 (with strong CSP) |

### Cookie Security
| Cookie | Secure | HttpOnly | SameSite | Path |
|--------|--------|----------|----------|------|
| session | NO | YES | Not set | / |
| user_pref | NO | NO | Not set | / |
| csrf_token | YES | NO | Strict | / |

### Information Disclosure
| Header | Value | Risk |
|--------|-------|------|
| Server | Apache/2.4.52 | Technology fingerprinting |
| X-Powered-By | PHP/8.1.2 | Version-specific exploit targeting |

### Recommendation Priority
1. **Critical**: Add Secure and SameSite flags to session cookie
2. **High**: Implement HSTS with min 1-year max-age
3. **High**: Replace 'unsafe-inline' in CSP with nonce-based policy
4. **Medium**: Add X-Frame-Options: DENY
5. **Medium**: Add Referrer-Policy: strict-origin-when-cross-origin
6. **Low**: Remove Server and X-Powered-By version information
7. **Low**: Add Permissions-Policy to restrict unused browser features
```
