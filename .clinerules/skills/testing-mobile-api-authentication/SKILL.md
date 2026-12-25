---
name: pruebas-de-autenticacion-de-api-moviles
description: 'Prueba mecanismos de autenticación y autorización en APIs de aplicaciones
  móviles para identificar autenticación defectuosa, gestión insegura de tokens, fijación
  de sesión, escalada de privilegios y vulnerabilidades IDOR. Úselo al realizar evaluaciones
  de seguridad de API contra backends de apps móviles, probar implementaciones JWT,
  evaluar flujos OAuth o analizar la gestión de sesiones.'
domain: cybersecurity
subdomain: mobile-security
tags:
- seguridad-movil
- android
- ios
- seguridad-de-api
- autenticacion
- pruebas-de-penetracion
nist_csf:
- PR.PS-01
- PR.AA-05
- ID.RA-01
- DE.CM-09
mitre_attack:
- T1059
- T1056
- T1036
- T1078
- T1068
---
# Pruebas de autenticación de API móviles

## Cuándo utilizar

Use esta habilidad cuando:
- Evalúe la autenticación de la API backend de aplicaciones móviles durante pruebas de penetración
- Pruebe implementaciones de tokens JWT en busca de vulnerabilidades comunes (algoritmo `none`, firma débil)
- Evalúe flujos OAuth 2.0 / OIDC en aplicaciones móviles en busca de problemas de redirección, PKCE y alcances
- Pruebe la autorización rota a nivel de objeto (BOLA/IDOR) en endpoints de API

**No utilizar** esta habilidad contra APIs de producción sin autorización explícita y conciencia de los límites de tasa.

## Requisitos previos

- Burp Suite o mitmproxy configurado como proxy del dispositivo móvil
- SSL pinning omitido en la aplicación objetivo (si está implementado)
- Credenciales de cuenta de prueba válidas para la aplicación objetivo
- Postman o curl para crear solicitudes API
- jwt.io o PyJWT para análisis y manipulación de JWT

## Flujo de trabajo

### Paso 1: Mapear los endpoints de autenticación

Intercepte el tráfico de la aplicación móvil para identificar endpoints relacionados con la autenticación:

```
POST /api/v1/auth/login          - Initial authentication
POST /api/v1/auth/register       - Account registration
POST /api/v1/auth/refresh        - Token refresh
POST /api/v1/auth/logout         - Session termination
POST /api/v1/auth/forgot-password - Password reset
POST /api/v1/auth/verify-otp     - OTP verification
GET  /api/v1/auth/me             - Authenticated user profile
```

### Paso 2: Analizar el formato y la seguridad del token

**Análisis de JWT:**
```bash
# Decode JWT without verification
echo "eyJhbGciOiJIUzI1NiIs..." | cut -d. -f2 | base64 -d 2>/dev/null

# Check for common JWT vulnerabilities:
# 1. None algorithm attack
# Change header to: {"alg":"none","typ":"JWT"}
# Remove signature: header.payload.

# 2. Algorithm confusion (RS256 to HS256)
# If server uses RS256, try HS256 with public key as secret

# 3. Weak signing key
# Use hashcat or jwt-cracker to brute-force HMAC secret
hashcat -m 16500 jwt.txt wordlist.txt

# 4. Expiration bypass
# Modify "exp" claim to future timestamp
```

**Análisis de tokens opacos:**
```
- Test token length and entropy
- Check if tokens are sequential/predictable
- Test token reuse after logout
- Verify token invalidation on password change
```

### Paso 3: Probar omisión de autenticación

```bash
# Test missing authentication
curl -X GET https://api.target.com/api/v1/users/profile

# Test with empty/null token
curl -X GET https://api.target.com/api/v1/users/profile \
  -H "Authorization: Bearer "

curl -X GET https://api.target.com/api/v1/users/profile \
  -H "Authorization: Bearer null"

# Test with expired token (should fail)
curl -X GET https://api.target.com/api/v1/users/profile \
  -H "Authorization: Bearer <expired_token>"

# Test token from different user
curl -X GET https://api.target.com/api/v1/users/123/profile \
  -H "Authorization: Bearer <user_456_token>"
```

### Paso 4: Probar IDOR / Autorización rota a nivel de objeto

```bash
# Change user ID in request path
curl -X GET https://api.target.com/api/v1/users/123/orders \
  -H "Authorization: Bearer <user_456_token>"

# Change object ID in request body
curl -X PUT https://api.target.com/api/v1/orders/789 \
  -H "Authorization: Bearer <user_456_token>" \
  -d '{"status": "cancelled"}'

# Test horizontal privilege escalation
# Access admin endpoints with regular user token
curl -X GET https://api.target.com/api/v1/admin/users \
  -H "Authorization: Bearer <regular_user_token>"
```

### Paso 5: Probar la gestión de sesiones

```bash
# Test concurrent sessions
# Login from multiple devices simultaneously - should both remain valid?

# Test session invalidation after logout
TOKEN=$(curl -s -X POST https://api.target.com/api/v1/auth/login \
  -d '{"email":"test@test.com","password":"pass"}' | jq -r '.token')

# Logout
curl -X POST https://api.target.com/api/v1/auth/logout \
  -H "Authorization: Bearer $TOKEN"

# Try using the same token (should fail)
curl -X GET https://api.target.com/api/v1/users/me \
  -H "Authorization: Bearer $TOKEN"

# Test session invalidation after password change
# Token obtained before password change should be invalidated
```

### Paso 6: Probar flujos móviles OAuth 2.0 / OIDC

```bash
# Test for authorization code interception
# Check if PKCE (Proof Key for Code Exchange) is enforced
# Test with missing code_verifier parameter

# Test redirect URI manipulation
# Try custom scheme hijacking: myapp://callback
# Test with modified redirect_uri parameter

# Test scope escalation
# Request higher privileges than granted
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **BOLA/IDOR** | Broken Object Level Authorization — acceso a recursos modificando identificadores sin comprobaciones de autorización del lado del servidor |
| **JWT** | JSON Web Token — token de autenticación autocontenido con componentes de encabezado, carga útil y firma |
| **PKCE** | Proof Key for Code Exchange — extensión de OAuth 2.0 que evita la intercepción del código de autorización en aplicaciones móviles |
| **Renovación de token** | Mecanismo para obtener nuevos tokens de acceso usando tokens de actualización de larga duración sin volver a autenticarse |
| **Fijación de sesión** | Ataque en el que el adversario establece un ID de sesión conocido antes de que la víctima se autentique y luego secuestra la sesión |

## Herramientas y sistemas

- **Burp Suite**: Proxy HTTP para interceptar y modificar solicitudes de autenticación
- **jwt_tool**: Herramienta de Python para probar vulnerabilidades JWT (algoritmo `none`, confusión de claves, manipulación de reclamos)
- **Postman**: Cliente de pruebas API para crear solicitudes de autenticación
- **hashcat**: Herramienta de descifrado de contraseñas/secretos JWT para probar la fortaleza de la clave de firma HMAC
- **Autorize**: Extensión de Burp Suite para pruebas automatizadas de autorización

## Errores comunes

- **El límite de tasa oculta problemas**: La API puede limitar la tasa de solicitudes de prueba. Use retrasos entre solicitudes y pruebe primero desde la perspectiva autorizada del evaluador.
- **Token en la URL**: Algunas APIs móviles pasan tokens en parámetros de consulta de la URL, exponiéndolos en registros del servidor e historial del navegador. Márquelo como hallazgo aunque la autorización funcione correctamente.
- **Rotación de tokens de actualización**: Algunas APIs rotan los tokens de actualización en cada uso. Si su prueba invalida el token de actualización, podría bloquear su cuenta de prueba.
- **OAuth específico de móviles**: Las aplicaciones móviles utilizan esquemas URI personalizados para redirecciones OAuth, que pueden ser interceptados por aplicaciones maliciosas registradas para el mismo esquema.
