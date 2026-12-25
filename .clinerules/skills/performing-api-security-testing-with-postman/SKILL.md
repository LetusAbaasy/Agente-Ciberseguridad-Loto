---
name: pruebas-de-seguridad-de-api-con-postman
description: Utilice Postman para construir colecciones estructuradas de pruebas de seguridad de API que cubran el OWASP API Security Top 10 —omisión de autenticación, fallos de autorización, inyección y exposición de datos— con entornos multirol, scripts de prueba automatizados e integración con OWASP ZAP/Newman para CI/CD. Úsese al crear pruebas de regresión repetibles de seguridad de API basadas en Postman o al automatizar la cobertura de OWASP API Top 10 en un pipeline.
domain: cybersecurity
subdomain: api-security
tags:
- seguridad-de-api
- postman
- owasp
- pruebas-automatizadas
- validacion-de-seguridad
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

# Pruebas de seguridad de API con Postman

## Cuándo utilizarlo

- Al construir suites repetibles de pruebas de seguridad de API para cobertura de OWASP API Security Top 10.
- Al crear pruebas automatizadas de regresión de seguridad que se ejecuten en pipelines CI/CD mediante Newman.
- Al probar sistemáticamente la autenticación y autorización de API en múltiples roles de usuario.
- Al integrar Postman con el proxy de OWASP ZAP para pruebas combinadas manuales y automatizadas.
- Al establecer una colección base de pruebas de seguridad para nuevos puntos finales de API antes del despliegue.

**No utilizar** contra APIs de producción sin autorización. Las pruebas de seguridad en Postman implican enviar payloads potencialmente maliciosos.

## Requisitos previos

- Aplicación web o de escritorio de Postman con un espacio de trabajo activo.
- API objetivo con especificación OpenAPI/Swagger para importar la colección.
- Cuentas de prueba para al menos tres roles: no autenticado, usuario regular y administrador.
- Newman CLI instalado para integración CI/CD: `npm install -g newman`.
- OWASP ZAP configurado como proxy local (`localhost:8080`) para integración con Postman.
- Variables de entorno de API para URL base, tokens y datos de prueba.

## Flujo de trabajo

### Paso 1: Configuración del entorno y la colección

Cree entornos en Postman para pruebas multirol:

```json
// Environment: API Security Test - Regular User
{
    "values": [
        {"key": "base_url", "value": "https://target-api.example.com/api/v1"},
        {"key": "auth_token", "value": ""},
        {"key": "user_email", "value": "regular@test.com"},
        {"key": "user_password", "value": "TestPass123!"},
        {"key": "user_id", "value": ""},
        {"key": "other_user_id", "value": "1002"},
        {"key": "admin_endpoint", "value": "/admin/users"},
        {"key": "test_order_id", "value": ""},
        {"key": "other_user_order_id", "value": "5003"}
    ]
}
```

**Script previo a la solicitud (pre-request) para autenticación automática:**
```javascript
// Collection-level pre-request script for auto-login
if (!pm.environment.get("auth_token") || pm.environment.get("token_expired")) {
    const loginRequest = {
        url: pm.environment.get("base_url") + "/auth/login",
        method: "POST",
        header: {"Content-Type": "application/json"},
        body: {
            mode: "raw",
            raw: JSON.stringify({
                email: pm.environment.get("user_email"),
                password: pm.environment.get("user_password")
            })
        }
    };

    pm.sendRequest(loginRequest, (err, res) => {
        if (!err && res.code === 200) {
            const token = res.json().access_token;
            pm.environment.set("auth_token", token);
            pm.environment.set("user_id", res.json().user.id);
        }
    });
}
```

### Paso 2: Colección de pruebas BOLA (API1)

```javascript
// Test: Access other user's profile (BOLA)
// Request: GET {{base_url}}/users/{{other_user_id}}
// Auth: Bearer {{auth_token}}

// Test script:
pm.test("BOLA: Cannot access other user profile", function() {
    pm.expect(pm.response.code).to.be.oneOf([401, 403]);
});

pm.test("BOLA: No user data leaked on denial", function() {
    if (pm.response.code === 200) {
        const body = pm.response.json();
        pm.expect(body).to.not.have.property("email");
        pm.expect(body).to.not.have.property("phone");
        pm.expect(body).to.not.have.property("address");
        // Flag as BOLA if full profile returned
        console.error("BOLA VULNERABILITY: Full profile returned for other user");
    }
});

// Test: Access other user's order
// Request: GET {{base_url}}/orders/{{other_user_order_id}}
pm.test("BOLA: Cannot access other user order", function() {
    pm.expect(pm.response.code).to.be.oneOf([401, 403, 404]);
});

// Test: Modify other user's resource
// Request: PATCH {{base_url}}/users/{{other_user_id}}
// Body: {"name": "Hacked"}
pm.test("BOLA: Cannot modify other user profile", function() {
    pm.expect(pm.response.code).to.be.oneOf([401, 403]);
});
```

### Paso 3: Colección de pruebas de autenticación (API2)

```javascript
// Test: Token validation
// Request: GET {{base_url}}/users/me
// Auth: Bearer invalid_token_value

pm.test("Auth: Invalid token rejected", function() {
    pm.expect(pm.response.code).to.be.oneOf([401, 403]);
});

// Test: Expired token handling
// Request: GET {{base_url}}/users/me
// Auth: Bearer {{expired_token}}

pm.test("Auth: Expired token rejected", function() {
    pm.expect(pm.response.code).to.equal(401);
});

// Test: Missing authentication
// Request: GET {{base_url}}/users/me
// Auth: None

pm.test("Auth: Unauthenticated request rejected", function() {
    pm.expect(pm.response.code).to.equal(401);
});

// Test: SQL injection in login
// Request: POST {{base_url}}/auth/login
// Body: {"email": "' OR 1=1--", "password": "test"}

pm.test("Auth: SQLi in login rejected", function() {
    pm.expect(pm.response.code).to.not.equal(200);
    pm.expect(pm.response.text()).to.not.include("token");
});

// Test: Account enumeration
// Pre-request: Send login with valid email + wrong password, then invalid email + wrong password
pm.test("Auth: No account enumeration", function() {
    // Compare with stored response from valid email attempt
    const validEmailResponse = pm.environment.get("valid_email_response");
    const currentResponse = pm.response.text();
    pm.expect(currentResponse).to.equal(validEmailResponse);
});
```

### Paso 4: Pruebas de exposición de datos (API3) y BFLA (API5)

```javascript
// Test: Excessive data exposure check
// Request: GET {{base_url}}/users/me

pm.test("Data Exposure: No sensitive fields in response", function() {
    const sensitiveFields = [
        "password", "password_hash", "passwordHash",
        "ssn", "social_security", "credit_card",
        "api_key", "secret_key", "mfa_secret",
        "refresh_token", "session_id"
    ];
    const responseText = pm.response.text().toLowerCase();
    sensitiveFields.forEach(field => {
        pm.expect(responseText).to.not.include('"' + field + '"');
    });
});

pm.test("Data Exposure: Security headers present", function() {
    pm.expect(pm.response.headers.has("X-Content-Type-Options")).to.be.true;
    pm.expect(pm.response.headers.has("X-Frame-Options")).to.be.true;
    pm.expect(pm.response.headers.get("X-Content-Type-Options")).to.equal("nosniff");
});

pm.test("Data Exposure: No server info leaked", function() {
    pm.expect(pm.response.headers.has("Server")).to.be.false;
    pm.expect(pm.response.headers.has("X-Powered-By")).to.be.false;
});

// Test: BFLA - Admin endpoint access
// Request: GET {{base_url}}{{admin_endpoint}}
// Auth: Bearer {{auth_token}} (regular user)

pm.test("BFLA: Regular user cannot access admin endpoint", function() {
    pm.expect(pm.response.code).to.be.oneOf([401, 403]);
});

// Test: BFLA - Admin function execution
// Request: DELETE {{base_url}}/users/{{other_user_id}}
// Auth: Bearer {{auth_token}} (regular user)

pm.test("BFLA: Regular user cannot delete other users", function() {
    pm.expect(pm.response.code).to.be.oneOf([401, 403]);
});
```

### Paso 5: Pruebas de asignación masiva y limitación de tasa

```javascript
// Test: Mass assignment via profile update
// Request: PUT {{base_url}}/users/me
// Body: {"name": "Test", "role": "admin", "is_admin": true}

pm.test("Mass Assignment: Role field not accepted", function() {
    if (pm.response.code === 200) {
        const user = pm.response.json();
        pm.expect(user.role).to.not.equal("admin");
        pm.expect(user.is_admin).to.not.equal(true);
    }
});

// Test: Rate limiting enforcement
// This test should be run with the Collection Runner at high iteration count

pm.test("Rate Limiting: Returns 429 when limit exceeded", function() {
    // This test expects to be rate-limited after many iterations
    const iterationCount = pm.info.iteration;
    if (iterationCount > 50) {
        // After 50 iterations, we should see rate limiting
        if (pm.response.code === 429) {
            pm.expect(pm.response.headers.has("Retry-After")).to.be.true;
            console.log("Rate limiting enforced at iteration " + iterationCount);
        }
    }
});

// Test: Rate limit headers present
pm.test("Rate Limiting: Rate limit headers present", function() {
    const hasRateHeaders = pm.response.headers.has("X-RateLimit-Limit") ||
                           pm.response.headers.has("X-Rate-Limit-Limit") ||
                           pm.response.headers.has("RateLimit-Limit");
    pm.expect(hasRateHeaders).to.be.true;
});
```

### Paso 6: Integración CI/CD con Newman

```bash
# Run security test collection via Newman CLI
newman run "API-Security-Tests.postman_collection.json" \
    --environment "Security-Test-Environment.postman_environment.json" \
    --reporters cli,htmlextra,junit \
    --reporter-htmlextra-export ./reports/security-test-report.html \
    --reporter-junit-export ./reports/security-test-results.xml \
    --iteration-count 1 \
    --timeout-request 10000 \
    --delay-request 100 \
    --bail

# Run with different user roles
for role in "regular_user" "admin_user" "unauthenticated"; do
    echo "Testing with role: $role"
    newman run "API-Security-Tests.postman_collection.json" \
        --environment "Security-Test-${role}.postman_environment.json" \
        --reporters cli,junit \
        --reporter-junit-export "./reports/security-${role}.xml"
done
```

**Integración con GitHub Actions:**
```yaml
# .github/workflows/api-security-test.yml
name: API Security Tests
on:
  pull_request:
    paths: ['src/api/**', 'openapi.yaml']

jobs:
  security-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - run: npm install -g newman newman-reporter-htmlextra
      - name: Run API Security Tests
        run: |
          newman run tests/postman/api-security.json \
            --environment tests/postman/env-staging.json \
            --reporters cli,htmlextra,junit \
            --reporter-htmlextra-export reports/security.html \
            --reporter-junit-export reports/security.xml
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: security-reports
          path: reports/
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Colección de Postman** | Grupo organizado de solicitudes API con scripts de prueba que puede compartirse, versionarse y ejecutarse automáticamente. |
| **Newman** | Herramienta de línea de comandos de Postman que permite ejecutar colecciones en pipelines CI/CD y generar informes de prueba. |
| **Script pre-request** | Código JavaScript que se ejecuta antes de una solicitud de Postman, utilizado para autenticación dinámica y configuración de datos. |
| **Script de prueba** | Código JavaScript que se ejecuta tras recibir la respuesta, utilizado para validar aserciones de seguridad. |
| **Ejecutor de colecciones (Collection Runner)** | Funcionalidad de Postman que ejecuta secuencialmente todas las solicitudes de una colección con iteraciones y retardos configurables. |
| **Variables de entorno** | Pares clave-valor asociados a un entorno de Postman que parametrizan solicitudes para distintos objetivos, roles y configuraciones. |

## Herramientas y sistemas

- **Postman**: plataforma de API para construir, probar y documentar APIs con scripting y gestión de colecciones integrados.
- **Newman**: ejecutor CLI para colecciones de Postman con soporte para múltiples formatos de informe (HTML, JUnit, JSON) en CI/CD.
- **OWASP ZAP**: proxy de seguridad de código abierto que puede configurarse como proxy de Postman para escanear pasivamente todas las solicitudes.
- **newman-reporter-htmlextra**: generador de informes HTML mejorado para Newman que produce reportes detallados con datos de solicitud y respuesta.
- **Postman Flows**: constructor visual de flujos de trabajo para encadenar secuencias complejas de pruebas de seguridad con lógica condicional.

## Escenarios comunes

### Escenario: Suite de regresión de seguridad de API para CI/CD

**Contexto**: un equipo de desarrollo publica actualizaciones de API cada dos semanas. Necesitan una suite automatizada de pruebas de seguridad que se ejecute en cada pull request para detectar regresiones de autenticación y autorización antes de la fusión.

**Enfoque**:
1. Importar la especificación OpenAPI en Postman para generar una colección base con todos los puntos finales.
2. Crear tres entornos: no autenticado, usuario regular y administrador con las credenciales correspondientes.
3. Añadir scripts de prueba de seguridad a cada solicitud: verificaciones BOLA, validación de autenticación, escaneo de exposición de datos y encabezados de seguridad.
4. Crear una carpeta dedicada de "Pruebas de seguridad" con payloads de inyección, pruebas de asignación masiva y verificaciones de límite de tasa.
5. Exportar la colección y los entornos al repositorio.
6. Configurar Newman en GitHub Actions para ejecutarse en cada PR que afecte el código de la API.
7. Configurar el pipeline para fallar ante cualquier error de prueba de seguridad, bloqueando el merge.

**Errores comunes**:
- Codificar tokens de autenticación fijos en las colecciones en lugar de usar scripts `pre-request` para generarlos dinámicamente.
- No probar con todos los roles de usuario: probar solo autenticado vs. no autenticado omite fallos de autorización por rol.
- Ejecutar pruebas de seguridad contra producción en lugar de entornos de pruebas (staging).
- No actualizar la colección cuando se agregan nuevos puntos finales, dejando vacíos en la cobertura.
- Ignorar los códigos de salida de Newman en CI/CD, permitiendo que las pruebas fallidas pasen en silencio.

## Formato de salida

```
## API Security Test Report - Postman/Newman

**Collection**: API Security Tests v2.3
**Environment**: Staging - Regular User
**Date**: 2024-12-15
**Total Requests**: 85
**Total Tests**: 234
**Passed**: 219
**Failed**: 15

### Failed Tests Summary

| # | Request | Test Name | Severity |
|---|---------|-----------|----------|
| 1 | GET /users/1002 | BOLA: Cannot access other user profile | Critical |
| 2 | GET /orders/5003 | BOLA: Cannot access other user order | Critical |
| 3 | GET /admin/users | BFLA: Regular user cannot access admin endpoint | Critical |
| 4 | PUT /users/me | Mass Assignment: Role field not accepted | High |
| 5 | GET /users/me | Data Exposure: No sensitive fields in response | High |
| 6 | POST /auth/login | Auth: No account enumeration | Medium |
| ... | ... | ... | ... |

### Recommendations
1. Fix BOLA on /users/{id} and /orders/{id} - add object-level authorization checks
2. Fix BFLA on /admin/users - enforce role-based access control middleware
3. Fix mass assignment on PUT /users/me - implement field allowlist
4. Remove password_hash and mfa_secret from user serialization
5. Standardize login error messages to prevent account enumeration
```
