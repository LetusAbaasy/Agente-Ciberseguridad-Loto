---`r`n---
name: conducting-api-security-testing
description: 'Realiza pruebas de seguridad en APIs REST, GraphQL y gRPC para identificar vulnerabilidades en autenticación, autorización, limitación de tasa, validación de entrada y lógica de negocio. El tester utiliza el OWASP Top 10 de Seguridad API como marco de prueba, combinando la interceptación con Burp Suite junto a colecciones de Postman y scripts personalizados para probar la seguridad de los endpoints en cada nivel de privilegio. Se activa para solicitudes que involucren pruebas de seguridad API, pentest REST API, evaluación de seguridad GraphQL o prueba de vulnerabilidades API.

  '
domain: cybersecurity
subdomain: penetration-testing
tags:
- API-security
- OWASP-API-Top10
- REST
- GraphQL
- authorization-testing
nist_csf:
- ID.RA-01
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1190
- T1213
- T1552.001
- T1078
- T1071.001
---`r`n# Realizar Pruebas de Seguridad en APIs

## Cuándo Usar

- Probar endpoints API para fallos de autorización, vulnerabilidades de inyección y bypasses de lógica de negocio
- Evaluar la seguridad de arquitecturas de microservicios donde las APIs son el método principal de comunicación
- Validar que las protecciones del gateway API (limitación de tasa, autenticación, validación de entrada) se apliquen correctamente
- Probar integraciones de terceros API para exposición de datos e configuraciones inseguras
- Evaluar APIs GraphQL por revelamiento de introspección, ataques de complejidad de consulta y bypasses de autorización

**No usar** contra APIs sin autorización escrita, para pruebas de carga o denegación de servicio a menos que estén explícitamente en el alcance, ni para probar APIs de producción que procesen transacciones financieras reales sin salvaguardas.

## Requisitos Previos

- Documentación API (OpenAPI/Swagger, esquema GraphQL, colección Postman) o acceso a la aplicación para reverse-engineer la API
- Burp Suite Professional configurado para interceptar tráfico de API con manejo de tipo contenido JSON/XML
- Postman o Insomnia para organizar y reproducir solicitudes API en distintos contextos de autenticación
- Tokens o credenciales válidos a múltiples niveles de privilegio (sin autenticación, usuario estándar, administrador)
- URL base de la API objetivo y información de versión

## Flujo de Trabajo

### Paso 1: Descubrimiento e Inventariado de APIs

Mapea la superficie completa de ataques de la API:

- **Importar documentación API**: Carga las especificaciones OpenAPI/Swagger en Postman o Burp Suite para catalogar todos los endpoints, métodos, parámetros y requisitos de autenticación
- **Reverse-engineer APIs no documentadas**: Proxy la aplicación móvil o frontend web a través de Burp Suite y ejercita todas las funcionalidades para capturar llamadas API. Exporta el mapa de Burp como inventario base de endpoints.
- **Introspección GraphQL**: Envía una consulta de introspección para descubrir el esquema completo:
  ```json
  {"query": "{__schema{types{name,fields{name,args{name,type{name}}}}}}"}
  ```
- **Enumeración de endpoints**: Fuzz para versiones ocultas de API (`/api/v1/`, `/api/v2/`, `/api/internal/`), endpoints de depuración (`/api/debug`, `/api/health`, `/api/metrics`) y endpoints administrativos
- **Documentar mecanismos de autenticación**: Identificar si la API usa claves API, tokens OAuth 2.0 Bearer, JWT, cookies de sesión o TLS mutuo

### Paso 2: Pruebas de Autenticación y Tokens

Prueba los mecanismos de autenticación por debilidades:

- **Análisis JWT**: Decodifica el JWT e inspecciona reclamos (sub, exp, iss, aud, role). Prueba:
  - Confusión de algoritmo: Cambia `alg` a `none` y elimina la firma
  - Confusión de clave: Cambia `alg` desde RS256 a HS256 y firma con la clave pública
  - Secreto débil: Fuerza bruta del secreto HMAC con `hashcat -m 16500 jwt.txt wordlist.txt`
  - Expiración del token: Verifica que los tokens caducan y no puedan usarse después de su expiración
  - Manipulación de reclamos: Modifica reclamos como rol, userId o permisos y vuelve a firmarlos
- **Pruebas OAuth 2.0**: Revisa manipulación de redirect_uri, reutilización del código de autorización, fuga de tokens en encabezados Referer y falta del parámetro state (CSRF)
- **Seguridad de claves API**: Prueba si las claves API se validan por endpoint, si claves revocadas son rechazadas inmediatamente, y si las claves en cadenas de consulta aparecen en registros de acceso o análisis

### Paso 3: Pruebas de Autorización (BOLA/BFLA)

Prueba por Broken Object Level Authorization (BOLA) y Broken Function Level Authorization (BFLA):

- **Pruebas BOLA (IDOR)**: Para cada endpoint que devuelve datos específicos del usuario, reemplaza el identificador del objeto con otro identificador de usuario:
  - `GET /api/users/123/orders` -> `GET /api/users/456/orders`
  - Prueba con IDs numéricos, UUIDs, nombres de usuario y direcciones de correo electrónico
  - Automatiza con la extensión Burp Autorize: configura con dos sesiones (atacante y víctima) y reproduce todas las solicitudes
- **Pruebas BFLA**: Con un token de bajo privilegio, intenta acceder a endpoints administrativos:
  - `DELETE /api/users/456` (eliminar solo para administradores)
  - `PUT /api/users/456/role` (modificación de rol)
  - `GET /api/admin/dashboard` (datos del panel administrativo)
- **Asignación masiva**: Envía propiedades adicionales en JSON no mostradas en la documentación:
  ```json
  PUT /api/users/123
  {"name": "Test", "role": "admin", "isVerified": true, "balance": 99999}
  ```
- **Pruebas de métodos HTTP**: Si GET funciona en un endpoint, prueba PUT, PATCH, DELETE y OPTIONS para descubrir métodos sin protección

### Paso 4: Pruebas de Validación de Entrada e Inyección

Prueba entradas API por fallos de validación e inyecciones:

- **Inyección SQL en parámetros API**: Prueba todos los parámetros (ruta, consulta, cuerpo, encabezados) con payloads de inyección SQL. Las APIs JSON a menudo son ignoradas: `{"username": "admin' OR 1=1--", "password": "test"}`
- **Inyección NoSQL**: Para backends MongoDB, prueba con inyección de operadores: `{"username": {"$gt": ""}, "password": {"$gt": ""}}`
- **SSRF vía API**: Prueba cualquier parámetro que acepte URLs (URLs webhook, URLs avatar, endpoints de importación) con direcciones internas y endpoints de metadatos en la nube
- **Inyección específica GraphQL**: Prueba por ataques de profundidad de consulta, batching mediante alias para fuerza bruta y enumeración de campos
- **XXE en APIs XML**: Envía contenido XML con declaraciones de entidades externas a endpoints que aceptan XML
- **Validación de limitación de tasa**: Envía más de 100 solicitudes rápidas a endpoints de autenticación, restablecimiento de contraseña y verificación OTP para probar protección contra fuerza bruta

### Paso 5: Exposición de Datos y Análisis de Respuestas

Revisa exposición excesiva de datos en respuestas API:

- **Respuestas verbosas**: Compara los campos devueltos en las respuestas API con lo que muestra la interfaz. Las APIs suelen retornar más campos de los necesarios (IDs internos, timestamps de creación, direcciones de correo electrónico de otros usuarios, información de rol).
- **Análisis de mensajes de error**: Desencadena errores enviando entrada malformada, tokens inválidos y recursos inexistentes. Revisa si los mensajes revelan trazas de pila, consultas de base de datos, rutas internas o detalles tecnológicos.
- **Paginación y enumeración**: Prueba si la enumeración es posible iterando respuestas paginadas (`/api/users?page=1`, `page=2`, etc.) para extraer todos los registros
- **Exposición de datos GraphQL**: Consulta campos no destinados al rol actual del usuario. Prueba consultas anidadas que recorran relaciones para acceder a datos no autorizados.
- **Endpoints de depuración**: Revisa `/api/debug`, `/api/status`, `/metrics`, `/health`, `/.env`, `/api/swagger.json` por información interna expuesta

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **BOLA** | Broken Object Level Authorization (OWASP API #1); falla en verificar que el usuario solicitante esté autorizado a acceder a un objeto específico, permitiendo ataques IDOR |
| **BFLA** | Broken Function Level Authorization (OWASP API #5); falla en restringir funciones administrativas o privilegiadas de la API de ser accesibles por usuarios de bajo privilegio |
| **Asignación masiva** | Vulnerabilidad donde la API vincula datos proporcionados por el cliente a propiedades internas del objeto sin filtrar, permitiendo que los atacantes modifiquen campos a los que no deberían tener acceso |
| **Introspección GraphQL** | Característica nativa de GraphQL que expone el esquema completo de la API incluyendo todos los tipos, campos y relaciones; debe deshabilitarse en producción |
| **JWT** | JSON Web Token; formato de token autenticado autocontenido utilizado para autenticación API con reclamos firmados mediante un secreto o par clave-pública |
| **Limitación de tasa** | Controles que restringen el número de solicitudes API que puede realizar un cliente dentro de un período, previniendo fuerza bruta, enumeración y abuso |

## Herramientas y Sistemas

- **Burp Suite Professional**: Proxy HTTP para interceptar, modificar y reproducir solicitudes API con extensiones como Autorize para pruebas automatizadas de autorización
- **Postman**: Plataforma de desarrollo API usada para organizar colecciones de endpoints, scripting de tests y comparación de respuestas en distintos contextos de autenticación
- **GraphQL Voyager**: Herramienta visual para explorar esquemas GraphQL obtenidos mediante consultas de introspección
- **jwt.io / jwt_tool**: Herramientas para decodificar, analizar y manipular tokens JWT para probar bypasses de autenticación
- **Nuclei**: Escáner basado en plantillas con plantillas específicas para API detectando configuraciones comunes y vulnerabilidades conocidas

## Escenarios Comunes

### Escenario: Evaluación de Seguridad API para una Aplicación Móvil Fintech

**Contexto**: Una startup fintech tiene una aplicación móvil de banca con backend REST API. La API gestiona gestión de cuentas, transferencias de fondos, pagos de facturas y historial de transacciones. El tester dispone de documentación Swagger y cuentas a nivel usuario y administrador.

**Enfoque**:
1. Importa la especificación Swagger en Postman, generando 87 colecciones de endpoints distribuidas en 12 controladores
2. Descubre BOLA en `/api/v1/accounts/{accountId}/transactions` permitiendo que cualquier usuario autenticado vea el historial de transacciones de cualquier cuenta
3. Encuentra asignación masiva en el endpoint de actualización de usuario donde agregar `"dailyTransferLimit": 999999` bypassa el límite configurado de transferencia
4. Identifica que el endpoint de transferencia de fondos carece de limitación de tasa, permitiendo intentos ilimitados sin throttling
5. Descubre que los tokens JWT tienen una expiración de 30 días sin rotación de refresh token, permitiendo hijacking de sesiones prolongadas
6. Encuentra que el endpoint administrativo `/api/v1/admin/users` es accesible con un token de usuario estándar (BFLA)
7. Reporta todas las hallazgos con puntuaciones CVSS y guía específica de remediación a nivel de código API

**Errores comunes**:
- Probar solo los endpoints documentados en Swagger y omitir versiones no documentadas o descontinuadas
- No probar el mismo endpoint con tokens de cada nivel de privilegio para detectar bypasses de autorización
- Ignorar análisis del cuerpo de respuesta por exposición excesiva de datos cuando la interfaz solo muestra un subconjunto de campos devueltos
- Fallar en probar asignación masiva al enviar solo los campos mostrados en la documentación

## Formato de Salida

```
## Finding: Broken Object Level Authorization in Transaction History API

**ID**: API-001
**Severity**: Critical (CVSS 9.1)
**Affected Endpoint**: GET /api/v1/accounts/{accountId}/transactions
**OWASP API Category**: API1:2023 - Broken Object Level Authorization

**Description**:
The transaction history endpoint returns all transactions for the specified
account without verifying that the authenticated user owns the account. Any
authenticated user can view the complete transaction history of any account
by substituting the accountId path parameter.

**Proof of Concept**:
1. Authenticate as User A (account ID: ACC-10045)
2. Request: GET /api/v1/accounts/ACC-10046/transactions
   Authorization: Bearer <User_A_token>
3. Response: 200 OK with User B's full transaction history

**Impact**:
Any authenticated user can view the complete financial transaction history of
all 45,000 customer accounts, including amounts, dates, recipients, and
transaction descriptions.

**Remediation**:
Implement server-side authorization check that verifies the authenticated user
owns the requested account before returning data:
  const account = await Account.findById(accountId);
  if (account.userId !== req.user.id) return res.status(403).json({error: "Forbidden"});
```