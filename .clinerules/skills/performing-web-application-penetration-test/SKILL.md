---
name: prueba-de-penetracion-de-aplicaciones-web
description: 'Realiza pruebas de seguridad sistemáticas de aplicaciones web siguiendo la
  metodología OWASP Web Security Testing Guide (WSTG) para identificar vulnerabilidades
  en autenticación, autorización, validación de entradas, gestión de sesiones y lógica
  de negocio. El evaluador utiliza Burp Suite como proxy de intercepción principal junto con técnicas
  de prueba manual para encontrar fallas que los escáneres automatizados pasan por alto. Se activa para solicitudes
  de pentest de aplicaciones web, pruebas OWASP, evaluación de seguridad de aplicaciones o pruebas
  de vulnerabilidades web.

  '
domain: cybersecurity
subdomain: penetration-testing
tags:
- pentest-aplicacion-web
- OWASP
- Burp-Suite
- WSTG
- seguridad-aplicaciones
nist_csf:
- ID.RA-01
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
---
# Realización de prueba de penetración de aplicaciones web

## Cuándo usar

- Al probar aplicaciones web antes del despliegue en producción para identificar vulnerabilidades explotables
- Al realizar evaluaciones de seguridad impulsadas por cumplimiento (PCI-DSS requisito 6.6, SOC 2 Type II)
- Al validar la remediación de vulnerabilidades de aplicaciones web identificadas previamente durante pruebas de revalidación
- Al evaluar aplicaciones web de terceros antes de su integración en el entorno de la organización
- Al evaluar aplicaciones web desarrolladas a medida donde el escaneo automatizado por sí solo es insuficiente

**No usar** contra aplicaciones web sin autorización por escrito, contra sistemas en producción durante horas pico de tráfico sin aprobación explícita ni para pruebas de denegación de servicio en infraestructura web.

## Requisitos previos

- Declaración de trabajo (SoW) firmada que defina las URLs de la aplicación objetivo, los entornos (staging/producción) y los límites de las pruebas
- Licencia de Burp Suite Professional con extensiones actualizadas (Active Scan++, Autorize, JSON Beautifier, Logger++)
- Cuentas de prueba válidas en cada nivel de privilegio (no autenticado, usuario estándar, administrador) para pruebas de autorización
- Documentación de la aplicación, incluyendo especificaciones de API (OpenAPI/Swagger), mapa del sitio y detalles de la pila tecnológica
- Navegador configurado con el proxy de Burp Suite (se recomienda FoxyProxy) y el certificado CA de Burp instalado

## Flujo de trabajo

### Paso 1: Reconocimiento y mapeo de la aplicación

Mapee toda la superficie de ataque de la aplicación web:

- Configure el proxy de Burp Suite y recorra la aplicación navegando manualmente por cada página, formulario y función mientras Burp captura el mapa del sitio
- Utilice la función Discover Content de Burp para encontrar directorios y archivos ocultos no enlazados desde la aplicación visible
- Identifique la pila tecnológica a partir de los encabezados de respuesta (`X-Powered-By`, `Server`), cookies (JSESSIONID = Java, PHPSESSID = PHP, ASP.NET_SessionId = .NET) y extensiones de página
- Enumere endpoints utilizando `ffuf -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -u https://target.com/FUZZ -mc 200,301,302,403`
- Revise los archivos JavaScript en busca de endpoints de API codificados, secretos y enrutamiento del lado del cliente utilizando la extensión JS Link Finder de Burp o `LinkFinder.py`
- Documente todos los puntos de entrada: parámetros URL, cuerpos POST, encabezados HTTP, cookies, cargas de archivos y conexiones WebSocket

### Paso 2: Pruebas de autenticación

Pruebe los mecanismos de autenticación en busca de debilidades:

- **Enumeración de credenciales**: Envíe nombres de usuario válidos e inválidos para identificar diferencias en la respuesta (tiempo, mensaje, estado HTTP) que revelen cuentas válidas
- **Protección contra fuerza bruta**: Intente de 10 a 20 inicios de sesión rápidos con credenciales inválidas para verificar que se apliquen el bloqueo de cuentas y la limitación de tasa
- **Política de contraseñas**: Pruebe la creación de contraseñas con claves débiles (123456, password, un solo carácter) para verificar la aplicación de la política
- **Evasión de autenticación multifactor**: Pruebe la evasión de MFA accediendo directamente a páginas posteriores a la autenticación, manipulando tokens MFA o reproduciendo respuestas MFA exitosas
- **Fijación de sesión**: Registre el token de sesión antes y después de autenticarse. Si el token no cambia tras iniciar sesión, es posible la fijación de sesión
- **Funcionalidad "Recordarme"**: Inspeccione los tokens de autenticación persistentes en busca de previsibilidad, cifrado y expiración adecuada
- **Restablecimiento de contraseña**: Pruebe el flujo de restablecimiento en busca de previsibilidad del token, expiración, enumeración de cuentas mediante el formulario e inyección de encabezado Host

### Paso 3: Pruebas de autorización

Verifique que los controles de acceso se apliquen correctamente:

- **Escalada de privilegios horizontal (IDOR)**: Usando la Cuenta A, capture solicitudes que accedan a recursos de la Cuenta A. Reproduzca esas solicitudes sustituyendo los identificadores de la Cuenta B (IDs de usuario, números de pedido, nombres de archivo). Utilice la extensión Autorize de Burp para automatizar esto en todos los endpoints.
- **Escalada de privilegios vertical**: Con una cuenta de pocos privilegios, intente acceder a funciones administrativas navegando directamente a URLs de administración, modificando parámetros de rol en las solicitudes o manipulando reclamaciones (claims) de JWT
- **Navegación forzada**: Intente acceder a recursos que deberían requerir autenticación navegando directamente a URLs internas recopiladas durante el mapeo
- **Manipulación de métodos HTTP**: Si GET está bloqueado en un endpoint, pruebe PUT, POST, DELETE, PATCH o utilice encabezados de anulación de método (`X-HTTP-Method-Override: DELETE`)
- **Salto de directorio en autorización**: Pruebe la manipulación de rutas URL (`/api/users/123/../456/profile`) para evadir comprobaciones de autorización basadas en rutas

### Paso 4: Validación de entradas y pruebas de inyección

Pruebe todos los puntos de entrada en busca de vulnerabilidades de inyección:

- **Inyección SQL**: Inserte cargas útiles como `' OR 1=1--`, `' UNION SELECT NULL,NULL--` y payloads ciegos basados en tiempo (`'; WAITFOR DELAY '0:0:5'--`) en cada parámetro. Utilice sqlmap para la detección y explotación automatizadas de puntos de inyección confirmados.
- **Cross-Site Scripting (XSS)**: Pruebe XSS reflejado, almacenado y basado en DOM con cargas útiles como `<script>alert(document.domain)</script>`, `"><img src=x onerror=alert(1)>` y manejadores de eventos. Pruebe en todos los contextos: cuerpo HTML, atributos, JavaScript y URLs.
- **Server-Side Request Forgery (SSRF)**: Suministre URLs internas (`http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:6379/`) en parámetros que obtienen recursos externos (webhooks, URLs de imágenes, funciones de importación)
- **Inyección de comandos**: Inserte separadores de comandos del sistema operativo (`;`, `|`, `&&`, `` ` ``) seguidos de comandos (`id`, `whoami`, `ping -c 3 collaborator.net`) en parámetros procesados por el servidor
- **XML External Entity (XXE)**: Envíe cargas XML con declaraciones de entidades externas (`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) en cargas XML o endpoints de API
- **Server-Side Template Injection (SSTI)**: Pruebe con `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` en parámetros renderizados por motores de plantillas

### Paso 5: Pruebas de gestión de sesiones

Evalúe la seguridad del manejo de sesiones:

- **Análisis de tokens de sesión**: Recopile más de 100 tokens de sesión y analice su aleatoriedad utilizando Burp Sequencer. Verifique la longitud del token (mínimo 128 bits de entropía), el conjunto de caracteres y la previsibilidad.
- **Expiración de sesión**: Verifique que las sesiones expiren después de un tiempo de inactividad definido y un tiempo máximo absoluto. Pruebe capturando un token de sesión, esperando más allá del tiempo de expiración y reproduciéndolo.
- **Banderas de seguridad en cookies**: Verifique que las banderas `Secure`, `HttpOnly` y `SameSite` estén establecidas en las cookies de sesión. La falta de `HttpOnly` permite el robo de sesiones mediante XSS. La falta de `SameSite` habilita CSRF.
- **Pruebas CSRF**: Identifique operaciones que cambian el estado (cambio de contraseña, actualización de correo, transferencia de fondos) y pruebe si pueden activarse desde una página de origen cruzado sin un token CSRF válido
- **Manejo de sesiones concurrentes**: Pruebe si la aplicación limita el número de sesiones concurrentes y si iniciar sesión desde una nueva ubicación invalida la sesión anterior

### Paso 6: Pruebas de lógica de negocio

Pruebe fallas de lógica específicas de la aplicación que los escáneres automatizados no pueden detectar:

- **Condiciones de carrera**: Envíe múltiples solicitudes simultáneas para explotar vulnerabilidades de tiempo de comprobación frente a tiempo de uso (TOCTOU) (doble gasto, reutilización de cupones, votación múltiple) utilizando Burp Turbo Intruder
- **Omisión de flujo de trabajo**: Intente omitir pasos en procesos de varios pasos (pago, registro, aprobación) solicitando directamente endpoints de etapas posteriores
- **Manipulación numérica**: Modifique precios, cantidades o importes a valores negativos, cero o números extremadamente grandes para probar desbordamientos de enteros o errores lógicos
- **Evasión de carga de archivos**: Pruebe las restricciones de carga de archivos modificando tipos MIME, dobles extensiones (file.php.jpg), bytes nulos (file.php%00.jpg) y manipulación de Content-Type

### Paso 7: Informe y guía de remediación

Compile todos los hallazgos en un informe estructurado:

- Redacte un resumen ejecutivo que describa la postura general de seguridad de la aplicación en términos de negocio
- Documente cada hallazgo con título, severidad (CVSS 3.1), URL/parámetro afectado, descripción, pasos de reproducción, capturas de pantalla y pares solicitud/respuesta HTTP de Burp
- Proporcione una guía de remediación específica para cada hallazgo, incluyendo correcciones a nivel de código cuando corresponda
- Incluya una matriz de riesgos que muestre la distribución de hallazgos por severidad
- Entregue el informe de forma segura (cifrado, no como archivo adjunto de correo electrónico) y programe una revisión de hallazgos con el equipo de desarrollo

## Conceptos clave

| Término | Definición |
|---------|------------|
| **OWASP WSTG** | La Guía de Pruebas de Seguridad Web (Web Security Testing Guide); una guía integral de código abierto para probar la seguridad de aplicaciones web organizada por categoría de prueba (autenticación, autorización, validación de entradas, etc.) |
| **IDOR** | Referencia directa a objeto insegura (Insecure Direct Object Reference); vulnerabilidad en la que la aplicación expone identificadores internos de objetos y no verifica si el usuario solicitante está autorizado a acceder a dicho objeto |
| **CSRF** | Falsificación de solicitud en sitios cruzados (Cross-Site Request Forgery); ataque que fuerza al navegador de un usuario autenticado a enviar una solicitud falsificada a una aplicación web vulnerable |
| **Fijación de sesión** | Ataque en el que el atacante establece el ID de sesión de un usuario a un valor conocido antes de que el usuario se autentique y luego secuestra la sesión tras el inicio de sesión |
| **Navegación forzada** | Intento de acceder a recursos de la aplicación solicitando directamente URLs no enlazadas desde la aplicación visible, evadiendo los controles de acceso previstos |
| **SSTI** | Inyección de plantillas del lado del servidor (Server-Side Template Injection); inyección de directivas de plantilla en motores de plantillas del lado del servidor para lograr ejecución remota de código |

## Herramientas y sistemas

- **Burp Suite Professional**: Proxy principal de pruebas de aplicaciones web que proporciona intercepción, escaneo y herramientas manuales como Repeater, Intruder y Sequencer
- **ffuf**: Fuzzer web rápido para descubrimiento de directorios/archivos, fuzzing de parámetros y enumeración de hosts virtuales
- **sqlmap**: Herramienta automatizada de detección y explotación de inyección SQL compatible con todos los principales motores de bases de datos y técnicas de inyección
- **Nuclei**: Escáner de vulnerabilidades basado en plantillas mantenidas por la comunidad para CVEs conocidos y malas configuraciones
- **SecLists**: Colección curada de diccionarios para fuzzing, pruebas de credenciales y entrega de payloads utilizada a lo largo de las pruebas de aplicaciones web

## Escenarios comunes

### Escenario: Evaluación de seguridad previa al lanzamiento de una aplicación de comercio electrónico

**Contexto**: Una empresa minorista está lanzando una nueva plataforma de comercio electrónico construida sobre Node.js con frontend en React y base de datos PostgreSQL. La aplicación gestiona pagos con tarjeta de crédito mediante integración con Stripe y almacena PII de clientes. El alcance de las pruebas incluye el entorno de staging con acceso completo a la API.

**Enfoque**:
1. Mapear la aplicación mediante navegación manual y revisión de la documentación de la API, identificando 47 endpoints únicos
2. Probar flujos de autenticación incluyendo inicio de sesión social (OAuth), inicio de sesión estándar y restablecimiento de contraseña
3. Descubrir vulnerabilidad IDOR en la API de recuperación de pedidos (`/api/orders/{orderId}`) donde cualquier usuario autenticado puede ver cualquier pedido iterando los IDs de pedido
4. Identificar XSS almacenado en la función de reseñas de productos que se ejecuta cuando los administradores visualizan el panel de administración
5. Encontrar SSRF en la función de importación de imágenes de productos que permite leer metadatos de instancias AWS EC2
6. Probar la lógica de pago manipulando los valores de precio en el carrito del lado del cliente antes de enviar la compra
7. Informar todos los hallazgos con remediación específica a nivel de código Node.js (consultas parametrizadas, sanitización de entradas con DOMPurify, middleware de autorización)

**Errores comunes**:
- Probar únicamente el frontend ignorando la capa de API que carece de comprobaciones independientes de autorización
- Pasar por alto fallas de lógica de negocio al depender exclusivamente del escaneo automatizado sin pruebas manuales
- No probar la misma funcionalidad en distintos niveles de privilegio para detectar problemas de autorización
- Ignorar el JavaScript del lado del cliente en busca de claves de API codificadas, endpoints de depuración y URLs internas

## Formato de salida

```
## Finding: Insecure Direct Object Reference in Order API

**ID**: WEB-003
**Severity**: High (CVSS 7.5)
**Affected URL**: GET /api/v1/orders/{orderId}
**Parameter**: orderId (path parameter)

**Description**:
The order retrieval endpoint does not verify that the authenticated user owns
the requested order. Any authenticated user can access any order's details
including customer name, shipping address, email, phone number, and order
items by incrementing the orderId path parameter.

**Reproduction Steps**:
1. Authenticate as user A (testuser@example.com)
2. Note user A's order ID: 10451
3. Send GET /api/v1/orders/10452 with user A's session token
4. Observe that user B's order details are returned with full PII

**HTTP Request**:
GET /api/v1/orders/10452 HTTP/1.1
Host: staging.example.com
Authorization: Bearer eyJhbGc....[User A's token]

**HTTP Response** (truncated):
HTTP/1.1 200 OK
{"orderId":10452,"customerName":"Jane Smith","email":"jane@...","address":"123 Main St"}

**Impact**:
An attacker can enumerate all customer orders and extract PII (names, emails,
addresses, phone numbers) for an estimated 25,000 customers.

**Remediation**:
Add authorization middleware that verifies the authenticated user's ID matches
the order's userId field before returning order data. Implement UUIDs instead
of sequential integers for order identifiers to prevent enumeration.
```
