---
name: api-security-assessment
description: EvalÃºa aplicaciones web y APIs mediante revisiÃ³n autorizada de autenticaciÃ³n, autorizaciÃ³n, lÃ³gica, sesiones, esquemas y controles de abuso.
---

# EvaluaciÃ³n de aplicaciones web y APIs

Consulta [`references/api-testing.md`](./references/api-testing.md) para el flujo mÃ­nimo de revisiÃ³n.

## Alcance

Cubre BOLA/IDOR, autenticaciÃ³n, autorizaciÃ³n, sesiones, JWT, OAuth, CORS, GraphQL, carga de archivos, SSRF, inyecciÃ³n, XSS, rate limiting y lÃ³gica de negocio. La revisiÃ³n local de cÃ³digo, especificaciones y exportaciones precede cualquier trÃ¡fico.

## Flujo

1. Confirmar endpoints, cuentas de prueba, datos sintÃ©ticos, mÃ©todos permitidos y lÃ­mites.
2. Importar OpenAPI/GraphQL, inventariar rutas y clasificar operaciones sensibles.
3. Revisar controles del lado servidor; no confundir ocultar un campo con autorizaciÃ³n.
4. Probar primero casos benignos y negativos; medir respuestas sin extraer datos.
5. Registrar request/response mÃ­nimo, correlaciÃ³n, evidencia, impacto y confianza.
6. Validar correcciones con retest acotado y generar detecciones para abuso repetible.

## LÃ­mites

No pruebes producciÃ³n o terceros sin autorizaciÃ³n. No uses credenciales reales, payloads destructivos, bypasses de autenticaciÃ³n, exfiltraciÃ³n ni degradaciÃ³n. SQLi, SSRF, carga de archivos y fuzzing quedan limitados a laboratorio o pruebas explÃ­citamente autorizadas.

## Salida

Entrega hallazgos 1.1, endpoint afectado, precondiciones, reproducciÃ³n mÃ­nima, controles, falsos positivos, remediaciÃ³n, retest y mapeo OWASP/ATT&CK cuando aplique. Usa `appsec`, `defensive-validation` y `execution-coordination`.


## Integrated Specialized Skills

These source skill packages are preserved below for expanded agent knowledge. Their procedures remain subject to Loto authorization, privacy, execution, and human-approval controls.

- [conducting-api-security-testing](../conducting-api-security-testing/SKILL.md)
- [detecting-broken-object-property-level-authorization](../detecting-broken-object-property-level-authorization/SKILL.md)
- [detecting-api-enumeration-attacks](../detecting-api-enumeration-attacks/SKILL.md)
- [exploiting-idor-vulnerabilities](../exploiting-idor-vulnerabilities/SKILL.md)
- [exploiting-server-side-request-forgery](../exploiting-server-side-request-forgery/SKILL.md)
- [exploiting-insecure-deserialization](../exploiting-insecure-deserialization/SKILL.md)
- [exploiting-prototype-pollution-in-javascript](../exploiting-prototype-pollution-in-javascript/SKILL.md)
- [implementing-api-schema-validation-security](../implementing-api-schema-validation-security/SKILL.md)



