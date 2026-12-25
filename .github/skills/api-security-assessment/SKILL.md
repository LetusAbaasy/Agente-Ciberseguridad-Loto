---
name: api-security-assessment
description: Evalúa aplicaciones web y APIs mediante revisión autorizada de autenticación, autorización, lógica, sesiones, esquemas y controles de abuso.
---

# Evaluación de aplicaciones web y APIs

Consulta [`references/api-testing.md`](./references/api-testing.md) para el flujo mínimo de revisión.

## Alcance

Cubre BOLA/IDOR, autenticación, autorización, sesiones, JWT, OAuth, CORS, GraphQL, carga de archivos, SSRF, inyección, XSS, rate limiting y lógica de negocio. La revisión local de código, especificaciones y exportaciones precede cualquier tráfico.

## Flujo

1. Confirmar endpoints, cuentas de prueba, datos sintéticos, métodos permitidos y límites.
2. Importar OpenAPI/GraphQL, inventariar rutas y clasificar operaciones sensibles.
3. Revisar controles del lado servidor; no confundir ocultar un campo con autorización.
4. Probar primero casos benignos y negativos; medir respuestas sin extraer datos.
5. Registrar request/response mínimo, correlación, evidencia, impacto y confianza.
6. Validar correcciones con retest acotado y generar detecciones para abuso repetible.

## Límites

No pruebes producción o terceros sin autorización. No uses credenciales reales, payloads destructivos, bypasses de autenticación, exfiltración ni degradación. SQLi, SSRF, carga de archivos y fuzzing quedan limitados a laboratorio o pruebas explícitamente autorizadas.

## Salida

Entrega hallazgos 1.1, endpoint afectado, precondiciones, reproducción mínima, controles, falsos positivos, remediación, retest y mapeo OWASP/ATT&CK cuando aplique. Usa `appsec`, `defensive-validation` y `execution-coordination`.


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



