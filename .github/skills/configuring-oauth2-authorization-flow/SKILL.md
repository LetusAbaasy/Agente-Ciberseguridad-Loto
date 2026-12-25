---
name: configurando-flujo-de-autorizacion-oauth2
description: Configura flujos seguros de autorización OAuth 2.0, incluyendo Código con PKCE, Credenciales del Cliente y Concesión por Dispositivo, cubriendo selección de flujo, implementación de PKCE, gestión del ciclo de vida de tokens y diseño de alcances según OAuth 2.1. Use cuando se implemente o fortalezca la autenticación/autorización OAuth 2.0 para clientes web, móviles, SPA o máquina-a-máquina.
domain: ciberseguridad
subdomain: gestión-de-identidad-y-acceso
tags:
- iam
- identidad
- control-de-acceso
- autenticación
- autorización
- oauth2
- oidc
- pkce
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1528
- T1550.001
- T1539
- T1606.001
- T1212
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: T1550.001
    name: 'Usar Material de Autenticación Alternativo: Token de Acceso de la Aplicación'
    tactic: initial-access
    source: attack
  - id: F1004
    name: Acceder con Cookie de Sesión Robada
    tactic: initial-access
    source: f3
  - id: F1006
    name: Tomar Control de Cuenta
    tactic: initial-access
    source: f3
  - id: T1539
    name: Robar Cookie de Sesión Web
    tactic: positioning
    source: attack
---
# Configuración del Flujo de Autorización OAuth 2.0

## Visión General
Configura flujos seguros de autorización OAuth 2.0, incluyendo Código con PKCE, Credenciales del Cliente y Concesión por Dispositivo. Esta habilidad cubre selección de flujo, implementación de PKCE, gestión del ciclo de vida de tokens, diseño de alcances y alineación con los requisitos de seguridad OAuth 2.1.

## Cuándo Usar

- Cuando se despliega o configura la capacidad de flujo de autorización OAuth 2.0 en tu entorno
- Cuando se establecen controles de seguridad alineados con requisitos de cumplimiento
- Cuando se construye o mejora la arquitectura de seguridad en este dominio
- Cuando se realizan evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Familiaridad con conceptos y herramientas de gestión de identidad y acceso
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Aprobación adecuada para cualquier actividad de pruebas

## Objetivos

- Implementar flujo de Código con PKCE para clientes públicos y confidenciales
- Configurar flujo de Credenciales del Cliente para comunicación máquina-a-máquina
- Diseñar jerarquías de alcances con principio de menor privilegio
- Implementar almacenamiento seguro, renovación y revocación de tokens
- Aplicar mejores prácticas OAuth 2.1 y recomendaciones de seguridad RFC 9700
- Validar integridad del token y prevenir ataques comunes de OAuth

## Conceptos Clave

### Tipos de Concesión OAuth 2.0
1. **Código + PKCE**: Recomendado para todos los tipos de cliente (web, móvil, SPA). El PKCE es obligatorio en OAuth 2.1.
2. **Credenciales del Cliente**: Autenticación máquina-a-máquina sin contexto de usuario.
3. **Concesión por Dispositivo (RFC 8628)**: Para dispositivos con restricciones de entrada (TVs inteligentes, herramientas CLI).
4. **Token de Renovación**: Token de larga duración para obtener nuevos tokens de acceso sin reautenticar.

### PKCE (Proof Key for Code Exchange)
PKCE (RFC 7636) previene ataques de interceptación del código de autorización:
1. El cliente genera un verificador de código aleatorio `code_verifier` (43-128 caracteres, caracteres URI no reservados)
2. El cliente calcula `code_challenge = BASE64URL(SHA256(code_verifier))`
3. La solicitud de autorización incluye `code_challenge` y `code_challenge_method=S256`
4. La solicitud de token incluye el original `code_verifier`
5. El servidor valida que `SHA256(code_verifier)` coincida con el almacenado `code_challenge`

### Tipos de Tokens
- **Token de Acceso**: Corto plazo (5-60 min), portador o vinculado a DPoP
- **Token de Renovación**: Largo plazo, uso único con rotación
- **ID Token (OIDC)**: JWT que contiene reclamos de identidad del usuario

## Flujo de Trabajo

### Paso 1: Flujo de Código con PKCE
1. Generar un verificador de código criptográficamente aleatorio (mínimo 43 caracteres)
2. Calcular el desafío de código usando método S256
3. Redirigir al usuario al punto de autorización con parámetros:
   - response_type=code
   - client_id, redirect_uri, scope, state
   - code_challenge, code_challenge_method=S256
4. El usuario se autentica y otorga consentimiento
5. El servidor de autorización redirige con el código de autorización
6. Intercambiar código + verificador de código por tokens en punto de token
7. Validar que el parámetro state coincida con el valor original

### Paso 2: Diseño de Alcances
- Definir alcances granulares: `read:users`, `write:orders`, `admin:settings`
- Seguir principio de menor privilegio: solicitar solo los alcances necesarios
- Implementar validación de alcances en el servidor de recursos
- Documentar jerarquía de alcances y requisitos de consentimiento

### Paso 3: Seguridad de Tokens
- Almacenar tokens de forma segura (cookies httpOnly para web, clave del sistema para móvil)
- Implementar renovación de tokens con rotación (tokens de renovación de uso único)
- Establecer caducidad adecuada: tokens de acceso 5-15 min, tokens de renovación 8-24 hrs
- Habilitar DPoP (Demostración de Posesión) para tokens enviados por dispositivos restringidos
- Implementar punto de revocación de tokens

### Paso 4: Flujo de Credenciales del Cliente
1. Registrar cliente de servicio con client_id y client_secret
2. Solicitar token: POST /oauth/token con grant_type=client_credentials
3. Incluir alcance para permisos requeridos
4. Almacenar client_secret de forma segura (vault, variables de entorno, no en código)
5. Implementar autenticación del cliente basada en certificados para mayor seguridad

### Paso 5: Fortalecimiento de Seguridad
- Enfocarse en PKCE para todos los flujos de código
- Usar coincidencia exacta de URI de redirección (sin comodines)
- Implementar protección contra CSRF con parámetro state
- Habilitar rotación y revocación de tokens de renovación al detectar reutilización
- Aplicar mejores prácticas de seguridad RFC 9700
- Bloquear concesión implícita y ROPC (eliminadas en OAuth 2.1)

## Controles de Seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Control de Acceso | AC-3 | Enfoque basado en tokens para el control de acceso |
| Autenticación | IA-5 | Gestión de credenciales del cliente |
| Gestión de Sesiones | SC-23 | Gestión del ciclo de vida de tokens |
| Auditoría | AU-3 | Registrar todas las emisiones y revocaciones de tokens |
| Protección Criptográfica | SC-13 | PKCE y firma de tokens |

## Errores Comunes
- Usar concesión implícita (eliminada en OAuth 2.1) en lugar del flujo de código + PKCE
- Almacenar tokens en localStorage (vulnerable a XSS) en lugar de cookies httpOnly
- No validar el parámetro state permitiendo ataques CSRF
- Usar URI de redirección con comodines permitiendo explotación de open redirect
- No implementar rotación de tokens de renovación permitiendo persistencia del robo de tokens

## Verificación
- [ ] El flujo de Código + PKCE se completa exitosamente
- [ ] El desafío de código PKCE se valida en el punto de token
- [ ] El parámetro state previene ataques CSRF
- [ ] Los tokens de acceso caducan dentro del tiempo configurado
- [ ] La rotación del token de renovación emite un nuevo token de renovación cada uso
- [ ] La revocación de tokens invalida tanto los tokens de acceso como los de renovación
- [ ] El flujo de Credenciales del Cliente funciona para llamadas servicio-a-servicio
- [ ] Los alcances se aplican correctamente en el servidor de recursos