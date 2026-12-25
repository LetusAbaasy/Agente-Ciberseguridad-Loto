---
name: implementando-sso-saml-con-okta
description: Implementa inicio de sesión único (SSO) SAML 2.0 utilizando Okta como proveedor de identidad,
  cubriendo flujos iniciados por SP e IdP, mapeo de atributos, gestión de certificados,
  aplicación de firmas SHA-256 y cierre de sesión único (SLO). Úsalo al configurar SSO SAML con Okta
  para una aplicación, endurecer la rotación y firma de certificados SAML o probar y solucionar
  problemas de flujos de aserciones SAML con una herramienta de rastreo.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identity
- access-control
- authentication
- saml
- sso
- okta
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
- T1553
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - resource-development
  techniques:
  - id: T1586
    name: Compromise Accounts
    tactic: resource-development
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
  - id: T1550.001
    name: 'Use Alternate Authentication Material: Application Access Token'
    tactic: initial-access
    source: attack
  - id: F1006.003
    name: 'Account Takeover: Password Reset'
    tactic: initial-access
    source: f3
---

# Implementación de SSO SAML con Okta

## Descripción general
Implementa inicio de sesión único (SSO) SAML 2.0 mediante Okta como proveedor de identidad (IdP). Esta habilidad cubre la configuración integral de los flujos de autenticación SAML, el mapeo de atributos, la gestión de certificados y el endurecimiento de seguridad para despliegues empresariales de SSO.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de SSO SAML con Okta en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidad y acceso
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos
- Configurar Okta como proveedor de identidad SAML 2.0
- Implementar flujos SSO iniciados por el SP y por el IdP
- Mapear atributos SAML y configurar el cifrado de aserciones
- Aplicar firmas SHA-256 y rotación segura de certificados
- Probar los flujos SSO con herramientas de rastreo SAML
- Implementar la gestión de cierre de sesión único (SLO)

## Conceptos clave

### Flujo de autenticación SAML 2.0
1. **Flujo iniciado por SP**: El usuario accede al proveedor de servicios (SP) -> El SP genera un `AuthnRequest` -> Redirección al IdP Okta -> El usuario se autentica -> Okta envía la respuesta SAML -> El SP valida la aserción -> Acceso concedido
2. **Flujo iniciado por IdP**: El usuario se autentica en Okta -> Selecciona la aplicación -> Okta envía una respuesta SAML no solicitada -> El SP valida -> Acceso concedido

### Requisitos críticos de seguridad
- **Firmas SHA-256**: Todas las aserciones SAML deben usar SHA-256 (no SHA-1) para las firmas digitales
- **Cifrado de aserciones**: Cifra las aserciones SAML mediante AES-256 para proteger los valores de atributos en tránsito
- **Restricción de audiencia**: Configura el URI de audiencia para evitar la reutilización de aserciones entre distintos SP
- **NotBefore/NotOnOrAfter**: Aplica ventanas de validez temporal para impedir el uso de aserciones vencidas
- **Validación de `InResponseTo`**: Verifica que la aserción corresponda al `AuthnRequest` original

### Configuración de aplicación en Okta
- **Single Sign-On URL**: El endpoint ACS (Assertion Consumer Service) en el SP
- **Audience URI (SP Entity ID)**: Identificador único del SP
- **Name ID Format**: `EmailAddress`, `Persistent` o `Transient`
- **Attribute Statements**: Mapea atributos del perfil de usuario de Okta hacia atributos de la aserción SAML
- **Group Attribute Statements**: Incluye la membresía de grupos para control de acceso basado en roles (RBAC)

## Flujo de trabajo

### Paso 1: Crear la aplicación SAML en Okta
1. Ve a Applications > Create App Integration
2. Selecciona SAML 2.0 como método de inicio de sesión
3. Configura los ajustes generales (nombre de la aplicación, logotipo)
4. Establece la URL de Single Sign-On (URL ACS)
5. Establece el URI de audiencia (SP Entity ID)
6. Configura el formato de Name ID y el nombre de usuario de la aplicación

### Paso 2: Configurar el mapeo de atributos
- Mapea `user.email` al atributo `email`
- Mapea `user.firstName` y `user.lastName` a los atributos de nombre
- Agrega declaraciones de atributos de grupo para acceso basado en roles
- Configura los formatos de valor de atributo (`Basic`, `URI Reference`, `Unspecified`)

### Paso 3: Descargar e instalar metadatos del IdP
- Descarga el XML de metadatos del IdP de Okta
- Extrae la URL SSO del IdP, el Entity ID del IdP y el certificado X.509
- Instala el certificado en el SP para la validación de firmas
- Configura los metadatos del SP con la URL ACS y el Entity ID

### Paso 4: Implementar el procesamiento SAML en el lado del SP
- Analiza y valida el XML de la respuesta SAML
- Verifica la firma digital mediante el certificado del IdP
- Comprueba la restricción de audiencia, las condiciones de tiempo y `InResponseTo`
- Extrae la identidad autenticada del usuario y sus atributos
- Crea la sesión de la aplicación basada en los datos de la aserción

### Paso 5: Endurecimiento de seguridad
- Impón SHA-256 para todas las operaciones de firma
- Habilita el cifrado de aserciones con AES-256-CBC
- Configura tiempos de espera de sesión y políticas de reautenticación
- Implementa enlace de artefactos SAML (artifact binding) para despliegues sensibles
- Establece un procedimiento de rotación de certificados antes de su vencimiento

### Paso 6: Pruebas y validación
- Usa la extensión de navegador SAML Tracer para depuración
- Valida flujos iniciados por SP e iniciados por IdP
- Prueba con múltiples cuentas de usuario y membresías de grupo
- Verifica el funcionamiento de SLO
- Prueba la rotación de certificados sin tiempo de inactividad

## Controles de seguridad
| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Autenticación | IA-2 | Autenticación multifactor mediante Okta |
| Gestión de sesiones | SC-23 | Controles de duración de sesión SAML |
| Registro de auditoría | AU-3 | Registra todos los eventos de autenticación SSO |
| Gestión de certificados | SC-17 | Gestión del ciclo de vida de certificados PKI |
| Control de acceso | AC-3 | Control de acceso basado en atributos SAML |

## Errores comunes
- Usar SHA-1 en lugar de SHA-256 para las firmas SAML
- No validar `InResponseTo` en respuestas SAML (riesgo de ataques de repetición)
- Desfase de reloj (clock skew) entre el IdP y el SP que causa rechazo de aserciones
- No restringir el URI de audiencia, permitiendo el reenvío de aserciones
- No implementar la rotación de certificados antes de su vencimiento, provocando interrupciones

## Verificación
- [ ] El inicio de sesión SSO SAML se completa correctamente mediante el flujo iniciado por SP
- [ ] El flujo iniciado por IdP autentica correctamente a los usuarios
- [ ] Las aserciones SAML utilizan firmas SHA-256
- [ ] El mapeo de atributos completa correctamente el perfil del usuario
- [ ] El vencimiento de la sesión fuerza la reautenticación
- [ ] SLO cierra correctamente las sesiones tanto en el IdP como en el SP
- [ ] Rotación de certificados probada sin interrupción del servicio