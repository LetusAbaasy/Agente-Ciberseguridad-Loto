---
name: realizar-deteccion-de-phishing-adversary-in-the-middle
description: Detecta y responde a ataques de phishing Adversary-in-the-Middle (AiTM)
  que utilizan kits de proxy inverso como EvilProxy, Evilginx y Tycoon 2FA para eludir
  MFA y robar tokens de sesión, correlacionando registros de inicio de sesión de Azure
  AD/Entra, alertas de SIEM y telemetría de EDR. Úsalo al investigar sospechas de
  phishing con elusión de MFA o robo de tokens de sesión, o al construir playbooks
  de detección y respuesta contra kits de phishing de proxy inverso.
domain: cybersecurity
subdomain: phishing-defense
tags:
- aitm
- evilproxy
- evilginx
- phishing
- evasion-mfa
- secuestro-de-sesion
- proxy-inverso
- robo-de-credenciales
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
mitre_attack:
- T1566
- T1598
- T1534
- T1036
- T1003
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: initial-access
    source: attack
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: T1185
    name: Browser Session Hijacking
    tactic: positioning
    source: attack
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
---

# Detección de phishing Adversary-in-the-Middle (AiTM)

## Descripción general

Los ataques de phishing Adversary-in-the-Middle (AiTM) utilizan infraestructura de proxy inverso situada entre la víctima y el servicio de autenticación legítimo, interceptando tanto las credenciales como las cookies de sesión en tiempo real. Esto permite a los atacantes eludir la autenticación multifactor (MFA). Los kits de PhaaS más frecuentes en 2025 incluyen Tycoon 2FA, Sneaky 2FA, EvilProxy y Evilginx. Solo entre enero y febrero de 2025 se detectaron más de un millón de ataques PhaaS. Estos ataques han evolucionado desde códigos QR hasta adjuntos HTML y archivos SVG para la distribución de enlaces.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren detección de phishing Adversary-in-the-Middle
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Políticas de acceso condicional de Azure AD / Entra ID
- SIEM con ingesta de registros de autenticación (registros de inicio de sesión de Azure AD)
- Proxy web con inspección SSL y categorización de URL
- Solución de detección y respuesta en endpoints (EDR)
- Capacidad de MFA resistente al phishing / FIDO2

## Conceptos clave

### Cómo funciona AiTM

1. La víctima recibe un correo de phishing con un enlace a un dominio controlado por el atacante
2. El dominio del atacante ejecuta un proxy inverso que refleja la página legítima de inicio de sesión
3. La víctima introduce sus credenciales en la página intermediada; las credenciales se capturan en tránsito
4. El proxy inverso reenvía las credenciales al servicio de autenticación real
5. Se envía el desafío MFA a la víctima; esta lo completa en la página intermediada
6. El atacante captura la cookie de sesión devuelta por el servicio legítimo
7. El atacante reproduce la cookie de sesión para acceder a la cuenta de la víctima sin MFA

### Principales kits de AiTM (2025)

| Kit | Tipo | Objetivos principales | Evasión |
|---|---|---|---|
| Tycoon 2FA | PhaaS | Microsoft 365, Google | CAPTCHA, Cloudflare Turnstile |
| EvilProxy | PhaaS | Microsoft 365, Google, Okta | URL aleatorias, rotación de IP |
| Evilginx | Código abierto | Cualquier aplicación web | Phishlets personalizados |
| Sneaky 2FA | PhaaS | Microsoft 365 | Comprobaciones anti-bot |
| NakedPages | PhaaS | Múltiples | Infraestructura mínima |

### Indicadores de detección

- Autenticación desde una IP inusual que no coincide con el perfil del usuario
- Reutilización de cookie de sesión desde una IP o dispositivo distinto al de la autenticación
- Página de inicio de sesión servida desde infraestructura ajena a Microsoft o Google
- Solicitudes de CDN hacia proveedores de autenticación legítimos desde dominios de phishing
- Viaje imposible entre la autenticación y el uso de la sesión

## Flujo de trabajo

### Paso 1: Desplegar MFA resistente al phishing

- Implementa llaves de seguridad FIDO2 o Windows Hello para Empresas en cuentas de alto valor
- Configura el acceso condicional para exigir MFA resistente al phishing a los administradores
- Habilita la autenticación basada en certificados siempre que sea posible
- Deshabilita MFA por SMS y voz para cuentas privilegiadas
- AiTM no puede interceptar FIDO2 porque la autenticación está vinculada al dominio de origen

### Paso 2: Configurar políticas de acceso condicional

- Exige un dispositivo conforme o gestionado para el acceso a aplicaciones sensibles
- Bloquea la autenticación desde proxies anónimos y nodos de salida de Tor
- Fuerza la vinculación de tokens (token binding) para limitar la reproducción de cookies de sesión
- Configura la evaluación continua de acceso (CAE) para la revocación de tokens en tiempo real
- Implementa políticas de riesgo de inicio de sesión que exijan reautenticación ante accesos de riesgo

### Paso 3: Crear reglas de detección de AiTM

- Genera alertas ante un inicio de sesión seguido del uso de la sesión desde otra IP en menos de 10 minutos
- Detecta autenticaciones en las que la IP del proxy no coincida con la ubicación esperada del usuario
- Supervisa patrones de viaje imposible en el uso de sesiones
- Genera alertas ante reglas de bandeja de entrada creadas inmediatamente después de la autenticación (común tras el compromiso)
- Detecta el registro de nuevos métodos MFA tras un inicio de sesión sospechoso

### Paso 4: Supervisar el proxy web en busca de infraestructura AiTM

- Registra y analiza consultas DNS a dominios recién registrados
- Detecta conexiones a direcciones IP conocidas de infraestructura PhaaS
- Genera alertas cuando los fondos de páginas de inicio de sesión se carguen desde CDN legítimas mediante dominios proxy
- Supervisa certificados SSL emitidos para dominios que imiten páginas de inicio de sesión corporativas
- Bloquea el acceso a infraestructura conocida de EvilProxy/Evilginx mediante inteligencia de amenazas

### Paso 5: Implementar detección posterior al compromiso

- Genera alertas ante reglas de reenvío de correo creadas tras una autenticación sospechosa
- Detecta el consentimiento de aplicaciones OAuth después de un inicio de sesión AiTM
- Supervisa patrones de envío de correos que indiquen seguimiento de BEC
- Genera alertas ante descargas masivas en SharePoint/OneDrive tras un secuestro de sesión
- Rastrea el movimiento lateral desde la cuenta comprometida

## Herramientas y recursos

- **Microsoft Entra ID Protection**: Acceso condicional basado en riesgo
- **Azure AD Sign-in Logs**: Análisis de eventos de autenticación
- **Okta ThreatInsight**: Detección de proxies AiTM a nivel de IdP
- **Sekoia TDR**: Seguimiento e inteligencia de campañas AiTM
- **Evilginx (defensivo)**: Comprensión de la mecánica del ataque para detección

## Validación

- El MFA resistente al phishing bloquea la captura de sesiones AiTM en un escenario de prueba
- El acceso condicional deniega la reproducción de sesiones desde un dispositivo o IP distintos
- Las alertas del SIEM se activan ante patrones simulados de inicio de sesión AiTM
- El proxy web bloquea conexiones a infraestructura conocida de PhaaS
- Las reglas posteriores al compromiso detectan la creación de reglas de bandeja de entrada tras una autenticación sospechosa
