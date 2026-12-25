---
name: realizacion-acceso-inicial-con-evilginx3
description: Realiza acceso inicial autorizado utilizando el marco de phishing
  adversary-in-the-middle EvilGinx3 para capturar tokens de sesión y omitir la
  autenticación multifactor durante ejercicios de red team.
domain: cybersecurity
subdomain: red-teaming
tags:
- red-team
- acceso-inicial
- phishing
- evilginx
- evasion-mfa
- adversary-in-the-middle
- robo-de-credenciales
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1003
mitre_f3:
  tactics:
  - resource-development
  - initial-access
  - positioning
  techniques:
  - id: T1583.001
    name: 'Acquire Infrastructure: Domains'
    tactic: resource-development
    source: attack
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: initial-access
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: T1111
    name: Multi-Factor Authentication Interception
    tactic: initial-access
    source: attack
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
---
# Realización de Acceso Inicial con EvilGinx3

## Descripción General

EvilGinx3 es un marco de ataque man-in-the-middle utilizado para el phishing de credenciales de inicio de sesión junto con cookies de sesión, lo que permite omitir la autenticación multifactor (MFA). A diferencia del phishing de credenciales tradicional que solo captura nombres de usuario y contraseñas, EvilGinx3 opera como un proxy inverso transparente entre la víctima y el servicio de autenticación legítimo, interceptando el flujo completo de autenticación incluidos los tokens MFA y las cookies de sesión. Esto lo convierte en la herramienta principal para que los equipos de red team demuestren el riesgo de ataques adversary-in-the-middle (AiTM) contra organizaciones que dependen únicamente de MFA para protección.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen acceso inicial con EvilGinx3
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Desplegar EvilGinx3 con phishlets personalizados dirigidos al alcance autorizado
- Configurar DNS y certificados SSL para el dominio de phishing
- Capturar tokens de sesión que omitan las protecciones MFA
- Importar cookies de sesión robadas en un navegador para secuestrar sesiones autenticadas
- Integrar con GoPhish o mecanismos de entrega personalizados para campañas de correo electrónico de phishing
- Documentar la cadena de ataque completa desde el correo electrónico de phishing hasta el acceso autenticado

## Mapeo a MITRE ATT&CK

- **T1566.002** - Phishing: Spearphishing Link
- **T1557** - Adversary-in-the-Middle
- **T1539** - Steal Web Session Cookie
- **T1078** - Valid Accounts
- **T1556** - Modify Authentication Process
- **T1550.004** - Use Alternate Authentication Material: Web Session Cookie

## Flujo de Trabajo

### Fase 1: Configuración de la Infraestructura
1. Registrar un dominio similar convincente (p. ej., mediante homóglifos o typosquatting)
2. Aprovisionar un VPS y apuntar el registro DNS A del dominio a la IP del servidor
3. Instalar EvilGinx3:
   ```bash
   git clone https://github.com/kgretzky/evilginx2.git
   cd evilginx2
   make
   sudo ./bin/evilginx -p ./phishlets
   ```
4. Configurar el dominio y la IP en EvilGinx3:
   ```
   config domain example-phish.com
   config ipv4 <server-ip>
   ```
5. EvilGinx3 aprovisiona automáticamente certificados Let's Encrypt para los nombres de host configurados

### Fase 2: Configuración del Phishlet
1. Seleccionar o crear un phishlet para el servicio objetivo (p. ej., Microsoft 365, Google Workspace):
   ```
   phishlets hostname o365 login.example-phish.com
   phishlets enable o365
   ```
2. Verificar que el phishlet esté activo y el certificado SSL esté emitido:
   ```
   phishlets
   ```
3. Crear una URL señuelo (*lure*) para la campaña de phishing:
   ```
   lures create o365
   lures get-url 0
   ```
4. Opcionalmente, configurar una URL de redirección tras la captura:
   ```
   lures edit 0 redirect_url https://legitimate-site.com
   ```

### Fase 3: Entrega del Phishing
1. Elaborar un correo electrónico de pretexto con la URL señuelo incrustada
2. Usar GoPhish o SMTP manual para el envío del correo:
   ```
   # Integration with EvilGoPhish for combined campaigns
   # Provides GoPhish email tracking + EvilGinx3 credential capture
   ```
3. Implementar enmascaramiento o acortamiento de URL si es necesario para ofuscar el enlace
4. Desplegar página de destino con un pretexto de ingeniería social apropiado

### Fase 4: Secuestro de Sesión
1. Monitorear EvilGinx3 en busca de sesiones capturadas:
   ```
   sessions
   sessions <session-id>
   ```
2. Extraer las cookies de sesión capturadas de la sesión:
   ```
   # Session output includes:
   # - Username and password
   # - Session cookies (authentication tokens)
   # - Custom captured parameters
   ```
3. Importar las cookies de sesión en un navegador mediante una extensión editora de cookies:
   - Exportar las cookies en formato JSON
   - Usar la extensión de navegador Cookie-Editor o EditThisCookie
   - Navegar al servicio objetivo para validar el secuestro de sesión
4. Establecer acceso persistente creando contraseñas de aplicación o tokens OAuth

### Fase 5: Actividades Posteriores al Acceso
1. Enumerar el contenido del buzón, contactos y unidades compartidas
2. Identificar objetivos adicionales para phishing lateral
3. Verificar acceso a aplicaciones en la nube conectadas (SharePoint, Teams, OneDrive)
4. Documentar todas las credenciales capturadas y el acceso obtenido

## Herramientas y Recursos

| Herramienta | Propósito | Plataforma |
|-------------|-----------|------------|
| EvilGinx3 | Marco de phishing AiTM | Linux |
| GoPhish | Gestión de campañas de phishing | Multiplataforma |
| EvilGoPhish | Integración combinada de EvilGinx3 + GoPhish | Linux |
| Cookie-Editor | Importación/exportación de cookies del navegador | Extensión de navegador |
| Modlishka | Marco proxy AiTM alternativo | Linux |
| Muraena | Proxy de phishing AiTM alternativo | Linux |

## Objetivos de Phishlet

| Servicio Objetivo | Phishlet | Datos Capturados |
|-------------------|----------|------------------|
| Microsoft 365 | o365 | Cookies de sesión, credenciales |
| Google Workspace | google | Cookies de sesión, credenciales |
| Okta | okta | Tokens de sesión, credenciales |
| GitHub | github | Cookies de sesión, credenciales |
| AWS Console | aws | Tokens de sesión, credenciales |

## Indicadores de Detección

| Indicador | Método de Detección |
|-----------|---------------------|
| Dominios similares recién registrados | Monitoreo de dominios y registros de transparencia de certificados |
| Certificados SSL para dominios sospechosos | Monitoreo de registros CT (`crt.sh`, Censys) |
| Ubicaciones de inicio de sesión inusuales tras phishing | Correlación SIEM de eventos de autenticación |
| Reproducción de cookie de sesión desde una IP diferente | Alertas de políticas de acceso condicional |
| Encabezados proxy AiTM en el tráfico | Inspección de red en busca de artefactos de proxy |

## Criterios de Validación

- [ ] EvilGinx3 desplegado con certificados SSL válidos
- [ ] Phishlet configurado y habilitado para el servicio objetivo
- [ ] URL señuelo generada y accesible
- [ ] Credenciales de prueba capturadas con éxito mediante el flujo de phishing
- [ ] Cookies de sesión capturadas y validadas para omisión de MFA
- [ ] Secuestro de sesión demostrado en navegador con cookies robadas
- [ ] Acceso posterior a la autenticación al servicio objetivo confirmado
- [ ] Evidencia documentada con capturas de pantalla y registros de sesión
