---
name: realizacion-evaluacion-seguridad-aplicacion-ios
description: 'Realiza evaluaciones integrales de seguridad de aplicaciones iOS usando
  Frida para instrumentación dinámica, Objection para exploración en tiempo de ejecución,
  omisión de SSL pinning para interceptación de tráfico, extracción del keychain para
  análisis de credenciales y análisis estático de IPA para revisión a nivel binario.
  Úsalo al realizar pruebas de penetración autorizadas en iOS, evaluar la postura de
  seguridad de aplicaciones móviles frente a OWASP MASTG o evaluar los controles de
  protección de datos y seguridad de transporte de aplicaciones iOS. Se activa para
  solicitudes relacionadas con pentesting de aplicaciones iOS, instrumentación iOS
  basada en Frida, omisión de SSL pinning en apps móviles o ingeniería inversa de IPA.

  '
domain: cybersecurity
subdomain: mobile-security
tags:
- seguridad-movil
- ios
- frida
- objection
- ssl-pinning
- keychain
- analisis-ipa
- owasp-mastg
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
- T1003
---
# Realización de Evaluación de Seguridad de Aplicaciones iOS

## Descargo de Responsabilidad

Esta habilidad está destinada únicamente a pruebas de seguridad autorizadas, ejercicios de pruebas de penetración, competencias CTF y fines educativos. El acceso no autorizado a aplicaciones o dispositivos es ilegal. Obtén siempre autorización por escrito antes de realizar cualquier evaluación de seguridad. El uso indebido de estas técnicas puede infringir las leyes sobre fraude y abuso informático en tu jurisdicción.

## Cuándo Usar

Usa esta habilidad cuando:
- Realices pruebas de penetración autorizadas de aplicaciones iOS según los criterios de OWASP MASVS/MASTG
- Realices análisis dinámico de aplicaciones iOS utilizando instrumentación Frida y exploración en tiempo de ejecución con Objection
- Omitas la fijación de certificados SSL/TLS (SSL pinning) para interceptar y analizar el tráfico de red de la aplicación a través de un proxy
- Extraigas y audites el contenido del Keychain de iOS en busca de prácticas inseguras de almacenamiento de credenciales
- Realices análisis estático de paquetes IPA para identificar secretos codificados, derechos (`entitlements`) y protecciones binarias
- Evalúes los controles de detección de jailbreak y antimanipulación en aplicaciones iOS

**No usar** contra aplicaciones sin autorización explícita por escrito. No usar en dispositivos de producción que contengan datos reales de usuarios a menos que el alcance del encargo lo permita.

## Requisitos Previos

- Python 3.10+ con pip
- Conjunto de herramientas Frida: `pip install frida-tools frida`
- Objection: `pip install objection`
- Dispositivo iOS objetivo (con jailbreak y `frida-server`, o sin jailbreak con IPA parcheado)
- macOS con herramientas de línea de comandos de Xcode (recomendado para firma de código e `ideviceinstaller`)
- Burp Suite o mitmproxy para interceptación de tráfico tras omitir SSL pinning
- Para dispositivos con jailbreak: acceso SSH y `frida-server` en ejecución en el dispositivo
- Para dispositivos sin jailbreak: certificado de desarrollador de Apple para volver a firmar el IPA

## Flujo de Trabajo

### Paso 1: Análisis Estático de IPA

Extrae y analiza el binario IPA antes de las pruebas en tiempo de ejecución:

```bash
# Unzip IPA for static analysis
unzip target.ipa -d target_app/

# Check binary architectures and protections
otool -hv target_app/Payload/*.app/AppExecutable
otool -l target_app/Payload/*.app/AppExecutable | grep -A4 LC_ENCRYPTION

# Extract Info.plist for entitlements and URL schemes
plutil -p target_app/Payload/*.app/Info.plist

# Search for hardcoded secrets in binary strings
strings target_app/Payload/*.app/AppExecutable | grep -iE "api[_-]?key|secret|password|token|firebase"

# Check embedded provisioning profile
security cms -D -i target_app/Payload/*.app/embedded.mobileprovision

# Identify linked frameworks
otool -L target_app/Payload/*.app/AppExecutable
```

### Paso 2: Configuración del Entorno y Conexión con Frida

```bash
# For jailbroken device: verify Frida server is running
frida-ps -U

# Spawn target app with Frida
frida -U -f com.target.app --no-pause

# For non-jailbroken device: patch IPA with Frida Gadget
objection patchipa --source target.ipa --codesign-signature "Apple Development: tester@example.com"

# Install patched IPA
ideviceinstaller -i target-patched.ipa

# Attach Objection to running app
objection --gadget "com.target.app" explore
```

### Paso 3: Omisión de SSL Pinning

Omite la fijación de certificados para habilitar la interceptación de tráfico:

```bash
# Using Objection's built-in bypass
objection --gadget "com.target.app" explore --startup-command "ios sslpinning disable"

# Using Frida script for more comprehensive bypass
frida -U -f com.target.app -l ssl_pinning_bypass.js --no-pause

# Verify bypass by configuring device proxy to Burp Suite
# Device Settings -> Wi-Fi -> HTTP Proxy -> Manual -> <burp_ip>:8080
# Install Burp CA certificate on device via http://<burp_ip>:8080/cert
```

El script de omisión de SSL pinning de Frida se engancha a los delegados de evaluación de confianza de `NSURLSession`, `NSURLConnection` y `AFNetworking`/`Alamofire` para anular la validación del certificado a nivel del apretón de manos TLS.

### Paso 4: Extracción del Keychain y Análisis de Credenciales

```bash
# Dump all accessible keychain items via Objection
ios keychain dump

# Dump keychain with raw data output
ios keychain dump --json

# Check keychain item accessibility attributes
# Items with kSecAttrAccessibleAlways or kSecAttrAccessibleAfterFirstUnlock
# are accessible without device unlock - this is a finding

# Search for specific credential types
ios keychain dump | grep -i "password\|token\|secret\|oauth"

# Inspect NSUserDefaults for sensitive data leaks
ios nsuserdefaults get

# Check for sensitive data in app cookies
ios cookies get
```

### Paso 5: Enganche de Métodos y Análisis en Tiempo de Ejecución

```bash
# List all loaded classes
ios hooking list classes

# Search for security-relevant classes
ios hooking search classes Auth
ios hooking search classes Crypto
ios hooking search classes Biometric
ios hooking search classes Jailbreak

# Hook authentication methods to observe parameters and return values
ios hooking watch method "+[AuthManager validateCredentials:password:]" --dump-args --dump-return

# Monitor biometric authentication (LocalAuthentication framework)
ios hooking watch class LAContext

# Bypass jailbreak detection
ios jailbreak disable

# Search memory for sensitive strings
memory search "Bearer " --string
memory search "password" --string

# Dump loaded modules for third-party library identification
memory list modules
```

### Paso 6: Evaluación del Almacenamiento de Datos

```bash
# List files in app sandbox
env

# Check for SQLite databases with sensitive data
sqlite connect Documents/app.db
sqlite execute query "SELECT name FROM sqlite_master WHERE type='table'"

# Inspect plist files for cached credentials
ios plist cat Library/Preferences/com.target.app.plist

# Check for sensitive data in app caches
find Library/Caches/ -type f

# Monitor pasteboard for credential leakage
ios pasteboard monitor

# Check binary cookies
ios cookies get
```

### Paso 7: Evaluación de Seguridad de Red y Transporte

Tras omitir SSL pinning, analiza el tráfico interceptado:

```bash
# Verify App Transport Security (ATS) configuration in Info.plist
# Check for NSAllowsArbitraryLoads = true (disables ATS)
ios plist cat Info.plist | grep -A5 NSAppTransportSecurity

# Hook URL session delegates to monitor all network calls
ios hooking watch class NSURLSession
ios hooking watch class NSURLSessionConfiguration

# Check for certificate transparency validation
ios hooking search classes CT
ios hooking search classes Certificate
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Frida** | Conjunto de herramientas de instrumentación dinámica que inyecta un motor JavaScript en procesos objetivo, permitiendo enganche, rastreo y modificación en tiempo de ejecución del comportamiento de apps iOS |
| **Objection** | Conjunto de herramientas de exploración móvil en tiempo de ejecución basado en Frida que proporciona comandos preconstruidos para pruebas de seguridad comunes como volcado de keychain, omisión de SSL pinning y enganche de métodos |
| **SSL Pinning** | Validación de certificados del lado del cliente que restringe qué certificados TLS confía la aplicación, evitando la interceptación de tráfico basada en proxy; se omite enganchando las funciones de evaluación de confianza |
| **Keychain** | API de almacenamiento seguro de iOS para credenciales y tokens; los elementos tienen atributos de accesibilidad que controlan cuándo se pueden leer (p. ej., solo cuando el dispositivo está desbloqueado) |
| **IPA** | iOS App Store Package; un archivo ZIP que contiene el binario de la aplicación, frameworks, recursos y perfil de aprovisionamiento que puede extraerse para análisis estático |
| **OWASP MASTG** | Mobile Application Security Testing Guide; metodología integral para pruebas de seguridad en iOS y Android organizada por categorías de verificación MASVS |
| **Frida Gadget** | Biblioteca compartida (`.dylib`) inyectada en el IPA para pruebas sin jailbreak; permite instrumentación con Frida sin requerir un dispositivo con jailbreak |
| **Method Swizzling** | Técnica en tiempo de ejecución de Objective-C que intercambia implementaciones de métodos; utilizada por Frida para interceptar y modificar el comportamiento de los métodos |

## Herramientas y Sistemas

- **Frida**: Marco de instrumentación dinámica para inyectar JavaScript en procesos nativos de aplicaciones en tiempo de ejecución
- **Objection**: Conjunto de herramientas de seguridad móvil de alto nivel impulsado por Frida con comandos de exploración preconstruidos
- **frida-tools**: Utilidades CLI incluyendo `frida-ps` (listado de procesos), `frida-trace` (rastreo de métodos) y `frida-discover` (descubrimiento de API)
- **Burp Suite**: Proxy de interceptación HTTP/HTTPS utilizado para analizar el tráfico de la aplicación tras omitir SSL pinning
- **ideviceinstaller**: Herramienta CLI multiplataforma para instalar y administrar aplicaciones iOS por USB
- **otool / rabin2**: Herramientas de análisis binario para inspeccionar encabezados Mach-O, bibliotecas vinculadas e información de cifrado
- **Cycript / Frida REPL**: Consolas interactivas para explorar el tiempo de ejecución de Objective-C y modificar objetos en memoria

## Errores Comunes

- **La detección de Frida bloquea la aplicación**: Algunas aplicaciones implementan detección de Frida buscando nombres de proceso `frida-server`, puertos RPC de Frida o firmas del gadget. Usa `--startup-command` para enganchar las comprobaciones de detección antes de que se ejecuten o renombra el binario `frida-server`.
- **Limitación de alcance del Keychain**: Objection solo puede acceder a elementos del keychain dentro del grupo de acceso del keychain de la aplicación. Los elementos de todo el sistema requieren herramientas a nivel de jailbreak como `keychain-dumper`.
- **Ofuscación de nombres en Swift**: Los nombres de métodos Swift se deforman (*mangling*) en el tiempo de ejecución de Objective-C. Usa `ios hooking list classes` y `grep` para nombres desofuscados, o usa `frida-trace` con patrones comodín.
- **Aplicación de App Transport Security**: ATS puede bloquear tus conexiones proxy incluso después de omitir SSL pinning. Verifica que la configuración de ATS en `Info.plist` permita la cadena de certificados de tu proxy.
- **Invalidación de la firma de código**: Parchear un IPA con Frida Gadget invalida la firma de código original. Necesitarás un certificado válido de Apple Developer para volver a firmar el IPA parcheado.
- **Modificaciones no persistentes**: Todos los ganchos de Frida/Objection son solo en tiempo de ejecución y se restablecen cuando la aplicación se reinicia. Documenta los hallazgos y captura evidencia de inmediato.

## Formato de Salida

```
## Finding: Insecure Keychain Storage with kSecAttrAccessibleAlways

**ID**: IOS-001
**Severity**: High (CVSS 7.5)
**OWASP MASTG**: MASTG-TEST-0055 (Testing Data Storage)
**MASVS Category**: MASVS-STORAGE

**Description**:
The application stores OAuth refresh tokens in the iOS Keychain with
the accessibility attribute kSecAttrAccessibleAlways, making them
readable even when the device is locked or after a reboot without
user authentication.

**Proof of Concept**:
1. Attach Objection to com.target.app: objection --gadget com.target.app explore
2. Execute: ios keychain dump
3. Observe refresh_token item with Accessible: kSecAttrAccessibleAlways
4. Token value is accessible without device unlock

**Impact**:
An attacker with physical access to a locked device or forensic
image can extract OAuth refresh tokens and gain persistent access
to the user's account without knowing device passcode.

**Remediation**:
Store sensitive credentials with kSecAttrAccessibleWhenUnlockedThisDeviceOnly
and enable biometric protection via kSecAccessControlBiometryCurrentSet.
```
