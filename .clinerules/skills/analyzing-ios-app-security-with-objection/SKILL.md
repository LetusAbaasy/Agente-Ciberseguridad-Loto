---
name: analyzing-ios-app-security-with-objection
description: >-
  Ejecutar análisis de seguridad de aplicaciones iOS con Objection (Frida): inspeccionar datos del keychain y filesystem, explorar internamente la app en tiempo real, y validar/evadir protecciones client-side durante evaluaciones autorizadas de dispositivos móviles.
domain: cybersecurity
subdomain: mobile-security
tags:
- mobile-security
- ios
- objection
- frida
- owasp-mobile
- penetration-testing
atlas_techniques:
- AML.T0054
nist_ai_rmf:
- MEASURE-2.7
- MANAGE-2.4
- GOVERN-6.2
- MAP-5.1
nist_csf:
- PR.PS-01
- PR.AA-05
- ID.RA-01
- DE.CM-09
mitre_attack:
- T1635
- T1414
- T1417.001
- T1409
---
# Análisis de seguridad de aplicaciones iOS con Objection

## Cuándo usarlo

Usa esta skill cuando:
- Realizar evaluación de seguridad en tiempo real de aplicaciones iOS durante pruebas de penetración autorizadas
- Inspeccionar el keychain, filesystem y memoria de iOS para exposición de datos sensibles
- Bypassar controles de seguridad client-side (SSL pinning, detección de jailbreak) durante pruebas de seguridad
- Evaluar el comportamiento de la aplicación iOS en tiempo real sin acceso al código fuente

**No uses** esta skill en dispositivos productivos sin autorización explícita — Objection modifica el comportamiento en tiempo real de la app y puede activar supervisión de seguridad.

## Requisitos previos

- Python 3.10+ con pip
- Objection instalado: `pip install objection`
- Frida instalado: `pip install frida-tools`
- Dispositivo iOS objetivo (jailbroken con servidor Frida, o no jailbroken con IPA reempacado)
- Para dispositivos no jailbroken: `objection patchipa` para inyectar un gadget de Frida en el IPA
- macOS recomendado para pruebas de iOS (Xcode, ideviceinstaller)
- Conexión USB al dispositivo objetivo o servidor Frida en red

## Flujo de trabajo

### Paso 1: Preparar el entorno de prueba

**Para dispositivos jailbroken:**
```bash
# Install Frida server on device via Cydia/Sileo
# SSH to device and start Frida server
ssh root@<device_ip> "/usr/sbin/frida-server -D"

# Verify Frida connectivity
frida-ps -U  # List processes on USB-connected device
```

**Para dispositivos no jailbroken (pruebas autorizadas):**
```bash
# Patch IPA with Frida gadget
objection patchipa --source target.ipa --codesign-signature "Apple Development: test@example.com"

# Install patched IPA
ideviceinstaller -i target-patched.ipa
```

### Paso 2: Conectar Objection a la aplicación objetivo

```bash
# Attach to running app by bundle ID
objection --gadget "com.target.app" explore

# Or spawn the app fresh
objection --gadget "com.target.app" explore --startup-command "ios hooking list classes"
```

Una vez conectado, Objection proporciona un REPL interactivo para exploración en tiempo real.

### Paso 3: Evaluar seguridad de almacenamiento de datos (MASVS-STORAGE)

```bash
# Dump iOS Keychain items accessible to the app
ios keychain dump

# List files in app sandbox
ios plist cat Info.plist
env  # Show app environment paths

# Inspect NSUserDefaults for sensitive data
ios nsuserdefaults get

# List SQLite databases
sqlite connect app_data.db
sqlite execute query "SELECT * FROM credentials"

# Check for sensitive data in pasteboard
ios pasteboard monitor
```

### Paso 4: Evaluar seguridad de red (MASVS-NETWORK)

```bash
# Disable SSL/TLS certificate pinning
ios sslpinning disable

# Verify pinning is bypassed by observing traffic in Burp Suite proxy
# Monitor network-related class method calls
ios hooking watch class NSURLSession
ios hooking watch class NSURLConnection
```

### Paso 5: Inspeccionar autenticación y autorización (MASVS-AUTH)

```bash
# List all Objective-C classes
ios hooking list classes

# Search for authentication-related classes
ios hooking search classes Auth
ios hooking search classes Login
ios hooking search classes Token

# Hook authentication methods to observe parameters
ios hooking watch method "+[AuthManager validateToken:]" --dump-args --dump-return

# Monitor biometric authentication calls
ios hooking watch class LAContext
```

### Paso 6: Evaluar protecciones binarias (MASVS-RESILIENCE)

```bash
# Check jailbreak detection implementation
ios jailbreak disable

# Simulate jailbreak detection bypass
ios jailbreak simulate

# List loaded frameworks and libraries
memory list modules

# Search memory for sensitive strings
memory search "password" --string
memory search "api_key" --string
memory search "Bearer" --string

# Dump specific memory regions
memory dump all dump_output/
```

### Paso 7: Revisar interacción con la plataforma (MASVS-PLATFORM)

```bash
# List URL schemes registered by the app
ios info binary
ios bundles list_frameworks

# Hook URL scheme handlers
ios hooking watch method "-[AppDelegate application:openURL:options:]" --dump-args

# Monitor clipboard access
ios pasteboard monitor

# Check for custom keyboard restrictions
ios hooking search classes UITextField
```

## Conceptos clave

| Término | Definición |
|---------|-----------|
| **Objection** | Herramienta de exploración móvil en tiempo real construida sobre Frida, que proporciona scripts pre-construidos para tareas comunes de pruebas de seguridad |
| **Frida Gadget** | Biblioteca compartida inyectada en el proceso de la app para habilitar instrumentación de Frida sin jailbreak |
| **Keychain** | Sistema seguro de almacenamiento de credenciales de iOS; Objection puede volcar elementos accesibles al grupo de acceso de la app objetivo |
| **Evadir SSL Pinning** | Modificación en tiempo real de lógica de validación de certificados para permitir interceptar tráfico HTTPS mediante proxy |
| **Hooking de métodos** | Interceptar llamadas a métodos Objective-C/Swift en tiempo real para observar argumentos, valores devueltos y modificar comportamiento |

## Herramientas & sistemas

- **Objection**: Toolkit de exploración móvil en tiempo real basado en Frida con comandos pre-construidos
- **Frida**: Marco de instrumentación dinámica que permite inyección de JavaScript en procesos nativos de la app
- **Frida-tools**: Utilidades CLI para Frida, incluido frida-ps, frida-trace y frida-discover
- **ideviceinstaller**: Herramienta cross-platform para instalar/ gestionar apps iOS mediante USB
- **Conjunto Burp**: Proxy HTTP para interceptar tráfico después de evadir SSL pinning

## Errores comunes

- **La app se crashea al conectarse**: Algunas apps implementan detección de Frida. Usa `--startup-command` para hookear y verificar temprano en el ciclo de vida de la app.
- **Alcance de acceso al keychain**: Objection solo puede volcar elementos del keychain que estén dentro del grupo de acceso de la app. Los elementos del sistema keychain requieren herramientas a nivel jailbreak.
- **Mangling de nombres Swift**: Los nombres de métodos en Swift están mangleados en tiempo de ejecución. Usa `ios hooking list classes` con grep para encontrar nombres desmangleados.
- **Cambios no persistentes**: Todas las modificaciones de Objection son solo en tiempo real y se reinician al reiniciar la app. Documenta hallazgos inmediatamente.