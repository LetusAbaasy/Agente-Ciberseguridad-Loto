---
name: conducting-mobile-app-penetration-test
description: 'Realiza pruebas de penetración en aplicaciones móviles iOS y Android siguiendo la Guía de Prueba de Seguridad de Aplicaciones Móviles (MASTG) de OWASP para identificar vulnerabilidades en el almacenamiento de datos, comunicación de red, autenticación, criptografía y controles de seguridad específicos del sistema. El tester realiza análisis estático de binarios de aplicaciones, análisis dinámico en tiempo real y pruebas de seguridad de API para evaluar la superficie completa de ataque móvil. Se activa para solicitudes que involucren prueba de penetración de apps móviles, evaluación de seguridad iOS, testing de seguridad Android o evaluación según OWASP MASTG.

'
domain: cybersecurity
subdomain: penetration-testing
tags:
- mobile-pentest
- OWASP-MASTG
- Android-security
- iOS-security
- mobile-application-security
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- ID.RA-01
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1426
- T1409
- T1521.003
- T1633
- T1417
- T1422
---
# Realizar Prueba de Penetración en Aplicaciones Móviles

## Cuándo Usar

- Pruebas de aplicaciones móviles antes del lanzamiento para identificar vulnerabilidades de seguridad y problemas de protección de datos
- Realización de evaluaciones de cumplimiento según OWASP MASVS (Mobile Application Security Verification Standard) niveles L1 y L2
- Evaluación de la seguridad de aplicaciones móviles bancarias, de salud o gubernamentales que manejan datos sensibles
- Pruebas de aplicaciones móviles que interactúan con APIs backend para evaluar la seguridad end-to-end del ecosistema móvil
- Evaluación de la resistencia de las aplicaciones móviles a la ingeniería inversa, manipulación y modificación en tiempo real

**No usar** contra aplicaciones móviles sin autorización escrita del propietario de la aplicación, para distribuir versiones modificadas o reempacadas, o para probar apps en tiendas públicas sin una versión de prueba separada.

## Requisitos Previos

- Archivos de la aplicación objetivo IPA (iOS) y APK (Android), o acceso a descargar desde un canal de distribución privado
- Dispositivo Android raízado o emulador (Genymotion, AVD de Android Studio) con Frida, Objection y Magisk instalados
- Dispositivo iOS jailbroken o dispositivo virtual Corellium con Frida, Objection y SSL Kill Switch instalados
- Herramientas de análisis estático: jadx (descompilación Android), Hopper/Ghidra (análisis binario iOS), MobSF (escaneo automatizado)
- Burp Suite Professional configurado como proxy para interceptar tráfico de la aplicación móvil con certificado CA instalado en el dispositivo de prueba


> **Aviso Legal:** Esta habilidad es para pruebas de seguridad autorizadas y fines educativos únicamente. Su uso no autorizado contra sistemas que no posee o no tenga permiso escrito para probar es ilegal y puede violar leyes sobre fraude informático.

## Flujo de Trabajo

### Paso 1: Análisis Estático

Analizar el binario de la aplicación sin ejecutarla:

**Análisis Estático Android:**
- Descompilar el APK: `jadx -d output/ target.apk` para obtener código fuente Java/Kotlin
- Revisar `AndroidManifest.xml` por componentes exportados (activities, servicios, receptores, proveedores de contenido), permisos y bandera debuggable
- Buscar secretos hardcoded: `grep -rn "api_key\|password\|secret\|token\|aws_" output/`
- Identificar patrones inseguros de almacenamiento de datos: SharedPreferences con datos sensibles, bases de datos SQLite sin cifrado, archivos en almacenamiento externo
- Revisar vulnerabilidades WebView: `setJavaScriptEnabled(true)`, `addJavascriptInterface()` y carga de contenido no confiable
- Ejecutar escaneo automatizado MobSF: `python manage.py runserver` y subir el APK para análisis estático automatizado

**Análisis Estático iOS:**
- Extraer el IPA y localizar el binario Mach-O
- Usar `otool -L <binary>` para listar frameworks vinculados e identificar bibliotecas de terceros
- Analizar con Ghidra o Hopper por URLs hardcoded, endpoints API y credenciales incrustadas
- Revisar Info.plist por excepciones de App Transport Security (ATS) que permiten conexiones HTTP inseguras
- Revisar entidades incrustadas para capacidades excesivas

### Paso 2: Pruebas de Seguridad de Red

Interceptar y analizar todas las comunicaciones de red:

- Configurar Burp Suite como proxy en el dispositivo de prueba e instalar el certificado CA de Burp
- Ejecutar toda la funcionalidad de la aplicación mientras Burp captura tráfico API
- **Validación SSL/TLS**: Verificar que la app valide los certificados del servidor correctamente. Si la app falla al conectarse a través del proxy, puede implementar pinado de certificado.
- **Bypass de pinado de certificado**:
  - Android: Usar script Frida: `frida -U -f com.target.app -l ssl-pinning-bypass.js --no-pause`
  - iOS: Usar SSL Kill Switch o Objection: `objection -g "Target App" explore --startup-command "ios sslpinning disable"`
- **Análisis del tráfico API**: Revisar todas las llamadas API por:
  - Datos sensibles transmitidos sin cifrado
  - Tokens de autenticación en parámetros de URL (visibles en logs)
  - Exceso de datos en respuestas API más allá de lo que muestra la interfaz
  - Falta o debilidad de autenticación en endpoints API
- **WebSocket y protocolos personalizados**: Revisar canales no HTTP que pueden evitar la interceptación estándar del proxy

### Paso 3: Análisis de Almacenamiento de Datos

Probar almacenamiento local inseguro:

**Almacenamiento Android:**
- Acceder al directorio de datos de la app: `/data/data/com.target.app/`
- Revisar archivos XML de SharedPreferences por credenciales, tokens y PII almacenados
- Examinar bases de datos SQLite: `sqlite3 /data/data/com.target.app/databases/*.db ".dump"`
- Verificar datos sensibles en logs de aplicación: `logcat -d | grep -i "password\|token\|key"`
- Confirmar que los datos de la app estén excluidos de respaldos: `android:allowBackup="false"` en AndroidManifest.xml
- Revisar portapapeles por fugas de datos sensibles

**Almacenamiento iOS:**
- Examinar Keychain para credenciales almacenadas: `objection -g "Target App" explore` luego `ios keychain dump`
- Revisar archivos NSUserDefaults/plist: `find /var/mobile/Containers/Data/Application/ -name "*.plist" -exec plutil -p {} \;`
- Inspeccionar bases de datos SQLite y almacenes Core Data por datos sensibles sin cifrado
- Verificar fugas de datos a través de capturas de pantalla (iOS toma capturas durante el fondo de la app)
- Confirmar clase de protección de datos: archivos sensibles deben usar NSFileProtectionComplete

### Paso 4: Autenticación y Gestión de Sesiones

Probar controles específicos de autenticación móvil:

- **Bypass de biométrico**: Probar si la autenticación biométrica puede ser bypassada mediante hooking del callback con Frida para siempre retornar éxito
- **Almacenamiento de tokens**: Verificar que los tokens de autenticación se almacenen en Keychain (iOS) o Android Keystore, no en SharedPreferences ni archivos
- **Tiempo de sesión**: Verificar que las sesiones expiren tras un tiempo inactivo razonable y que los tokens sean invalidados por el servidor al cerrar sesión
- **Bypass de detección root/jailbreak**: Probar si la app detecta dispositivos raízados/jailbroken y si dicha detección puede ser bypassada con Frida o Magisk Hide
- **Abuso de deep links**: Probar si esquemas URL personalizados o deep links universales pueden usarse para bypassar autenticación o acceder a funcionalidad restringida

### Paso 5: Manipulación en Tiempo Real

Probar la resistencia de la aplicación a ataques en tiempo real:

- **Hooking con Frida**: Usar Frida para hookear y modificar funciones de la aplicación en tiempo real:
  - Bypass de detección root: hook del método de detección para retornar falso
  - Modificar valores de retorno de comprobaciones de autenticación
  - Interceptar funciones de cifrado para capturar datos en texto plano antes del cifrado
  - Bypass de pinado de certificado mediante hooking de verificación SSL
- **Method swizzling** (iOS): Usar Frida para reemplazar implementaciones de métodos Objective-C
- **Manipulación de intents** (Android): Enviar intents personalizados a componentes exportados: `adb shell am start -n com.target.app/.InternalActivity -e "user_id" "admin"`
- **Detección de manipulación**: Modificar el APK/IPA (añadir código, cambiar recursos), firmar nuevamente e instalar. Verificar si la app detecta manipulación.

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **OWASP MASTG** | Guía de Prueba de Seguridad de Aplicaciones Móviles; manual completo para pruebas de seguridad en aplicaciones móviles cubriendo ambas plataformas iOS y Android |
| **Pinado de Certificado** | Control de seguridad móvil que restringe qué certificados TLS puede confiar la app, previniendo ataques man-in-the-middle mediante interceptación del proxy |
| **Frida** | Herramienta de instrumentación dinámica que permite inyectar JavaScript en procesos en ejecución para hookear funciones, modificar comportamiento y bypassar controles de seguridad |
| **Detección Root/Jailbreak** | Comprobaciones a nivel de aplicación para detectar si el dispositivo ha sido modificado para otorgar acceso root, típicamente bloqueando el uso de la app en dispositivos comprometidos |
| **Android Keystore** | Almacenamiento de credenciales respaldado por hardware en Android que protege claves criptográficas y secretos contra extracción incluso en dispositivos raízados |
| **App Transport Security (ATS)** | Característica de seguridad iOS que fuerza conexiones HTTPS por defecto; excepciones ATS pueden indicar comunicación de red insegura |
| **Deep Links** | Esquemas URL que abren pantallas específicas dentro de una aplicación móvil, los cuales pueden bypassar flujos normales de navegación y autenticación si no se validan adecuadamente |

## Herramientas y Sistemas

- **Frida / Objection**: Herramientas de instrumentación dinámica para hookear funciones, bypassar controles de seguridad y manipular comportamiento de la aplicación en tiempo real
- **MobSF (Mobile Security Framework)**: Plataforma automatizada de análisis estático y dinámico para aplicaciones Android e iOS
- **jadx**: Descompilador Android que convierte bytecode APK a código fuente Java legible para revisión manual
- **Burp Suite Professional**: Proxy HTTP para interceptar y modificar tráfico API de la aplicación móvil tras bypassar pinado de certificado

## Escenarios Comunes

### Escenario: Evaluación de Seguridad de Aplicación Bancaria Móvil

**Contexto**: Un banco está lanzando una nueva app bancaria móvil para iOS y Android. La app maneja visualización de cuentas, transferencias de fondos, pagos de facturas y depósitos de cheques. Se requiere cumplimiento OWASP MASVS L2 debido a los datos financieros manejados.

**Enfoque**:
1. Análisis estático del APK Android revela endpoints API, una URL de servidor de staging hardcoded y una clave AWS en un archivo de configuración
2. El pinado de certificado se implementó pero fue bypassado con el script Frida para SSL pinning
3. Análisis del tráfico API revela que el endpoint de chequeo de saldo devuelve todos los números de cuenta asociados al usuario, no solo la cuenta solicitada
4. Análisis de almacenamiento local encuentra que la app guarda las últimas 10 transacciones en una base de datos SQLite sin cifrado
5. Bypass de autenticación biométrica: hook Frida en el callback biométrico siempre retorna éxito, otorgando acceso sin huella dactilar
6. Detección root está presente pero bypassada con módulo Magisk Hide, permitiendo que la app funcione en dispositivo raízado con acceso completo a datos

**Pitfalls**:
- Probar solo en emulador y omitir características de seguridad específicas del hardware (respaldo por hardware Android Keystore, Secure Enclave iOS)
- No probar ambas versiones iOS y Android, ya que pueden tener implementaciones diferentes y vulnerabilidades distintas
- Ignorar la seguridad de la API backend porque se consideró "probada separadamente" cuando la app móvil puede llamar a endpoints API de manera diferente al web app
- Fallar en probar el bypass del pinado de certificado, resultando en un análisis de red incompleto

## Formato de Salida

```
## Finding: Biometric Authentication Bypass via Frida Instrumentation

**ID**: MOB-003
**Severity**: High (CVSS 7.7)
**Platform**: Android and iOS
**OWASP MASVS**: MASVS-AUTH-2 (Biometric Authentication)

**Description**:
The mobile banking app's biometric authentication can be bypassed using Frida
dynamic instrumentation. The authentication callback function accepts a boolean
result from the biometric API, which can be hooked and forced to return true
without presenting a valid fingerprint or face scan.

**Proof of Concept (Android)**:
frida -U -f com.bank.mobileapp -l bypass-biometric.js --no-pause

// bypass-biometric.js
Java.perform(function() {
  var BiometricCallback = Java.use("com.bank.mobileapp.auth.BiometricCallback");
  BiometricCallback.onAuthenticationSucceeded.implementation = function(result) {
    console.log("[*] Biometric bypassed");
    this.onAuthenticationSucceeded(result);
  };
});

**Impact**:
An attacker with physical access to an unlocked device can bypass biometric
authentication and access the victim's bank accounts, initiate transfers,
and view financial data without biometric verification.

**Remediation**:
1. Implement server-side biometric verification using Android BiometricPrompt
   CryptoObject tied to a Keystore key
2. Require the biometric operation to decrypt a server-side challenge, making
   client-side bypass ineffective
3. Add runtime integrity checks to detect Frida and other instrumentation frameworks
4. Implement step-up authentication for high-risk operations (transfers > threshold)
```