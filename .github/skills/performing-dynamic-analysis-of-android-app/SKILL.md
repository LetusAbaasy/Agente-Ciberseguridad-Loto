---
name: performing-dynamic-analysis-of-android-app
description: 'Realiza análisis dinámico en tiempo de ejecución de aplicaciones Android mediante Frida,
  Objection y Android Debug Bridge para observar el comportamiento de la aplicación durante la ejecución,
  interceptar llamadas a funciones, modificar valores en tiempo de ejecución e identificar vulnerabilidades
  que el análisis estático no detecta. Util?celo al probar aplicaciones Android en busca de fallos de seguridad
  en tiempo de ejecución, interceptar métodos sensibles, omitir protecciones del lado del cliente o analizar
  aplicaciones ofuscadas. Se activa para solicitudes relacionadas con análisis dinámico de Android, interceptación
  en tiempo de ejecución, instrumentación de Frida para Android o análisis del comportamiento de aplicaciones en vivo.

  '
domain: cybersecurity
subdomain: mobile-security
tags:
- mobile-security
- android
- frida
- dynamic-analysis
- owasp-mobile
- penetration-testing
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
- T1027
---
# Realizar análisis dinámico de una aplicación Android

## Cuándo utilizarlo

Utilice esta habilidad cuando:
- Los resultados del análisis estático necesiten validación en tiempo de ejecución en un dispositivo Android real
- La aplicación objetivo utilice ofuscaci?n (DexGuard, empaquetadores personalizados) que impida un análisis estático eficaz
- Las pruebas requieran observar llamadas API reales, datos descifrados o valores generados en tiempo de ejecución
- Se eval?en implementaciones de detección de root, detección de manipulaci?n o antidepuraci?n

**No utilice** esta habilidad en entornos de producción sin autorización: la instrumentación dinámica puede alterar el comportamiento de la aplicación y activar alertas de seguridad.

## Requisitos previos

- Dispositivo Android con root o emulador (Genymotion, Android Studio AVD con sistema modificable)
- Frida server instalado en el dispositivo y compatible con la arquitectura (arm64, x86_64)
- Python 3.10+ con los paquetes `frida-tools` y `objection`
- ADB configurado y dispositivo conectado
- APK objetivo instalado en el dispositivo

## Flujo de trabajo

### Paso 1: Configurar Frida Server en un dispositivo Android

```bash
# Check device architecture
adb shell getprop ro.product.cpu.abi
# Output: arm64-v8a

# Download matching Frida server from GitHub releases
# https://github.com/frida/frida/releases
# Push to device
adb push frida-server-16.x.x-android-arm64 /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell /data/local/tmp/frida-server &

# Verify Frida connection
frida-ps -U
```

### Paso 2: Enumerar la superficie de ataque de la aplicación

```bash
# List all packages
frida-ps -U -a

# Attach Objection for high-level exploration
objection --gadget com.target.app explore

# List activities, services, receivers
android hooking list activities
android hooking list services
android hooking list receivers

# List loaded classes
android hooking list classes
android hooking search classes com.target.app
```

### Paso 3: Interceptar métodos sensibles

```bash
# Hook all methods of a class
android hooking watch class com.target.app.auth.LoginManager

# Hook specific method with argument dumping
android hooking watch class_method com.target.app.auth.LoginManager.authenticate --dump-args --dump-return

# Hook crypto operations
android hooking watch class javax.crypto.Cipher --dump-args
android hooking watch class java.security.MessageDigest --dump-args

# Hook network calls
android hooking watch class okhttp3.OkHttpClient --dump-args
android hooking watch class java.net.URL --dump-args
```

### Paso 4: Escribir scripts personalizados de Frida para un análisis profundo

```javascript
// hook_crypto.js - Intercept encryption/decryption operations
Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");

    Cipher.doFinal.overload("[B").implementation = function(input) {
        var mode = this.getAlgorithm();
        console.log("[Cipher] Algorithm: " + mode);
        console.log("[Cipher] Input: " + bytesToHex(input));

        var result = this.doFinal(input);
        console.log("[Cipher] Output: " + bytesToHex(result));
        return result;
    };

    function bytesToHex(bytes) {
        var hex = [];
        for (var i = 0; i < bytes.length; i++) {
            hex.push(("0" + (bytes[i] & 0xFF).toString(16)).slice(-2));
        }
        return hex.join("");
    }
});
```

```bash
# Execute custom Frida script
frida -U -f com.target.app -l hook_crypto.js --no-pause
```

### Paso 5: Omitir la detección de root

```javascript
// root_bypass.js - Common root detection bypass
Java.perform(function() {
    // Bypass RootBeer library
    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
    RootBeer.isRooted.implementation = function() {
        console.log("[RootBeer] isRooted() bypassed");
        return false;
    };

    // Bypass generic file-based root checks
    var File = Java.use("java.io.File");
    var originalExists = File.exists;
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        var rootPaths = ["/system/app/Superuser.apk", "/system/xbin/su",
                         "/sbin/su", "/system/bin/su", "/data/local/bin/su"];
        if (rootPaths.indexOf(path) >= 0) {
            console.log("[Root] Blocked check for: " + path);
            return false;
        }
        return originalExists.call(this);
    };

    // Bypass SafetyNet/Play Integrity
    try {
        var SafetyNet = Java.use("com.google.android.gms.safetynet.SafetyNetApi");
        console.log("[SafetyNet] Class found - may need additional bypass");
    } catch(e) {}
});
```

### Paso 6: Analizar la comunicación de red en tiempo de ejecución

```javascript
// network_monitor.js - Monitor all HTTP requests
Java.perform(function() {
    // Hook OkHttp3
    try {
        var OkHttpClient = Java.use("okhttp3.OkHttpClient");
        var Interceptor = Java.use("okhttp3.Interceptor");
        var Chain = Java.use("okhttp3.Interceptor$Chain");

        console.log("[OkHttp] Monitoring network requests...");

        var Request = Java.use("okhttp3.Request");
        Request.url.implementation = function() {
            var url = this.url();
            console.log("[OkHttp] URL: " + url.toString());
            return url;
        };
    } catch(e) {
        console.log("[OkHttp] Not found, trying HttpURLConnection");
    }

    // Hook HttpURLConnection
    var URL = Java.use("java.net.URL");
    URL.openConnection.overload().implementation = function() {
        console.log("[URL] Opening: " + this.toString());
        return this.openConnection();
    };
});
```

### Paso 7: Extraer datos descifrados y secretos

```bash
# Using Objection for quick extraction
objection --gadget com.target.app explore

# Dump Android Keystore entries
android keystore list
android keystore dump

# Search heap for sensitive objects
android heap search instances com.target.app.model.User
android heap evaluate <handle> "JSON.stringify(clazz)"

# Memory string search
memory search "password" --string
memory search "api_key" --string
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Instrumentación dinámica** | Modificar el comportamiento de la aplicación en tiempo de ejecución mediante la inyección de código en el proceso en ejecución |
| **Interceptación de métodos** | Reemplazar o envolver implementaciones de funciones para interceptar argumentos y valores devueltos |
| **Frida Server** | Demonio que se ejecuta en el dispositivo objetivo y recibe comandos de instrumentación del host |
| **Entorno de ejecución Dalvik/ART** | Entornos de ejecución de Android; Frida intercepta métodos Java/Kotlin en el nivel de ART |
| **Inspecci?n del heap** | Examinar objetos activos en el heap de memoria de la aplicación para extraer datos en tiempo de ejecución |

## Herramientas y sistemas

- **Frida**: Kit de herramientas de instrumentación dinámica para inyectar JavaScript en procesos nativos de Android
- **Objection**: Contenedor de Frida de alto nivel con comandos predefinidos para pruebas de seguridad de Android e iOS
- **frida-trace**: Utilidad de trazado automatizado de métodos para un reconocimiento rápido del comportamiento de la aplicación
- **Drozer**: Marco de evaluación de seguridad de Android para probar IPC y componentes exportados
- **Android Studio Profiler**: Supervisión en tiempo de ejecución de la actividad de CPU, memoria y red

## Errores frecuentes

- **Incompatibilidad de versiones de Frida**: Frida server en el dispositivo debe coincidir con la versión de frida-tools del host. Las incompatibilidades de versión provocan fallos de conexi?n.
- **Detección de Frida**: Algunas aplicaciones detectan Frida comprobando el proceso de Frida server, buscando firmas de Frida en la memoria o supervisando `/proc/self/maps`. Utilice la inyección de Frida Gadget o compilaciones personalizadas del servidor.
- **Nombres de clases ofuscados**: Cuando se aplica ProGuard/R8, los nombres de clases y métodos se acortan (por ejemplo, `a.b.c.d()`). Utilice `android hooking search classes` para descubrir los nombres reales en tiempo de ejecución.
- **Aplicaciones multidex**: Las aplicaciones grandes divididas entre varios archivos DEX pueden no tener todas las clases cargadas al inicio. Intercepte los cargadores de clases o utilice `Java.enumerateLoadedClasses()` después de que la aplicación se haya inicializado por completo.
