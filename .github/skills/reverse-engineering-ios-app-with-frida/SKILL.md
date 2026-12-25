---
name: ingenieria-inversa-app-ios-con-frida
description: 'Realiza ingeniería inversa de aplicaciones iOS utilizando instrumentación
  dinámica con Frida para comprender la lógica interna, extraer claves de cifrado, omitir
  controles de seguridad y descubrir funcionalidad oculta sin acceso al código fuente.
  Úsese al realizar pruebas de penetración autorizadas en iOS, analizar protocolos
  propietarios, comprender lógica ofuscada o extraer secretos en tiempo de ejecución de
  binarios iOS. Se activa para solicitudes relacionadas con ingeniería inversa en iOS,
  hooking de Frida en iOS, rastreo de métodos Objective-C/Swift o análisis de binarios iOS.

  '
domain: cybersecurity
subdomain: mobile-security
tags:
- seguridad-movil
- ios
- frida
- ingenieria-inversa
- owasp-mobile
- pruebas-penetracion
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
- T1573
---
# Ingeniería inversa de aplicaciones iOS con Frida

## Cuándo usar

Use esta habilidad cuando:
- Analice el funcionamiento interno de aplicaciones iOS durante evaluaciones de seguridad autorizadas sin código fuente
- Extraiga claves de cifrado, secretos de API o detalles de protocolos propietarios de aplicaciones iOS en ejecución
- Comprenda lógica ofuscada en Swift/Objective-C mediante el rastreo de métodos en tiempo de ejecución
- Omita mecanismos complejos de seguridad (detección de jailbreak, antimanipulación, antidepuración)

**No usar** esta habilidad para ingeniería inversa no autorizada que viole los términos de servicio o la legislación de propiedad intelectual.

## Prerrequisitos

- Dispositivo iOS con jailbreak y Frida server instalado mediante Cydia/Sileo, o dispositivo sin jailbreak con un IPA inyectado con Frida Gadget
- Python 3.10+ con `frida-tools` (`pip install frida-tools`)
- Conexión USB al dispositivo iOS
- `class-dump` o `dsdump` para extracción de cabeceras Objective-C
- Hopper Disassembler o Ghidra para análisis binario estático (complementario)
- Conocimiento del entorno de ejecución de Objective-C y de la codificación de nombres (*name mangling*) de Swift

## Flujo de trabajo

### Paso 1: Extraer y analizar el binario

```bash
# On jailbroken device, find app binary
ssh root@<device_ip>
find /var/containers/Bundle/Application/ -name "TargetApp" -type f

# Pull decrypted binary (apps from App Store are encrypted with FairPlay)
# Use frida-ios-dump or Clutch for decryption
pip install frida-ios-dump
dump.py com.target.app

# Extract Objective-C class headers
class-dump -H decrypted_binary -o headers/
ls headers/  # Lists all class header files
```

### Paso 2: Enumerar clases y métodos en tiempo de ejecución

```javascript
// enumerate_classes.js - List all loaded classes
Java.perform(function() {});  // N/A for iOS

// iOS uses ObjC runtime
if (ObjC.available) {
    var classes = ObjC.classes;
    for (var className in classes) {
        if (className.indexOf("Target") !== -1 ||
            className.indexOf("Auth") !== -1 ||
            className.indexOf("Crypto") !== -1) {
            console.log("[Class] " + className);

            // List methods
            var methods = classes[className].$ownMethods;
            for (var i = 0; i < methods.length; i++) {
                console.log("  [Method] " + methods[i]);
            }
        }
    }
}
```

```bash
frida -U -n TargetApp -l enumerate_classes.js
```

### Paso 3: Rastrear llamadas a métodos con frida-trace

```bash
# Trace all methods of a class
frida-trace -U -n TargetApp -m "*[TargetAuth *]"

# Trace specific patterns
frida-trace -U -n TargetApp -m "*[*Crypto* *]"
frida-trace -U -n TargetApp -m "*[*KeyChain* *]"
frida-trace -U -n TargetApp -m "*[*Token* *]"

# Trace Swift methods (mangled names)
frida-trace -U -n TargetApp -m "*[*$s*Auth*]"
```

### Paso 4: Interceptar (hook) y modificar el comportamiento de métodos

```javascript
// hook_auth.js - Intercept authentication logic
if (ObjC.available) {
    // Hook Objective-C method
    var AuthManager = ObjC.classes.AuthManager;
    if (AuthManager) {
        Interceptor.attach(AuthManager["- validateToken:"].implementation, {
            onEnter: function(args) {
                // args[0] = self, args[1] = selector, args[2+] = method args
                var token = new ObjC.Object(args[2]);
                console.log("[Auth] validateToken called with: " + token.toString());
            },
            onLeave: function(retval) {
                console.log("[Auth] validateToken returned: " + retval);
                // Optionally modify return value
                // retval.replace(ptr(1));  // Force return true
            }
        });
    }

    // Hook CommonCrypto for encryption analysis
    var CCCrypt = Module.findExportByName("libcommonCrypto.dylib", "CCCrypt");
    if (CCCrypt) {
        Interceptor.attach(CCCrypt, {
            onEnter: function(args) {
                this.operation = args[0].toInt32();  // 0=encrypt, 1=decrypt
                this.algorithm = args[1].toInt32();  // 0=AES128, 1=DES, 2=3DES
                this.keyLength = args[4].toInt32();
                this.key = Memory.readByteArray(args[3], this.keyLength);
                console.log("[CCCrypt] Op:" + (this.operation === 0 ? "Encrypt" : "Decrypt"));
                console.log("[CCCrypt] Key: " + hexify(this.key));
            },
            onLeave: function(retval) {
                console.log("[CCCrypt] Status: " + retval);
            }
        });
    }
}

function hexify(buffer) {
    var bytes = new Uint8Array(buffer);
    var hex = [];
    for (var i = 0; i < bytes.length; i++) {
        hex.push(("0" + bytes[i].toString(16)).slice(-2));
    }
    return hex.join("");
}
```

### Paso 5: Analizar código Swift

```javascript
// swift_analysis.js - Hook Swift methods
// Swift methods use name mangling: $s<module><class><method>
// Use frida-trace to discover actual mangled names first

if (ObjC.available) {
    // Swift classes that inherit from NSObject are accessible via ObjC runtime
    var swiftClasses = Object.keys(ObjC.classes).filter(function(name) {
        return name.indexOf("_TtC") === 0 || name.indexOf("TargetApp.") !== -1;
    });

    swiftClasses.forEach(function(className) {
        console.log("[Swift] " + className);
        var methods = ObjC.classes[className].$ownMethods;
        methods.forEach(function(method) {
            console.log("  " + method);
        });
    });
}

// For pure Swift (non-ObjC-bridged), use Module.enumerateExports
Module.enumerateExports("TargetApp", {
    onMatch: function(exp) {
        if (exp.name.indexOf("Auth") !== -1 || exp.name.indexOf("Crypto") !== -1) {
            console.log("[Export] " + exp.name + " @ " + exp.address);
        }
    },
    onComplete: function() {}
});
```

### Paso 6: Extraer secretos y datos propietarios

```javascript
// extract_secrets.js
if (ObjC.available) {
    // Hook NSUserDefaults
    var NSUserDefaults = ObjC.classes.NSUserDefaults;
    Interceptor.attach(NSUserDefaults["- objectForKey:"].implementation, {
        onEnter: function(args) {
            this.key = new ObjC.Object(args[2]).toString();
        },
        onLeave: function(retval) {
            if (retval.isNull()) return;
            var value = new ObjC.Object(retval);
            console.log("[NSUserDefaults] " + this.key + " = " + value.toString());
        }
    });

    // Hook Keychain access
    var SecItemCopyMatching = Module.findExportByName("Security", "SecItemCopyMatching");
    Interceptor.attach(SecItemCopyMatching, {
        onEnter: function(args) {
            var query = new ObjC.Object(args[0]);
            console.log("[Keychain] Query: " + query.toString());
        },
        onLeave: function(retval) {
            console.log("[Keychain] Result: " + retval);
        }
    });
}
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Runtime de Objective-C** | Entorno dinámico que habilita el despacho de métodos, la introspección de clases y el *method swizzling* en tiempo de ejecución |
| **Codificación de nombres en Swift (Name Mangling)** | Codificación aplicada por el compilador a las firmas de funciones de Swift para convertirlas en nombres de símbolo compatibles con el enlazador |
| **DRM FairPlay** | Cifrado de Apple aplicado a los binarios de la App Store; debe descifrarse antes del análisis estático |
| **class-dump** | Herramienta que extrae declaraciones de clases Objective-C de binarios Mach-O para análisis a nivel de cabeceras |
| **CommonCrypto** | Biblioteca criptográfica en C de Apple; objetivo principal para la extracción de claves de cifrado mediante hooks de Frida |

## Herramientas y sistemas

- **Frida**: Framework de instrumentación dinámica para *hooking* en tiempo de ejecución e interceptación de métodos en iOS
- **frida-trace**: Utilidad de rastreo automatizado que genera manejadores (*stubs*) para los métodos coincidentes
- **frida-ios-dump**: Herramienta para descifrar aplicaciones iOS protegidas con FairPlay mediante volcado de memoria
- **class-dump / dsdump**: Extracción de cabeceras Objective-C de binarios Mach-O
- **Ghidra**: Framework de ingeniería inversa de la NSA para análisis estático ARM64 de aplicaciones iOS

## Errores comunes

- **Cifrado FairPlay**: Las aplicaciones descargadas de la App Store están cifradas. Debe descifrarlas antes del análisis estático. Utilice `frida-ios-dump` en un dispositivo con jailbreak.
- **Clases exclusivas de Swift**: Las clases puras de Swift sin anotación `@objc` no son visibles a través de `ObjC.classes`. Use `Module.enumerateExports()` en su lugar.
- **Binarios sin símbolos (*stripped*)**: Las compilaciones de lanzamiento eliminan los símbolos de depuración. Combine `frida-trace` con la salida de `class-dump` para un análisis eficaz.
- **Medidas anti-Frida**: Las aplicaciones sofisticadas buscan artefactos de Frida (proceso `frida-server`, cadenas del agente Frida en memoria, bibliotecas inyectadas en `dyld`). Use compilaciones sigilosas de Frida o inyección de Frida Gadget.