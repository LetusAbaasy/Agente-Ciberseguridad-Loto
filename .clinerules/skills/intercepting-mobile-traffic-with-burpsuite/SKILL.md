---
name: interceptacion-de-trafico-movil-con-burpsuite
description: 'Intercepta y analiza tráfico HTTP/HTTPS de aplicaciones móviles mediante el proxy Burp Suite para identificar comunicaciones API inseguras, fallos de autenticación, fuga de datos y vulnerabilidades del lado del servidor. Úsese al realizar pruebas de penetración de aplicaciones móviles, evaluar la seguridad de APIs o analizar patrones de comunicación cliente-servidor. Se activa ante solicitudes relacionadas con interceptación de tráfico móvil, proxy móvil Burp Suite, pruebas de seguridad API o análisis HTTPS móvil.

  '
domain: cybersecurity
subdomain: mobile-security
tags:
- seguridad-movil
- android
- ios
- burp-suite
- interceptacion-de-trafico
- pruebas-de-penetracion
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
---

# Interceptación de Tráfico Móvil con Burp Suite

## Cuándo utilizarlo

Utiliza esta habilidad cuando:
- Pruebes endpoints de API de aplicaciones móviles en busca de vulnerabilidades de autenticación, autorización e inyección
- Analices datos transmitidos entre aplicaciones móviles y servidores backend durante pruebas de penetración
- Evalúes implementaciones de certificate pinning y su dificultad de evasión
- Identifiques fugas de datos sensibles en el tráfico de red móvil

**No utilizar** esta habilidad para interceptar tráfico de aplicaciones que no estás autorizado a probar — la interceptación de tráfico sin autorización infringe leyes de fraude informático.

## Requisitos previos

- Burp Suite Professional o Community Edition instalado en la estación de pruebas
- Dispositivo/emulador Android o dispositivo iOS en la misma red que el host de Burp Suite
- Certificado CA de Burp Suite instalado en el dispositivo objetivo
- Para Android 7+: modificación de la configuración de seguridad de red o módulo Magisk para confianza en CA del sistema
- Para evasión de SSL pinning: Frida + Objection o scripts personalizados de Frida
- Red Wi-Fi donde sea posible configurar un proxy

## Flujo de trabajo

### Paso 1: Configurar el Proxy Listener de Burp Suite

```
Burp Suite > Proxy > Options > Proxy Listeners:
- Bind to address: All interfaces (or specific IP)
- Bind to port: 8080
- Enable "Support invisible proxying"
```

Verifica que el listener esté activo y anota la dirección IP de la estación de trabajo en la red compartida.

### Paso 2: Configurar el Proxy en el Dispositivo Móvil

**Android:**
```
Settings > Wi-Fi > [Network] > Advanced > Manual Proxy
- Host: <burp_workstation_ip>
- Port: 8080
```

**iOS:**
```
Settings > Wi-Fi > [Network] > Configure Proxy > Manual
- Server: <burp_workstation_ip>
- Port: 8080
```

### Paso 3: Instalar el Certificado CA de Burp Suite

**Android (inferior a API 24):**
```bash
# Export Burp CA from Proxy > Options > Import/Export CA Certificate
# Transfer to device and install via Settings > Security > Install from storage
```

**Android (API 24+ / Android 7+):**
Las aplicaciones dirigidas a API 24+ no confían por defecto en las CAs instaladas por el usuario. Opciones:
```bash
# Option A: Modify app's network_security_config.xml (requires APK rebuild)
# Add to res/xml/network_security_config.xml:
# <network-security-config>
#   <debug-overrides>
#     <trust-anchors>
#       <certificates src="user" />
#     </trust-anchors>
#   </debug-overrides>
# </network-security-config>

# Option B: Install as system CA (rooted device)
openssl x509 -inform DER -in burp-ca.der -out burp-ca.pem
HASH=$(openssl x509 -inform PEM -subject_hash_old -in burp-ca.pem | head -1)
cp burp-ca.pem "$HASH.0"
adb push "$HASH.0" /system/etc/security/cacerts/
adb shell chmod 644 /system/etc/security/cacerts/$HASH.0

# Option C: Magisk module (MagiskTrustUserCerts)
```

**iOS:**
```
1. Navigate to http://<burp_ip>:8080 in Safari
2. Download Burp CA certificate
3. Settings > General > VPN & Device Management > Install profile
4. Settings > General > About > Certificate Trust Settings > Enable full trust
```

### Paso 4: Interceptar y Analizar el Tráfico

Con el proxy configurado, abre la aplicación objetivo y navega por sus funcionalidades:

**Burp Suite > Proxy > HTTP History**: Revisa todas las solicitudes y respuestas capturadas.

Áreas clave a analizar:
- **Tokens de autenticación**: estructura JWT, expiración del token y mecanismos de renovación
- **Endpoints de API**: rutas RESTful, consultas GraphQL y patrones de parámetros
- **Datos sensibles en tránsito**: PII, credenciales y datos financieros
- **Encabezados de respuesta**: encabezados de seguridad (HSTS, CSP, X-Frame-Options)
- **Respuestas de error**: trazas de pila, información de depuración y rutas internas

### Paso 5: Probar Vulnerabilidades de API Usando Burp Repeater

Envía las solicitudes interceptadas a Repeater para realizar pruebas manuales:

```
Right-click request > Send to Repeater

Test categories:
- Authentication bypass: Remove/modify auth tokens
- IDOR: Modify user IDs, object references
- Injection: SQL injection, NoSQL injection in parameters
- Rate limiting: Rapid request replay for brute force assessment
- Business logic: Modify prices, quantities, permissions in requests
```

### Paso 6: Automatizar Pruebas con Burp Scanner

```
Right-click request > Do active scan (Professional only)

Scanner checks:
- SQL injection (error-based, blind, time-based)
- XSS (reflected, stored)
- Command injection
- Path traversal
- XML/JSON injection
- Authentication flaws
```

### Paso 7: Manejar Certificate Pinning

Si el tráfico no es visible debido a certificate pinning:

```bash
# Frida-based bypass (generic)
frida -U -f com.target.app -l ssl-pinning-bypass.js

# Objection bypass
objection --gadget com.target.app explore
ios sslpinning disable  # or
android sslpinning disable
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Proxy MITM** | Proxy man-in-the-middle que termina y restablece conexiones TLS para inspeccionar tráfico cifrado |
| **Certificate Pinning** | Validación del lado del cliente que restringe los certificados de servidor aceptados más allá del almacén de confianza del sistema operativo |
| **Configuración de Seguridad de Red** | Configuración XML de Android que controla las anclas de confianza, la política de tráfico en texto plano y el certificate pinning |
| **Proxy Invisible** | Función de Burp para manejar clientes que no soportan proxy de forma nativa y no envían solicitudes CONNECT |
| **IDOR** | Referencia directa insegura a objetos — acceso a recursos manipulando identificadores sin controles de autorización |

## Herramientas y Sistemas

- **Burp Suite Professional**: Proxy completo de pruebas de seguridad de aplicaciones web con escáner activo
- **Burp Suite Community**: Versión gratuita con interceptación manual y herramientas básicas
- **Frida**: Instrumentación dinámica para evasión de SSL pinning en tiempo de ejecución
- **mitmproxy**: Alternativa de código abierto a Burp Suite para análisis programático de tráfico
- **Charles Proxy**: Proxy HTTP alternativo con instalación sencilla de certificados móviles

## Errores comunes

- **Confianza CA en Android 7+**: Los certificados instalados por el usuario no son confiables para apps dirigidas a API 24+. Debe usarse instalación de CA del sistema o modificación de la aplicación.
- **Certificate Transparency**: Algunas apps usan registros de Certificate Transparency para detectar MITM. Comprueba si la app exige CT.
- **Protocolos no HTTP**: Burp Suite solo maneja HTTP/HTTPS. Usa Wireshark para WebSocket, MQTT, gRPC o protocolos binarios personalizados.
- **Apps basadas en VPN**: Las aplicaciones que usan túneles VPN evaden la configuración de proxy del dispositivo. Pueden requerir reglas de iptables en un dispositivo con root para redirigir el tráfico.
