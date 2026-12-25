---
name: conducting-wireless-network-penetration-test
description: 'Realiza pruebas de penetración autorizadas en redes inalámbricas para evaluar la seguridad de la infraestructura WiFi probando protocolos de cifrado débiles, bypasses de portales cautivos, ataques de evil twin, captura de handshakes WPA2/WPA3, detección de puntos de acceso fraudulentos y ataques cliente-side. El tester evalúa autenticación inalámbrica, segmentación de redes y la efectividad de sistemas de detección/intrusión inalámbricos. Se activa para solicitudes que involucren prueba de penetración inalámbrica, evaluación de seguridad WiFi, pruebas WPA2/WPA3 o detección de puntos de acceso fraudulentos.

  '
domain: cybersecurity
subdomain: penetration-testing
tags:
- wireless-pentest
- WiFi-security
- WPA2
- WPA3
- evil-twin
nist_csf:
- ID.RA-01
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1557.004
- T1040
- T1110.002
- T1557
- T1669
---
# Realizar Prueba de Penetración en Redes Inalámbricas

## Cuándo Usar

- Evaluación de la seguridad de redes inalámbricas empresariales, incluyendo segmentos de invitados, corporativos e IoT WiFi
- Verificar si atacantes con acceso físico cercano pueden comprometer autenticación inalámbrica y acceder a redes internas
- Validar las capacidades de sistemas de detección/previsión de intrusiones inalámbricas (WIDS/WIPS) frente a técnicas conocidas de ataque
- Evaluar la efectividad de configuraciones de migración y modo transición WPA3
- Probar segmentación de red entre redes inalámbricas y cableadas tras un compromiso de red inalámbrica

**No usar** contra redes inalámbricas sin autorización escrita del propietario de la red, para ataques de interferencia o denegación de servicio contra infraestructura inalámbrica a menos que esté explícitamente autorizado, ni en entornos donde la interrupción inalámbrica podría afectar sistemas de seguridad vital.

## Requisitos Previos

- Autorización escrita especificando SSIDs objetivo, BSSIDs y ubicaciones físicas de prueba
- Adaptador WiFi externo que soporte modo monitor e inyección de paquetes (Alfa AWUS036ACH, TP-Link TL-WN722N v1)
- Kali Linux o equivalente con herramientas inalámbricas actualizadas (suite aircrack-ng, hostapd, bettercap)
- Acceso físico al lugar de prueba durante horas autorizadas
- Conocimiento de la arquitectura inalámbrica del objetivo (SSIDs, tipos de autenticación, infraestructura RADIUS)

## Flujo de Trabajo

### Paso 1: Reconocimiento Inalámbrico

Descubrir y mapear todas las redes inalámbricas en el entorno objetivo:

- Habilitar modo monitor: `airmon-ng start wlan0`
- Capturar tráfico inalámbrico: `airodump-ng wlan0mon -w recon --output-format csv,pcap` para descubrir todos los SSIDs, BSSIDs, canales, tipos de cifrado y clientes conectados
- Identificar redes objetivo desde el alcance autorizado y anotar sus configuraciones de seguridad (WEP, WPA2-Personal, WPA2-Enterprise, WPA3-SAE, WPA3-Transition)
- Enumerar clientes conectados y su fuerza de señal para comprender la distribución de clientes
- Detectar SSIDs ocultos capturando solicitudes de probe desde clientes: `airodump-ng wlan0mon --essid-regex ".*" -c <channel>`
- Identificar puntos de acceso fraudulentos comparando BSSIDs descubiertos con el inventario autorizado de APs del cliente

### Paso 2: Captura y Cracking del Handshake WPA2-Personal

Para redes WPA2-PSK, capturar el handshake de 4 vías y intentar cracking offline:

- Enfocarse en el AP objetivo: `airodump-ng wlan0mon -c <channel> --bssid <bssid> -w capture`
- Desautenticar un cliente conectado para forzar re-autenticación: `aireplay-ng -0 5 -a <bssid> -c <client_mac> wlan0mon`
- Verificar la captura del handshake en airodump-ng (indicador de handshake WPA)
- Crackear el handshake capturado:
  - Ataque diccionario: `aircrack-ng -w /usr/share/wordlists/rockyou.txt capture-01.cap`
  - Acelerado por GPU: `hashcat -m 22000 capture.hc22000 /usr/share/wordlists/rockyou.txt`
  - Basado en reglas: `hashcat -m 22000 capture.hc22000 wordlist.txt -r /usr/share/hashcat/rules/best64.rule`
- Para captura PMKID (sin cliente): `hcxdumptool -i wlan0mon --enable_status=1 -o pmkid.pcapng --filtermode=2 --filterlist_ap=<bssid>`

### Paso 3: Ataque WPA2-Enterprise

Para redes 802.1X/EAP, intentar capturar credenciales mediante un RADIUS fraudulento:

- Identificar el tipo de EAP en uso (PEAP-MSCHAPv2, EAP-TLS, EAP-TTLS) capturando solicitudes de asociación
- Configurar un AP fraudulento imitando el SSID empresarial usando `hostapd-mana` con un servidor RADIUS fraudulento
- Configurar hostapd-mana para aceptar todas las intentos de autenticación EAP y capturar handshakes RADIUS
- Cuando los clientes se conecten al AP fraudulento, capturar pares de desafío-respuesta MSCHAPv2
- Crackear credenciales capturadas con `asleap` o convertir a formato hashcat: `hashcat -m 5500 captured_ntlm.txt wordlist.txt`
- Si se utiliza EAP-TLS (basado en certificados), documentar que no es posible capturar credenciales y la organización ha implementado autenticación inalámbrica fuerte

### Paso 4: Ataque de Evil Twin

Desplegar un punto de acceso fraudulento para interceptar conexiones de clientes:

- Crear un AP evil twin coincidiendo con el SSID objetivo: configurar `hostapd` con el mismo SSID y canal
- Configurar un portal cautivo usando `dnsmasq` para DHCP y DNS, y un servidor web presentando una página falsa de login
- Desautenticar clientes del AP legítimo para forzar reconexión al evil twin
- Capturar credenciales enviadas a través del portal cautivo
- Para redes en modo transición WPA3: explotar la vulnerabilidad de downgradear creando un evil twin solo WPA2 que los clientes en modo transición conectarán
- Documentar todas las credenciales capturadas y el camino de ataque desde acceso inalámbrico hasta red interna

### Paso 5: Evaluación Post-Compromiso de Red

Después de obtener acceso a la red inalámbrica, evaluar segmentación de redes:

- Conectarse a la red inalámbrica comprometida usando credenciales capturadas
- Escanear el segmento de red para hosts y servicios accesibles: `nmap -sn <wireless_subnet>`
- Probar si los clientes inalámbricos pueden acceder a servidores internos, bases de datos o interfaces de gestión
- Verificar que la segmentación VLAN aisla adecuadamente redes de invitados, corporativas e IoT inalámbricas
- Probar si la segmentación entre inalámbrico y cableado se aplica intentando acceder a servidores en red cableada
- Documentar todos los recursos accesibles desde la red inalámbrica para demostrar fallos de segmentación

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Evil Twin** | Un punto de acceso fraudulento que imita un SSID legítimo para engañar a los clientes y permitir ataques man-in-the-middle y captura de credenciales |
| **Handshake de 4 vías** | El intercambio de autenticación WPA2 entre cliente y AP que establece claves de cifrado; handshakes capturados pueden ser crackeados offline |
| **WPA3-SAE** | Simultaneous Authentication of Equals; protocolo de intercambio de claves de WPA3 que resiste ataques diccionario offline y proporciona secreto adelantado |
| **Modo Transición** | Modo de compatibilidad hacia atrás de WPA3 que soporta tanto clientes WPA2 como WPA3, potencialmente vulnerable a ataques de downgradear |
| **Ataque PMKID** | Ataque sin cliente que captura el Identificador del Par Master Key desde el primer frame EAPOL del AP, permitiendo cracking offline sin capturar un handshake completo |
| **802.1X/EAP** | Autenticación inalámbrica empresarial usando RADIUS y Protocolo de Autenticación Extensible, proporcionando credenciales por usuario en lugar de una clave pre-compartida |
| **Ataque de Desautenticación** | Enviar marcos de desautenticación falsos para desconectar clientes de un AP, forzándolos a reconectarse y permitiendo captura de handshakes o ataques evil twin |

## Herramientas y Sistemas

- **Suite Aircrack-ng**: Kit completo de auditoría inalámbrica incluyendo airodump-ng (captura), aireplay-ng (inyección) y aircrack-ng (cracking)
- **Hostapd-mana**: hostapd modificado para crear puntos de acceso fraudulentos con capacidad de captura de credenciales EAP
- **Bettercap**: Marco de ataques de red con módulos WiFi para desautenticación, captura de handshakes y despliegue de evil twin
- **Hashcat**: Crackeo acelerado por GPU que soporta WPA2 (modo 22000), MSCHAPv2 (modo 5500) y formatos PMKID
- **Kismet**: Detector, sniffer e intrusión de sistemas inalámbricos para monitoreo pasivo

## Escenarios Comunes

### Escenario: Evaluación de Seguridad Inalámbrica en una Oficina Corporativa

**Contexto**: Una empresa de servicios financieros tiene 3 SSIDs: CorpWiFi (WPA2-Enterprise para empleados), GuestWiFi (portal cautivo) y IoT-Net (WPA2-PSK para impresoras y sistemas de conferencia). El tester está autorizado a probar todas las redes desde el vestíbulo y salas de conferencias.

**Enfoque**:
1. Reconocimiento inalámbrico identifica los 3 SSIDs en 12 puntos de acceso con 87 clientes conectados
2. Handshake WPA2-PSK capturado y crackeado en 3 minutos (contraseña: Company2024!)
3. Desde IoT-Net, escaneo revela que la subred puede acceder a servidores internos incluyendo el servidor de impresión y compartidos de archivos, demostrando segmentación inadecuada
4. Ataque evil twin contra CorpWiFi captura 4 hashes MSCHAPv2 de empleados mediante hostapd-mana; 2 se crackean revelando contraseñas
5. Bypass del portal cautivo GuestWiFi logrado usando spoofing de MAC de un dispositivo ya autenticado
6. Documentar que IoT-Net proporciona un camino directo a la red interna bypassando la autenticación WPA2-Enterprise

**Errores Comunes**:
- Realizar ataques de desautenticación durante horas laborales sin coordinar con el cliente, causando interrupciones visibles en WiFi
- No probar modo transición WPA3 para vulnerabilidades de downgradear cuando la organización ha iniciado migración a WPA3
- Enfocarse solo en cracking de contraseñas y omitir problemas de segmentación de red que suelen ser hallazgos más críticos
- Probar desde una sola ubicación y perder puntos de acceso fraudulentos desplegados en otras áreas del edificio

## Formato de Salida

```
## Finding: Weak WPA2-PSK on IoT Network with Inadequate Segmentation

**ID**: WIFI-001
**Severity**: Critical (CVSS 9.4)
**Affected SSID**: IoT-Net (BSSID: AA:BB:CC:DD:EE:FF)
**Encryption**: WPA2-Personal (PSK)

**Description**:
The IoT wireless network uses a weak pre-shared key that was cracked in 3 minutes
using a standard dictionary attack. Once connected to IoT-Net, the tester discovered
that the wireless VLAN is not properly segmented from the internal corporate network,
providing unrestricted access to file servers, the Active Directory domain controller,
and the internal database server.

**Proof of Concept**:
1. Captured WPA2 handshake: airodump-ng wlan0mon -c 6 --bssid AA:BB:CC:DD:EE:FF -w iot
2. Cracked PSK in 3 minutes: aircrack-ng -w rockyou.txt iot-01.cap -> Key: Company2024!
3. Connected to IoT-Net and scanned: nmap -sn 10.20.0.0/24
4. Accessible from IoT-Net: DC01 (10.20.0.5:445), FILESVR (10.20.0.10:445), DBSVR (10.20.0.15:3306)

**Impact**:
An attacker within wireless range (tested from the public lobby) can join the IoT
network and gain direct network access to the corporate infrastructure, bypassing
the WPA2-Enterprise authentication required for employee access.

**Remediation**:
1. Implement a complex 20+ character PSK for IoT-Net, rotated quarterly
2. Deploy VLAN segmentation to isolate IoT-Net from the corporate network
3. Implement firewall rules allowing IoT devices to reach only their required services
4. Migrate IoT devices to 802.1X authentication with device certificates where supported
5. Deploy WIDS to detect deauthentication attacks and rogue access points
```