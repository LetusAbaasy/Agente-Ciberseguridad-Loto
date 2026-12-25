---
name: configuracion-de-inspeccion-ssl-tls
description: >-
  Configura la inspección SSL/TLS (break-and-inspect) en firewalls de próxima generación y
  proxies directos (forward proxies) para descifrar, inspeccionar y volver a cifrar el tráfico
  HTTPS con el fin de detectar malware y exfiltración, incluyendo el despliegue de certificados
  CA de confianza, la gestión de exenciones para aplicaciones con certificate pinning y el
  cumplimiento de privacidad. Úsese al configurar o auditar la inspección TLS en dispositivos de
  seguridad de red para cerrar el punto ciego del tráfico cifrado.
domain: cybersecurity
subdomain: network-security
tags:
- inspeccion-ssl
- descifrado-tls
- inspeccion-https
- gestion-certificados
- proxy
- man-in-the-middle
- seguridad-red
- proxy-directo
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1046
- T1040
- T1557
- T1071
- T1573
---

# Realización de configuración de inspección SSL/TLS

## Descripción general

La inspección SSL/TLS (también llamada descifrado SSL, inspección HTTPS o TLS break-and-inspect) intercepta el tráfico cifrado entre clientes y servidores para inspeccionar el contenido en texto claro en busca de malware, exfiltración de datos, violaciones de políticas y comunicaciones de comando y control. El dispositivo de inspección actúa como un intermediario (man-in-the-middle) de confianza, terminando la sesión TLS del cliente, inspeccionando el contenido en texto plano y estableciendo una nueva sesión TLS hacia el servidor de destino. Dado que más del 95% del tráfico web actual está cifrado, las organizaciones sin inspección TLS tienen un enorme punto ciego. Esta habilidad cubre la configuración de inspección TLS en firewalls de próxima generación, el despliegue de certificados CA de confianza, la gestión de exenciones para aplicaciones con fijación de certificados (certificate pinning) y el cumplimiento de regulaciones de privacidad.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren configuración de inspección SSL/TLS
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Firewall de próxima generación o puerta de enlace web segura con capacidad de inspección TLS
- Autoridad Certificadora (CA) interna para firmar certificados de inspección
- Gestión de certificados en endpoints (GPO, MDM o despliegue manual)
- Revisión legal y de privacidad para el alcance de la inspección TLS
- Comprensión de PKI, certificados X.509 y el handshake TLS

## Conceptos clave

### Modos de inspección SSL/TLS

| Modo | Dirección | Descripción |
|------|-----------|-------------|
| **SSL Forward Proxy** | Saliente | Intercepta conexiones HTTPS de clientes hacia internet |
| **SSL Inbound Inspection** | Entrante | Descifra el tráfico destinado a servidores internos |
| **SSH Proxy** | Ambas | Inspecciona tráfico tunelizado sobre SSH |

### Proceso de Forward Proxy

```
Client                  Firewall/Proxy              Web Server
  │                         │                          │
  │──TLS ClientHello──────→│                          │
  │                         │──TLS ClientHello───────→│
  │                         │←─TLS ServerHello────────│
  │                         │  (real server cert)      │
  │                         │                          │
  │                         │  [Validates server cert]  │
  │                         │  [Generates proxy cert   │
  │                         │   signed by internal CA]  │
  │                         │                          │
  │←─TLS ServerHello───────│                          │
  │  (proxy-signed cert)    │                          │
  │                         │                          │
  │──Encrypted data────────→│  [Decrypt, Inspect]      │
  │                         │──Encrypted data────────→│
  │←─Encrypted data─────────│  [Decrypt, Inspect]      │
  │                         │←─Encrypted data─────────│
```

### Cadena de confianza de certificados

```
Enterprise Root CA
  └── Subordinate CA (SSL Inspection)
        └── Dynamically Generated Server Certificates
             (CN matches requested server)
```

## Flujo de trabajo

### Paso 1: Generar una CA interna para inspección SSL

```bash
# Create private key for SSL Inspection CA
openssl genrsa -aes256 -out ssl-inspect-ca.key 4096

# Create CA certificate (5 year validity)
openssl req -new -x509 -key ssl-inspect-ca.key \
  -sha256 -days 1825 \
  -out ssl-inspect-ca.crt \
  -subj "/C=US/ST=California/O=Corp Inc/OU=Network Security/CN=Corp SSL Inspection CA" \
  -extensions v3_ca \
  -config <(cat <<EOF
[req]
distinguished_name = req_dn
x509_extensions = v3_ca

[req_dn]

[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,digitalSignature,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
)

# Verify certificate
openssl x509 -in ssl-inspect-ca.crt -text -noout
```

### Paso 2: Desplegar el certificado CA en los endpoints

**Windows (Directiva de grupo / GPO):**

```powershell
# Import CA cert to trusted root store via GPO
# Computer Configuration > Policies > Windows Settings >
# Security Settings > Public Key Policies > Trusted Root CAs

# Or deploy via PowerShell
Import-Certificate -FilePath "\\server\share\ssl-inspect-ca.crt" `
  -CertStoreLocation "Cert:\LocalMachine\Root"

# Verify deployment
Get-ChildItem Cert:\LocalMachine\Root | Where-Object {
    $_.Subject -like "*SSL Inspection CA*"
}
```

**macOS (perfil MDM o manual):**

```bash
# Install via command line
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ssl-inspect-ca.crt
```

**Linux:**

```bash
# Ubuntu/Debian
sudo cp ssl-inspect-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates

# RHEL/CentOS
sudo cp ssl-inspect-ca.crt /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust
```

### Paso 3: Configurar SSL Forward Proxy en Palo Alto

```
# Import CA certificate to firewall
# Device > Certificate Management > Certificates > Import

# Set as Forward Trust CA
set shared certificate SSL-Inspect-CA forward-trust-certificate yes

# Create Decryption Profile
set profiles decryption Corporate-Decrypt ssl-forward-proxy block-expired-certificate yes
set profiles decryption Corporate-Decrypt ssl-forward-proxy block-untrusted-issuer yes
set profiles decryption Corporate-Decrypt ssl-forward-proxy block-unknown-cert yes
set profiles decryption Corporate-Decrypt ssl-forward-proxy restrict-cert-exts yes
set profiles decryption Corporate-Decrypt ssl-forward-proxy strip-alpn no

# Minimum TLS version
set profiles decryption Corporate-Decrypt ssl-protocol-settings min-version tls1-2
set profiles decryption Corporate-Decrypt ssl-protocol-settings max-version max

# Decryption policy - decrypt outbound HTTPS
set rulebase decryption rules Decrypt-Outbound from Trust to Untrust
set rulebase decryption rules Decrypt-Outbound source any
set rulebase decryption rules Decrypt-Outbound destination any
set rulebase decryption rules Decrypt-Outbound service any
set rulebase decryption rules Decrypt-Outbound action decrypt
set rulebase decryption rules Decrypt-Outbound type ssl-forward-proxy
set rulebase decryption rules Decrypt-Outbound profile Corporate-Decrypt
```

### Paso 4: Configurar exenciones

Ciertas aplicaciones y categorías deben excluirse de la inspección TLS:

```
# Exempt certificate-pinned applications
set rulebase decryption rules No-Decrypt-Pinned from Trust to Untrust
set rulebase decryption rules No-Decrypt-Pinned application [ apple-update microsoft-update dropbox-base ]
set rulebase decryption rules No-Decrypt-Pinned action no-decrypt

# Exempt privacy-sensitive categories
set rulebase decryption rules No-Decrypt-Privacy from Trust to Untrust
set rulebase decryption rules No-Decrypt-Privacy category [ health-and-medicine financial-services ]
set rulebase decryption rules No-Decrypt-Privacy action no-decrypt

# Exempt specific high-trust domains
set rulebase decryption rules No-Decrypt-Trusted from Trust to Untrust
set rulebase decryption rules No-Decrypt-Trusted destination [ bank-of-america.com chase.com healthcare.gov ]
set rulebase decryption rules No-Decrypt-Trusted action no-decrypt
```

### Paso 5: Configurar inspección entrante para servidores internos

```
# Import server certificate and private key
# Device > Certificate Management > Certificates > Import

# Inbound inspection policy
set rulebase decryption rules Inspect-WebServers from Untrust to DMZ
set rulebase decryption rules Inspect-WebServers destination [ 10.0.20.10 10.0.20.11 ]
set rulebase decryption rules Inspect-WebServers service service-https
set rulebase decryption rules Inspect-WebServers action decrypt
set rulebase decryption rules Inspect-WebServers type ssl-inbound-inspection
set rulebase decryption rules Inspect-WebServers profile Corporate-Decrypt
```

### Paso 6: Validar la inspección SSL

```bash
# Test from client - verify certificate issuer is internal CA
openssl s_client -connect www.google.com:443 -servername www.google.com 2>/dev/null | \
  openssl x509 -noout -issuer -subject

# Expected output (with inspection active):
# issuer= /C=US/O=Corp Inc/OU=Network Security/CN=Corp SSL Inspection CA
# subject= /CN=www.google.com

# Verify no certificate errors in browser
# Check firewall decryption logs for errors

# Test with curl
curl -v https://www.example.com 2>&1 | grep "issuer"

# Check decryption statistics on firewall
show system setting ssl-decrypt memory
show system setting ssl-decrypt certificate-cache
show counter global filter category ssl
```

## Consideraciones de rendimiento

| Factor | Impacto | Mitigación |
|--------|---------|------------|
| Sobrecarga de CPU | Aumento de 50-80% por sesión | Aceleración SSL por hardware, dispositivo dedicado de descifrado |
| Reducción de rendimiento | 40-60% típico | Dimensionar el hardware de descifrado para el pico de tráfico cifrado |
| Aumento de latencia | 1-5 ms adicionales | Ubicar la inspección cerca de los usuarios |
| TLS 1.3 0-RTT | No puede inspeccionar datos 0-RTT | Bloquear 0-RTT o aceptar el riesgo |
| Certificate pinning | La inspección falla | Agregar a la lista de exenciones |
| QUIC/HTTP3 | Evade el proxy tradicional | Bloquear QUIC, forzar HTTP/2 |

## Cumplimiento y privacidad

- **Aviso a empleados** — Notificar a los usuarios que el tráfico de red está sujeto a inspección
- **Exenciones de privacidad** — Excluir tráfico médico, financiero y legalmente privilegiado
- **Manejo de datos** — El texto plano inspeccionado no debe registrarse ni almacenarse innecesariamente
- **Cumplimiento GDPR** — Documentar la base legal para procesar datos personales cifrados
- **Certificate Pinning** — Mantener una lista de exenciones para aplicaciones que usan HPKP o pins integrados

## Mejores prácticas

- **Comenzar en modo registro** — Desplegar primero en modo de solo detección para identificar aplicaciones con certificate pinning
- **Mantener lista de exenciones** — Conservar una lista curada de aplicaciones que requieran omisión de descifrado
- **Bloquear QUIC** — Bloquear UDP/443 para forzar HTTP/2 a través de la inspección TLS
- **Monitorear errores de certificado** — Rastrear errores de descifrado en los registros del firewall
- **TLS 1.2 mínimo** — Exigir TLS 1.2 como versión mínima; bloquear SSLv3 y TLS 1.0/1.1
- **Protección de claves** — Almacenar la clave privada de la CA de inspección en un HSM para entornos de producción
- **Rotación regular de la CA** — Planificar la rotación del certificado CA antes de su vencimiento

## Referencias

- [Palo Alto SSL Decryption](https://docs.paloaltonetworks.com/network-security/decryption)
- [Cisco SSL/TLS Proxy](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/configuration/security/ios-xe-17/security-book-xe/m-ssl-proxy.html)
- [NIST SP 800-52 Rev 2 - TLS Configuration](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)
- [US-CERT Alert on HTTPS Inspection](https://www.cisa.gov/news-events/alerts/2017/03/13/https-interception-weakens-tls-security)
