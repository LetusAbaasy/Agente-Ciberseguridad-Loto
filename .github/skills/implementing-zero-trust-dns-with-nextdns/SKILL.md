---
name: implementacion-de-dns-zero-trust-con-nextdns
description: Configura NextDNS como un resolvedor DNS zero trust cifrado (DoH/DoT) que bloquea dominios maliciosos, de phishing y cryptojacking mediante inteligencia de amenazas en tiempo real, detecta DNS rebinding y CNAME cloaking, y aplica políticas DNS organizacionales en los endpoints. Úsese al desplegar bloqueo de amenazas y uso aceptable en la capa DNS o al extender controles zero trust (incluido Windows 11 Zero Trust DNS) a la ruta de resolución DNS.
domain: cybersecurity
subdomain: zero-trust-architecture
tags:
- zero-trust
- dns
- nextdns
- dns-over-https
- dns-over-tls
- bloqueo-de-amenazas
- filtrado-dns
- privacidad
- dns-cifrado
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1078
- T1190
- T1059
- T1573
- T1486
---


# Implementación de DNS Zero Trust con NextDNS

## Descripción general

NextDNS es un resolvedor DNS basado en la nube que ofrece resolución DNS cifrada (DNS-over-HTTPS y DNS-over-TLS), bloqueo mediante inteligencia de amenazas en tiempo real, filtrado de anuncios y rastreadores y aplicación granular de políticas DNS. En una arquitectura zero trust, el DNS es un punto de control crítico: cada conexión de red comienza con una consulta DNS, lo que convierte el filtrado DNS en una capa eficaz para bloquear dominios maliciosos, prevenir la exfiltración de datos mediante DNS tunneling, hacer cumplir políticas de uso aceptable y obtener visibilidad sobre todas las comunicaciones de red. NextDNS procesa las consultas mediante fuentes de inteligencia de amenazas actualizadas en tiempo real con millones de dominios maliciosos, bloquea dominios de cryptojacking y phishing, detecta ataques de DNS rebinding y ofrece protección contra CNAME cloaking. En entornos empresariales, la función Zero Trust DNS (ZTDNS) de Microsoft en Windows 11 amplía este concepto obligando a los endpoints a resolver dominios únicamente a través de servidores DNS protegidos aprobados.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de DNS zero trust con NextDNS en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Cuenta de NextDNS (nivel gratuito: 300,000 consultas/mes; Pro: ilimitado)
- Dispositivos de red compatibles con configuración DoH o DoT
- Acceso administrativo a la configuración DNS de los endpoints
- Comprensión del protocolo DNS y la cadena de resolución
- Familiaridad con las políticas de uso aceptable de la organización

## Arquitectura

```
    Endpoint Device
         |
    DNS Query (Encrypted)
         |
    +----+----+
    |  DoH/DoT |  (DNS-over-HTTPS or DNS-over-TLS)
    |  Tunnel  |
    +----+----+
         |
    +----+----+
    | NextDNS  |
    | Resolver |
    +----+----+
         |
    +----+----+------+--------+
    |         |       |        |
  Threat   Ad/Tracker Privacy  Parental
  Intel    Blocklists Controls Controls
  Check    Check      Check    Check
    |         |       |        |
    +----+----+------+--------+
         |
    ALLOW or BLOCK
         |
    Response to Endpoint
```

## Configuración Inicial

### Configuración del Perfil NextDNS

```
Dashboard: https://my.nextdns.io

Configuration ID: abc123 (unique per profile)

Endpoints:
  DNS-over-HTTPS: https://dns.nextdns.io/abc123
  DNS-over-TLS:   abc123.dns.nextdns.io
  DNS-over-QUIC:  quic://abc123.dns.nextdns.io
  IPv4:           45.90.28.x, 45.90.30.x (linked to config)
  IPv6:           2a07:a8c0::xx, 2a07:a8c1::xx
```

### Configuración de Seguridad

```
Security Tab Configuration:
  [x] Threat Intelligence Feeds - Block domains from curated threat feeds
  [x] AI-Driven Threat Detection - Machine learning-based detection
  [x] Google Safe Browsing - Cross-reference with Google's threat database
  [x] Cryptojacking Protection - Block crypto mining domains
  [x] DNS Rebinding Protection - Prevent DNS rebinding attacks
  [x] IDN Homograph Attacks - Block internationalized domain name attacks
  [x] Typosquatting Protection - Block common typosquatting domains
  [x] DGA Protection - Block domain generation algorithm domains
  [x] NRD (Newly Registered Domains) - Block domains < 30 days old
  [x] DDNS (Dynamic DNS) - Block dynamic DNS services
  [x] Parked Domains - Block parked/unused domains
  [x] CSAM - Block child sexual abuse material domains
```

### Configuración de Privacidad

```
Privacy Tab Configuration:
  Blocklists:
    [x] NextDNS Ads & Trackers Blocklist
    [x] OISD (Full)
    [x] EasyPrivacy
    [x] AdGuard DNS Filter

  Native Tracking Protection:
    [x] Block Windows telemetry
    [x] Block Apple telemetry
    [x] Block Samsung telemetry
    [x] Block Xiaomi telemetry
    [x] Block Huawei telemetry
    [x] Block Roku telemetry
    [x] Block Sonos telemetry

  [x] Block Disguised Third-Party Trackers (CNAME cloaking)
  [x] Allow Affiliate & Tracking Links (optional, for business)
```

### Listas de Permitidos y Bloqueados (Allowlist y Denylist)

```
Allowlist (domains that bypass all blocking):
  - login.microsoftonline.com
  - graph.microsoft.com
  - *.company.com

Denylist (always blocked regardless of other settings):
  - known-malicious-domain.com
  - unauthorized-cloud-storage.com
  - personal-email-provider.com  (if policy requires)
```

## Despliegue en Endpoints

### Linux (systemd-resolved)

```bash
# Configure DNS-over-TLS with systemd-resolved
sudo tee /etc/systemd/resolved.conf << 'EOF'
[Resolve]
DNS=45.90.28.x#abc123.dns.nextdns.io
DNS=45.90.30.x#abc123.dns.nextdns.io
DNS=2a07:a8c0::xx#abc123.dns.nextdns.io
DNS=2a07:a8c1::xx#abc123.dns.nextdns.io
DNSOverTLS=yes
Domains=~.
EOF

sudo systemctl restart systemd-resolved

# Verify
resolvectl status
resolvectl query example.com
```

### Linux (NextDNS CLI)

```bash
# Install NextDNS CLI
sh -c 'sh -e $(curl -sL https://nextdns.io/install)'

# Configure with your profile
sudo nextdns install \
  -config abc123 \
  -report-client-info \
  -auto-activate

# Verify
nextdns status
nextdns log
```

### macOS

```bash
# Install via Homebrew
brew install nextdns/tap/nextdns

# Configure
sudo nextdns install \
  -config abc123 \
  -report-client-info

# Or configure via System Settings > Network > DNS
# Add DNS-over-HTTPS: https://dns.nextdns.io/abc123
```

### Windows

```powershell
# Install NextDNS CLI for Windows
# Download from: https://nextdns.io/download/windows

# Or configure DoH natively (Windows 11)
# Settings > Network & Internet > Ethernet/Wi-Fi > DNS
# Preferred DNS: 45.90.28.x
# DNS over HTTPS: On (Manual template)
# DoH Template: https://dns.nextdns.io/abc123

# PowerShell: Configure DoH
Set-DnsClientDohServerAddress -ServerAddress "45.90.28.x" `
  -DohTemplate "https://dns.nextdns.io/abc123" `
  -AllowFallbackToUdp $false `
  -AutoUpgrade $true
```

### Configuración a Nivel de Router

```
# Most routers support custom DNS servers
# For DoH/DoT-capable routers (pfSense, OPNsense, OpenWrt):

# pfSense DNS Resolver (Unbound):
# Services > DNS Resolver > Custom Options:
server:
  forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 45.90.28.x@853#abc123.dns.nextdns.io
    forward-addr: 45.90.30.x@853#abc123.dns.nextdns.io

# OpenWrt (using https-dns-proxy):
opkg update && opkg install https-dns-proxy
uci set https-dns-proxy.default.resolver_url='https://dns.nextdns.io/abc123'
uci commit https-dns-proxy
/etc/init.d/https-dns-proxy restart
```

### Dispositivos Móviles

```
iOS:
  Install NextDNS app from App Store
  Or: Settings > General > VPN & Device Management
  Install NextDNS configuration profile

Android:
  Settings > Network > Private DNS
  DNS Provider: abc123.dns.nextdns.io

  Or: Install NextDNS app from Play Store
```

## Microsoft Zero Trust DNS (Windows 11)

En entornos Windows empresariales, ZTDNS de Microsoft exige que los endpoints solo puedan comunicarse con dominios resueltos a través de servidores DNS aprobados.

```powershell
# Enable ZTDNS (Windows 11 23H2+)
# Requires Windows Defender Firewall in enforcing mode

# Configure Protected DNS Servers via Group Policy:
# Computer Configuration > Administrative Templates > Network > DNS Client
# > Configure DNS over HTTPS (DoH) name resolution
# > Protected DNS servers: https://dns.nextdns.io/abc123

# Windows Firewall blocks all traffic to domains not resolved
# through the protected DNS server
```

## Monitoreo y Analítica

### Análisis de Registros

```
NextDNS Analytics Dashboard provides:
  - Total queries over time
  - Blocked queries by category
  - Top domains (allowed and blocked)
  - Top blocked reasons (threat, ad, tracker)
  - Device-level breakdown
  - Geographic query distribution

Log Settings:
  Retention: 1 hour / 6 hours / 1 day / 1 week / 1 month / 3 months / 1 year / 2 years
  Storage Location: US / EU / UK / Switzerland
  Logging: [ ] Enable / [ ] Disable
```

### Integración mediante API

```bash
# NextDNS API for automated monitoring
# Get analytics data
curl -H "X-Api-Key: your-api-key" \
  "https://api.nextdns.io/profiles/abc123/analytics/domains?from=-24h"

# Get blocked domains
curl -H "X-Api-Key: your-api-key" \
  "https://api.nextdns.io/profiles/abc123/analytics/domains?from=-24h&status=blocked"

# Export logs for SIEM integration
curl -H "X-Api-Key: your-api-key" \
  "https://api.nextdns.io/profiles/abc123/logs?from=-1h" \
  | jq '.data[] | select(.status == "blocked")'
```

## Marco de Políticas de DNS Zero Trust

### Niveles de Política

```
Tier 1 - Security (Mandatory for all):
  - Threat intelligence blocking
  - Cryptojacking protection
  - DNS rebinding protection
  - DGA detection
  - NRD blocking (< 30 days)

Tier 2 - Privacy (Recommended):
  - Tracker blocking
  - Native telemetry blocking
  - CNAME cloaking protection

Tier 3 - Compliance (Organization-specific):
  - Category-based blocking
  - Custom allowlists/denylists
  - Time-based access policies
  - Log retention per regulatory requirements
```

## Mejores Prácticas de Seguridad

1. **Impón DNS cifrado**: Bloquea el DNS en texto plano (puerto 53 UDP/TCP) en el firewall
2. **Usa NextDNS CLI en endpoints**: Garantiza la identificación y el registro por dispositivo
3. **Habilita el bloqueo de NRD**: Los dominios recién registrados son abrumadoramente maliciosos
4. **Bloquea la evasión de DNS-over-HTTPS**: Asegura que los navegadores usen el DNS del sistema y no su DoH integrado
5. **Revisa las listas de bloqueo trimestralmente**: Elimina falsos positivos y agrega bloqueos organizacionales
6. **Habilita la protección contra CNAME cloaking**: Impide la evasión de rastreadores mediante registros CNAME
7. **Establece una retención de registros adecuada**: Equilibra la privacidad con las necesidades forenses (90 días recomendados)
8. **Monitorea DNS tunneling**: Vigila patrones inusuales de consulta y dominios con alta entropía
9. **Despliega a nivel de router**: Cubre todos los dispositivos incluidos IoT y endpoints no gestionados
10. **Combina con DNS en endpoints**: Defensa en profundidad mediante filtrado tanto en router como por dispositivo

## Referencias

- [Documentación de NextDNS](https://nextdns.io/)
- [Guía de Configuración de NextDNS (GitHub)](https://github.com/yokoffing/NextDNS-Config)
- [Microsoft Zero Trust DNS](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/zero-trust-dns/)
- [NIST SP 800-81-2: Secure DNS Deployment Guide](https://csrc.nist.gov/publications/detail/sp/800-81/2/final)
- [RFC 8484: DNS Queries over HTTPS (DoH)](https://tools.ietf.org/html/rfc8484)
- [RFC 7858: DNS over TLS (DoT)](https://tools.ietf.org/html/rfc7858)
