---
name: implementacion-de-firewall-de-proxima-generacion-con-palo-alto
description: Configura y despliega firewalls de próxima generación (NGFW) de Palo Alto Networks
  de extremo a extremo, abarcando políticas conscientes de aplicaciones App-ID, aplicación basada
  en identidad User-ID, reglas de seguridad basadas en zonas, descifrado SSL para visibilidad del
  tráfico cifrado y perfiles de prevención de amenazas Content-ID. Usar al migrar una empresa de
  reglas de firewall basadas en puertos a políticas NGFW conscientes de aplicaciones e identidad
  en hardware de Palo Alto.
domain: cybersecurity
subdomain: network-security
tags:
- palo-alto
- ngfw
- firewall
- app-id
- user-id
- prevencion-de-amenazas
- seguridad-de-red
- descifrado-ssl
- proteccion-de-zona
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
- T1553
---

# Implementación de firewall de próxima generación con Palo Alto

## Descripción general

Los firewalls de próxima generación (NGFW) de Palo Alto Networks van más allá de la aplicación tradicional de reglas basadas en puertos hacia políticas de seguridad conscientes de las aplicaciones e impulsadas por identidad. Mediante el uso de App-ID para la clasificación del tráfico, User-ID para la aplicación basada en identidad, Content-ID para la inspección de amenazas y descifrado SSL para la visibilidad del tráfico cifrado, las organizaciones obtienen un control integral sobre el tráfico de red. Esta habilidad abarca el despliegue de extremo a extremo desde la configuración inicial hasta perfiles avanzados de prevención de amenazas.

## Cuándo usarlo

- Al implementar o configurar firewalls de próxima generación con Palo Alto en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Dispositivo Palo Alto Networks serie PA o firewall virtual VM-Series
- PAN-OS 10.2 o posterior
- Licencias válidas de Threat Prevention, URL Filtering y WildFire
- Documentación de topología de red con definiciones de zonas
- Credenciales de integración con LDAP/Active Directory para User-ID
- Certificado de CA interna para descifrado SSL Forward Proxy

## Conceptos clave

### Tecnología App-ID

App-ID clasifica el tráfico de red por aplicación independientemente del puerto, protocolo o cifrado. El motor de clasificación utiliza múltiples técnicas de identificación en secuencia:

1. **Firmas de aplicación** - Coincidencia de patrones frente a firmas de aplicaciones conocidas
2. **Descifrado SSL/TLS** - Descifrado del tráfico para identificar aplicaciones ocultas en túneles cifrados
3. **Decodificación de protocolos de aplicación** - Decodificación de protocolos para encontrar aplicaciones tunelizadas dentro de ellos
4. **Análisis heurístico** - Análisis de comportamiento para aplicaciones que evaden otros métodos

La herramienta Policy Optimizer ayuda en la migración desde reglas heredadas basadas en puertos hacia reglas App-ID al analizar los registros de tráfico y recomendar reemplazos específicos por aplicación.

### Integración de User-ID

User-ID asigna direcciones IP a identidades de usuario mediante múltiples métodos:

- **Monitoreo de servidores** - Analiza registros de eventos de seguridad de Windows (Event ID 4624, 4768, 4769)
- **Escucha Syslog** - Recibe eventos de autenticación desde RADIUS, 802.1X y proxies
- **GlobalProtect** - Mapea automáticamente usuarios de VPN
- **Portal cautivo** - Autenticación basada en web para usuarios desconocidos
- **API XML** - Asignación programática de usuarios desde fuentes personalizadas

### Arquitectura basada en zonas

Las zonas representan segmentos lógicos de la red. Las políticas de seguridad controlan el tráfico entre zonas (inter-zona) y dentro de las zonas (intra-zona):

| Zona | Propósito | Nivel de confianza |
|------|-----------|--------------------|
| Trust | LAN corporativa interna | Alto |
| Untrust | Expuesta a Internet | Ninguno |
| DMZ | Servidores públicos | Medio |
| Guest | Red inalámbrica de invitados | Bajo |
| DataCenter | Infraestructura de servidores | Alto |

## Flujo de trabajo

### Paso 1: Configuración inicial del sistema

Configure la interfaz de administración, DNS, NTP y ajustes del sistema:

```
set deviceconfig system hostname PA-FW01
set deviceconfig system domain corp.example.com
set deviceconfig system dns-setting servers primary 10.0.1.10
set deviceconfig system dns-setting servers secondary 10.0.1.11
set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 0.pool.ntp.org
set deviceconfig system timezone US/Eastern
set deviceconfig system login-banner "Authorized access only. All activity is monitored."
```

### Paso 2: Configurar zonas e interfaces de red

Defina las zonas de seguridad y asigne interfaces:

```
set zone Trust network layer3 ethernet1/1
set zone Untrust network layer3 ethernet1/2
set zone DMZ network layer3 ethernet1/3
set zone Guest network layer3 ethernet1/4

set network interface ethernet ethernet1/1 layer3 ip 10.10.0.1/24
set network interface ethernet ethernet1/1 layer3 interface-management-profile allow-ping
set network interface ethernet ethernet1/2 layer3 dhcp-client

set network virtual-router default interface [ ethernet1/1 ethernet1/2 ethernet1/3 ethernet1/4 ]
```

### Paso 3: Configurar perfiles de protección de zona

Proteja contra ataques de reconocimiento y DoS a nivel de zona:

```
set network profiles zone-protection-profile Strict-ZP flood tcp-syn enable yes
set network profiles zone-protection-profile Strict-ZP flood tcp-syn alert-rate 100
set network profiles zone-protection-profile Strict-ZP flood tcp-syn activate-rate 500
set network profiles zone-protection-profile Strict-ZP flood tcp-syn maximal-rate 2000
set network profiles zone-protection-profile Strict-ZP flood tcp-syn syn-cookies enable yes

set network profiles zone-protection-profile Strict-ZP flood udp enable yes
set network profiles zone-protection-profile Strict-ZP flood icmp enable yes

set network profiles zone-protection-profile Strict-ZP scan 8003 action block-ip
set network profiles zone-protection-profile Strict-ZP scan 8003 interval 2
set network profiles zone-protection-profile Strict-ZP scan 8003 threshold 100
```

### Paso 4: Configurar perfiles de prevención de amenazas

Cree perfiles de antivirus, antispyware, protección contra vulnerabilidades y filtrado de URL:

```
# Anti-Spyware Profile
set profiles spyware Strict-AS botnet-domains lists default-paloalto-dns packet-capture single-packet
set profiles spyware Strict-AS botnet-domains sinkhole ipv4-address pan-sinkhole-default-ip
set profiles spyware Strict-AS rules Block-Critical severity critical action block-ip

# Vulnerability Protection Profile
set profiles vulnerability Strict-VP rules Block-Critical-High vendor-id any severity [ critical high ] action block-ip

# URL Filtering Profile
set profiles url-filtering Strict-URL credential-enforcement mode ip-user
set profiles url-filtering Strict-URL block [ command-and-control malware phishing ]
set profiles url-filtering Strict-URL alert [ hacking proxy-avoidance-and-anonymizers ]

# File Blocking Profile
set profiles file-blocking Strict-FB rules Block-Dangerous application any file-type [ bat exe msi ps1 vbs ] direction both action block

# WildFire Analysis Profile
set profiles wildfire-analysis Strict-WF rules Forward-All application any file-type any direction both analysis public-cloud
```

### Paso 5: Configurar descifrado SSL

Configure SSL Forward Proxy para la inspección de tráfico saliente:

```
# Generate Forward Trust CA certificate
request certificate generate certificate-name SSL-FP-CA algorithm RSA digest sha256 ca yes

# Create Decryption Profile
set profiles decryption Strict-Decrypt ssl-forward-proxy block-expired-certificate yes
set profiles decryption Strict-Decrypt ssl-forward-proxy block-untrusted-issuer yes
set profiles decryption Strict-Decrypt ssl-forward-proxy block-unknown-cert yes
set profiles decryption Strict-Decrypt ssl-forward-proxy restrict-cert-exts yes

# Create Decryption Policy
set rulebase decryption rules Decrypt-Outbound from Trust to Untrust source any destination any
set rulebase decryption rules Decrypt-Outbound action decrypt type ssl-forward-proxy
set rulebase decryption rules Decrypt-Outbound profile Strict-Decrypt

# Exclude sensitive categories (financial, healthcare)
set rulebase decryption rules No-Decrypt-Sensitive from Trust to Untrust
set rulebase decryption rules No-Decrypt-Sensitive category [ financial-services health-and-medicine ]
set rulebase decryption rules No-Decrypt-Sensitive action no-decrypt
```

### Paso 6: Construir políticas de seguridad

Cree políticas de seguridad conscientes de aplicaciones con perfiles de seguridad:

```
# Allow business applications from Trust to Internet
set rulebase security rules Allow-Business from Trust to Untrust
set rulebase security rules Allow-Business source-user any
set rulebase security rules Allow-Business application [ office365-enterprise salesforce-base slack-base zoom ]
set rulebase security rules Allow-Business service application-default
set rulebase security rules Allow-Business action allow
set rulebase security rules Allow-Business profile-setting group Strict-Security-Profiles

# Allow web browsing with URL filtering
set rulebase security rules Allow-Web from Trust to Untrust
set rulebase security rules Allow-Web application [ web-browsing ssl ]
set rulebase security rules Allow-Web action allow
set rulebase security rules Allow-Web profile-setting profiles url-filtering Strict-URL

# Block high-risk applications
set rulebase security rules Block-HighRisk from any to any
set rulebase security rules Block-HighRisk application [ bittorrent tor anonymizer ]
set rulebase security rules Block-HighRisk action deny
set rulebase security rules Block-HighRisk log-end yes

# Default deny rule (explicit)
set rulebase security rules Deny-All from any to any source any destination any
set rulebase security rules Deny-All application any service any action deny
set rulebase security rules Deny-All log-end yes
```

### Paso 7: Configurar registro e integración con SIEM

Reenvíe los registros a un SIEM para correlación:

```
# Configure Syslog Server Profile
set shared log-settings syslog SIEM-Server server SIEM transport UDP port 514 server 10.0.5.100
set shared log-settings syslog SIEM-Server server SIEM facility LOG_USER

# Configure Log Forwarding Profile
set shared log-settings profiles SIEM-Forward match-list Threats log-type threat
set shared log-settings profiles SIEM-Forward match-list Threats send-syslog SIEM-Server
set shared log-settings profiles SIEM-Forward match-list Traffic log-type traffic
set shared log-settings profiles SIEM-Forward match-list Traffic send-syslog SIEM-Server
set shared log-settings profiles SIEM-Forward match-list URL log-type url
set shared log-settings profiles SIEM-Forward match-list URL send-syslog SIEM-Server
```

## Validación y pruebas

1. **Auditoría de políticas** - Revise con `show running security-policy` y verifique si existen reglas sombreadas
2. **Verificación de tráfico** - Monitoree los registros de tráfico para comprobar la precisión de clasificación de aplicaciones
3. **Simulación de amenazas** - Utilice el archivo de prueba EICAR y URL maliciosas conocidas para validar los perfiles de amenazas
4. **Prueba de descifrado SSL** - Verifique que la cadena de certificados en el navegador coincida con la CA Forward Trust
5. **Prueba de protección de zona** - Ejecute una inundación SYN controlada para verificar la activación de cookies SYN
6. **Policy Optimizer** - Ejecute Policy Optimizer para identificar reglas restantes basadas en puertos

```bash
# Verify active sessions
show session all filter application web-browsing

# Check threat log entries
show log threat direction equal backward

# Verify App-ID classification
show running application-override

# Check system resources
show system resources
```

## Prácticas recomendadas

- **Mínimo privilegio** - Comience con denegar todo (`deny-all`) y permita explícitamente solo las aplicaciones necesarias
- **App-ID sobre puertos** - Reemplace las reglas basadas en puertos por reglas específicas por aplicación usando Policy Optimizer
- **Cobertura de descifrado** - Descifre al menos el 80% del tráfico SSL con las exclusiones de privacidad apropiadas
- **Grupos de perfiles de seguridad** - Aplique antivirus, antispyware, vulnerabilidades, filtrado de URL, bloqueo de archivos y WildFire como un grupo
- **Actualizaciones de firmas** - Habilite actualizaciones diarias automáticas de contenido para aplicaciones y amenazas
- **Configuración HA** - Despliegue en un par de alta disponibilidad activo/pasivo para entornos de producción
- **Validación antes de confirmar** - Valide siempre la configuración antes de aplicarla: `validate full`

## Referencias

- [Guía de administración de PAN-OS](https://docs.paloaltonetworks.com/pan-os)
- [Mejores prácticas para el despliegue de NGFW](https://docs.paloaltonetworks.com/best-practices)
- [Lista de verificación de mejores prácticas de firewalls de Palo Alto](https://www.paloaltonetworks.com/cyberpedia/firewall-best-practices)
- [NIST SP 800-41 Rev 1 - Directrices sobre firewalls y políticas](https://csrc.nist.gov/publications/detail/sp/800-41/rev-1/final)
