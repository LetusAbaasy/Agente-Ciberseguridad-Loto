---
name: implementing-network-access-control-with-cisco-ise
description: Deploys Cisco Identity Services Engine (ISE) as a RADIUS policy server for 802.1X
  wired and wireless authentication, MAC Authentication Bypass, posture assessment,
  dynamic VLAN assignment, downloadable ACLs, and TrustSec Security Group Tags. Use
  when deploying enterprise NAC with ISE and Active Directory integration, enforcing
  endpoint posture compliance, or segmenting access with TrustSec instead of a
  generic 802.1X/PacketFence setup.
domain: cybersecurity
subdomain: network-security
tags:
- cisco-ise
- 802.1x
- nac
- radius
- network-access-control
- posture-assessment
- mab
- dynamic-vlan
- eap-tls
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
- T1027
---


# Implementing Red Control de acceso con Cisco ISE

## Descripci?n general

Cisco Identity Servicios Engine (ISE) provides centralized network access control mediante 802.1X authentication, MAC Autenticaci?n Bypass (MAB), posture assessment, y guest access management. ISE acts as a RADIUS policy server that evaluates authentication requests desde network devices (switches, wireless controllers) y returns authorization policies including VLAN assignments, downloadable ACLs (dACLs), y Seguridad Group Tags (SGTs). This skill covers deploying ISE para enterprise wired 802.1X authentication con Activo Directory integration, MAB fallback, posture compliance enforcement, y TrustSec segmentation.


## Cu?ndo utilizarlo

- When deploying o configuring implementing network access control con cisco ise capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Cisco ISE 3.1+ appliance o virtual machine (16 CPU cores, 64GB RAM minimum para production)
- Cisco switches con 802.1X support (Catalyst 9000 series recommended)
- Activo Directory domain con user y computer accounts
- PKI infrastructure para EAP-TLS certificate-based authentication
- DNS y NTP configured consistently across ISE nodes y network devices
- Supplicant software on endpoints (Windows native, AnyConnect NAM, o SecureW2)

## Core Concepts

### 802.1X Architecture

The 802.1X framework involves three components:

| Component | Rol | Example |
|-----------|------|---------|
| **Supplicant** | Client requesting network access | Windows 802.1X client, AnyConnect NAM |
| **Authenticator** | Red device controlling port access | Cisco Catalyst switch |
| **Autenticaci?n Servidor** | Pol?tica decision engine | Cisco ISE (RADIUS) |

### Autenticaci?n Flow

```
1. Endpoint connects to switch port
2. Switch sends EAP-Request/Identity to endpoint
3. Endpoint responds with EAP-Response/Identity
4. Switch forwards credentials to ISE via RADIUS Access-Request
5. ISE authenticates against AD/LDAP/internal store
6. ISE evaluates authorization policy
7. ISE returns RADIUS Access-Accept with attributes (VLAN, dACL, SGT)
8. Switch enforces authorization on the port
```

### Autenticaci?n Methods

| Method | Use Case | Seguridad Level |
|--------|----------|---------------|
| EAP-TLS | Certificate-based, highest security | Alta |
| PEAP-MSCHAPv2 | Username/password via AD | Media |
| EAP-FAST | Cisco proprietary, fast reauthentication | Media |
| MAB | Non-802.1X devices (printers, IP phones) | Baja |

## Workflow

### Step 1: Configure ISE para Activo Directory Integration

Navigate to **Administration > Identity Management > Externa Identity Or?genes > Activo Directory**:

1. Add AD join point con domain name (e.g., `corp.example.com`)
2. Provide domain admin credentials para ISE machine account
3. Join ISE to el domain
4. Select AD groups para authorization policies:
   - `Domain Users` - Standard employee access
   - `Domain Computers` - Machine authentication
   - `IT-Admins` - Privileged access
   - `BYOD-Users` - Personal device access

### Step 2: Configure Red Dispositivos in ISE

Navigate to **Administration > Red Resources > Red Dispositivos**:

```
Name: SW-ACCESS-01
IP Address: 10.0.1.1/32
RADIUS Shared Secret: C0mpl3x$3cretKey!
SNMP Settings: v2c, community string
Device Type: Cisco Switches
Location: Building-A-Floor-1
```

Crear a Red Dispositivo Group hierarchy:
```
Device Type:
  ├── Cisco Switches
  │   ├── Access Layer
  │   └── Distribution Layer
  └── Wireless Controllers
Location:
  ├── Building-A
  └── Building-B
```

### Step 3: Configure Switch para 802.1X

Apply this configuration to el access switch:

```
! Enable AAA
aaa new-model
aaa authentication dot1x default group radius
aaa authorization network default group radius
aaa accounting dot1x default start-stop group radius
aaa accounting update newinfo periodic 2880

! Configure RADIUS server
radius server ISE-PRIMARY
 address ipv4 10.0.5.10 auth-port 1812 acct-port 1813
 key 0 C0mpl3x$3cretKey!
 automate-tester username radius-test probe-on

radius server ISE-SECONDARY
 address ipv4 10.0.5.11 auth-port 1812 acct-port 1813
 key 0 C0mpl3x$3cretKey!
 automate-tester username radius-test probe-on

aaa group server radius ISE-GROUP
 server name ISE-PRIMARY
 server name ISE-SECONDARY
 deadtime 15
 ip radius source-interface Loopback0

! Enable 802.1X globally
dot1x system-auth-control

! Enable RADIUS CoA (Change of Authorization)
aaa server radius dynamic-author
 client 10.0.5.10 server-key C0mpl3x$3cretKey!
 client 10.0.5.11 server-key C0mpl3x$3cretKey!

! Enable device tracking for IP-to-MAC mapping
device-tracking tracking auto-source

! Configure access port template
interface range GigabitEthernet1/0/1-48
 description 802.1X Access Port
 switchport mode access
 switchport access vlan 100

 ! Authentication settings
 authentication host-mode multi-auth
 authentication order dot1x mab
 authentication priority dot1x mab
 authentication port-control auto
 authentication periodic
 authentication timer reauthenticate server
 authentication timer inactivity server dynamic
 authentication violation restrict

 ! 802.1X settings
 dot1x pae authenticator
 dot1x timeout tx-period 10
 dot1x max-reauth-req 2

 ! MAB fallback
 mab

 ! Enable spanning-tree portfast (required for timely auth)
 spanning-tree portfast

 ! Apply pre-auth ACL
 ip access-group PRE-AUTH-ACL in

! Pre-authentication ACL (allow DHCP, DNS, ISE portal)
ip access-list extended PRE-AUTH-ACL
 permit udp any any eq 67
 permit udp any any eq 68
 permit udp any any eq 53
 permit tcp any host 10.0.5.10 eq 8443
 permit tcp any host 10.0.5.11 eq 8443
 deny ip any any
```

### Step 4: Configure ISE Autenticaci?n Pol?tica

Navigate to **Pol?tica > Pol?tica Sets**:

**Autenticaci?n Pol?tica:**

| Rule Name | Condition | Allowed Protocols | Identity Origen |
|-----------|-----------|-------------------|-----------------|
| Dot1X-EAP-TLS | Radius:EAP-Type EQUALS EAP-TLS | EAP-TLS | AD con Certificate |
| Dot1X-PEAP | Radius:EAP-Type EQUALS PEAP | PEAP-MSCHAPv2 | Activo Directory |
| MAB | Radius:Servicio-Type EQUALS Call-Comprobar | MAB Lookup | Interna Puntos finales |
| Default | Default | Default | Deny Acceso |

### Step 5: Configure ISE Autorizaci?n Pol?tica

**Autorizaci?n Pol?tica:**

| Rule Name | Condition | Autorizaci?n Profile |
|-----------|-----------|----------------------|
| IT-Admin-Wired | AD:Group EQUALS IT-Admins AND Dot1X | VLAN10-FullAccess |
| Employee-Compliant | AD:Group EQUALS Dominio Usuarios AND Posture:Compliant | VLAN100-Corporate |
| Employee-NonCompliant | AD:Group EQUALS Dominio Usuarios AND Posture:NonCompliant | VLAN200-Remediaci?n |
| Printer-MAB | EndpointIdentityGroup EQUALS Printers | VLAN150-Printers |
| IP-Phone-MAB | EndpointIdentityGroup EQUALS IP-Phones | VLAN50-Voice |
| BYOD-Onboarding | AD:Group EQUALS BYOD-Usuarios AND !Registered | BYOD-Portal-Redirect |
| Guest-Acceso | GuestEndpointGroup EQUALS GuestEndpoints | VLAN300-Guest |
| Default | Default | DenyAccess |

**Autorizaci?n Profiles:**

```
Profile: VLAN100-Corporate
  VLAN: 100
  dACL: PERMIT_ALL
  SGT: Employees (0x0005)
  Reauthentication Timer: 28800

Profile: VLAN200-Remediation
  VLAN: 200
  dACL: REMEDIATION-ACL (allow only remediation server access)
  Web Redirection: Posture Discovery
  Reauthentication Timer: 300

Profile: DenyAccess
  Access Type: ACCESS_REJECT
```

### Step 6: Configure Posture Evaluaci?n

Navigate to **Work Centers > Posture**:

**Posture Conditions:**
```
- Windows Firewall Enabled (Registry check)
- Antivirus Running and Updated (AV compound condition)
- OS Patch Level Current (Windows Update check)
- Disk Encryption Enabled (BitLocker check)
```

**Posture Requisitos:**
```
Requirement: Corporate-Windows-Compliance
  OS: Windows All
  Conditions: Windows Firewall AND Antivirus AND OS Patches
  Remediation: Auto-remediate with AnyConnect ISE Posture Module
```

**Posture Pol?tica:**
```
Rule: Windows-Endpoints
  Identity Group: Any
  OS: Windows All
  Requirement: Corporate-Windows-Compliance
```

### Step 7: Configure TrustSec Segmentation

Habilitar SGT-based segmentation:

```
! On switch - enable CTS
cts credentials id SW-ACCESS-01 password CtsP@ss
cts role-based enforcement
cts role-based sgt-map 10.0.100.0/24 sgt 5

! Download SGT policy from ISE
cts role-based permissions
```

ISE TrustSec Matrix (SGACL):

| Origen SGT | Destination SGT | Pol?tica |
|------------|----------------|--------|
| Employees (5) | Servers (10) | Permit_HTTP_HTTPS |
| Employees (5) | PCI_Zone (15) | Deny_All |
| IT-Admins (3) | Servers (10) | Permit_All |
| Guest (7) | Internet (99) | Permit_HTTP_HTTPS |
| Guest (7) | Servers (10) | Deny_All |

## Troubleshooting

```bash
# On switch - verify authentication status
show authentication sessions
show authentication sessions interface Gi1/0/1 details
show dot1x all

# Check RADIUS connectivity
test aaa server radius ISE-PRIMARY username testuser password testpass

# On ISE - check live logs
# Navigate to Operations > RADIUS > Live Logs
# Filter by MAC address or username
# Review Authentication Details for failure reason

# Common failure reasons:
# 12514 - EAP-TLS handshake failed (certificate issue)
# 22056 - Subject not found in identity store
# 24408 - User not found in Active Directory
# 24454 - User password expired
```

## Best Practices

- **Monitor Mode First** - Deploy in monitor mode (open authentication) antes closed mode enforcement
- **Baja-Impact Mode** - Use `authentication open` con pre-auth dACLs para gradual rollout
- **MAB Database** - Pre-populate endpoint database con known MAC addresses para printers, phones
- **Profiling** - Habilitar ISE profiling to automatically classify endpoints by type
- **CoA Support** - Ensure Change of Autorizaci?n is configured para dynamic policy updates
- **Alta Availability** - Deploy ISE in a Primary/Secondary node pair con PAN failover
- **Certificate Infrastructure** - Use machine certificates para EAP-TLS para strongest authentication

## Referencias

- [Cisco ISE Admin Guide 3.1](https://www.cisco.com/c/en/us/td/docs/security/ise/3-1/admin_guide/b_ise_admin_3_1.html)
- [Cisco 802.1X Design Guide](https://www.cisco.com/c/en/us/support/docs/lan-switching/8021x/214843-guide-ieee-802-1x-deployment-with-cisco.html)
- [CiscoLive ISE Deployment Guide 2025](https://www.ciscolive.com/c/dam/r/ciscolive/emea/docs/2025/pdf/BRKSEC-2660.pdf)
- [Cisco ISE Wired 802.1X Configuraci?n](https://www.networkcomputing.com/network-security/cisco-ise-wired-802-1x-configuration)
