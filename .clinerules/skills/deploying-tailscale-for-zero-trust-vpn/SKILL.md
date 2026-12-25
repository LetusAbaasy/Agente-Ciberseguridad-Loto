---
name: despliegue-de-tailscale-para-vpn-zero-trust
description: Despliega y configura Tailscale (o Headscale autohospedado) como una VPN en malla de confianza cero basada en WireGuard, configurando ACLs conscientes de la identidad, nodos de salida, enrutadores de subred y MagicDNS para conectividad punto a punto cifrada. Úsala al reemplazar servidores VPN tradicionales por una red en malla autenticada por identidad o al aplicar listas granulares de control de acceso por dispositivo.
domain: ciberseguridad
subdomain: arquitectura-zero-trust
tags:
- zero-trust
- tailscale
- wireguard
- vpn-en-malla
- ztna
- punto-a-punto
- acl
- consciente-de-identidad
- headscale
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
- GV.PO-01
mitre_attack:
- T1133
- T1078
- T1021
- T1572
---

# Despliegue de Tailscale para VPN Zero Trust

## Descripción General

Tailscale es una VPN en malla de confianza cero construida sobre WireGuard que crea conexiones cifradas punto a punto entre dispositivos sin requerir servidores VPN tradicionales ni configuraciones de red complejas. Cada conexión en una red Tailscale (tailnet) está cifrada de extremo a extremo utilizando el framework de protocolo Noise de WireGuard con intercambio de claves Curve25519. Tailscale implementa redes de confianza cero autenticando cada solicitud de conexión mediante proveedores de identidad, aplicando Listas de Control de Acceso (ACLs) granulares y admitiendo funciones como nodos de salida (exit nodes), enrutadores de subred, MagicDNS y Tailscale SSH. Para organizaciones que prefieren infraestructura autohospedada, Headscale proporciona una implementación de código abierto del servidor de control de Tailscale.


## Cuándo Usar

- Al desplegar o configurar capacidades de Tailscale para VPN Zero Trust en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Prerrequisitos

- Proveedor de identidad (Okta, Azure AD, Google Workspace, GitHub o compatible con OIDC)
- Dispositivos con sistema operativo compatible (Linux, Windows, macOS, iOS, Android, FreeBSD)
- Acceso administrativo para configurar reglas de DNS y firewall
- Comprensión de los fundamentos del protocolo WireGuard
- Documentación de planificación de red para requisitos de enrutamiento de subred

## Arquitectura

```
                    Tailscale Coordination Server
                    (or self-hosted Headscale)
                           |
                    Key Distribution
                    & NAT Traversal
                           |
         +-----------------+-----------------+
         |                 |                 |
    +----+----+      +----+----+      +----+----+
    | Node A  |<---->| Node B  |<---->| Node C  |
    | (Linux) |      | (macOS) |      |(Windows)|
    +---------+      +---------+      +---------+
    WireGuard         WireGuard        WireGuard
    Encrypted         Encrypted        Encrypted
    P2P Tunnel        P2P Tunnel       P2P Tunnel

    Each node connects directly to every other node.
    DERP relay servers used only when direct P2P fails.
```

## Instalación y Configuración

### Instalación en Linux

```bash
# Add Tailscale repository and install
curl -fsSL https://tailscale.com/install.sh | sh

# Start Tailscale and authenticate
sudo tailscale up

# Check connection status
tailscale status

# View assigned IP address
tailscale ip -4
tailscale ip -6
```

### Instalación en Windows / macOS

```bash
# Windows: Download from https://tailscale.com/download/windows
# macOS: Install via Homebrew
brew install --cask tailscale

# Or download from https://tailscale.com/download/mac
```

### Despliegue en Docker

```yaml
# docker-compose.yml for Tailscale sidecar
services:
  tailscale:
    image: tailscale/tailscale:latest
    container_name: tailscale
    hostname: my-service
    environment:
      - TS_AUTHKEY=tskey-auth-xxxxx  # Pre-auth key
      - TS_STATE_DIR=/var/lib/tailscale
      - TS_EXTRA_ARGS=--advertise-tags=tag:container
    volumes:
      - tailscale-state:/var/lib/tailscale
      - /dev/net/tun:/dev/net/tun
    cap_add:
      - net_admin
      - sys_module
    restart: unless-stopped

volumes:
  tailscale-state:
```

### Despliegue en Kubernetes

```yaml
# Tailscale operator for Kubernetes
apiVersion: v1
kind: Secret
metadata:
  name: tailscale-auth
  namespace: tailscale
type: Opaque
stringData:
  TS_AUTHKEY: "tskey-auth-xxxxx"
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: tailscale
  namespace: tailscale
spec:
  selector:
    matchLabels:
      app: tailscale
  template:
    metadata:
      labels:
        app: tailscale
    spec:
      containers:
      - name: tailscale
        image: tailscale/tailscale:latest
        env:
        - name: TS_AUTHKEY
          valueFrom:
            secretKeyRef:
              name: tailscale-auth
              key: TS_AUTHKEY
        - name: TS_KUBE_SECRET
          value: tailscale-state
        - name: TS_USERSPACE
          value: "true"
        securityContext:
          capabilities:
            add: ["NET_ADMIN"]
```

## Listas de Control de Acceso (ACLs)

Las ACLs de Tailscale definen quién puede acceder a qué dentro de tu tailnet mediante un formato JSON declarativo. La política predeterminada es denegar todo (deny-all), lo que la convierte en confianza cero por diseño.

```json
{
  "acls": [
    // Engineering team can access development servers
    {
      "action": "accept",
      "src": ["group:engineering"],
      "dst": ["tag:dev-server:*"]
    },
    // SRE team can access production infrastructure
    {
      "action": "accept",
      "src": ["group:sre"],
      "dst": ["tag:production:22,443,8080"]
    },
    // Database access restricted to backend services
    {
      "action": "accept",
      "src": ["tag:backend"],
      "dst": ["tag:database:5432,3306,27017"]
    },
    // All employees can access internal tools
    {
      "action": "accept",
      "src": ["group:employees"],
      "dst": ["tag:internal-tools:443"]
    }
  ],

  "groups": {
    "group:engineering": ["user@company.com", "dev@company.com"],
    "group:sre": ["sre@company.com", "oncall@company.com"],
    "group:employees": ["autogroup:members"]
  },

  "tagOwners": {
    "tag:dev-server": ["group:engineering"],
    "tag:production": ["group:sre"],
    "tag:backend": ["group:sre"],
    "tag:database": ["group:sre"],
    "tag:internal-tools": ["group:sre"],
    "tag:container": ["group:sre"]
  },

  "ssh": [
    {
      "action": "check",
      "src": ["group:sre"],
      "dst": ["tag:production"],
      "users": ["root", "admin"]
    },
    {
      "action": "accept",
      "src": ["group:engineering"],
      "dst": ["tag:dev-server"],
      "users": ["autogroup:nonroot"]
    }
  ],

  "nodeAttrs": [
    {
      "target": ["autogroup:members"],
      "attr": ["funnel:deny"]
    }
  ]
}
```

## Nodos de Salida y Enrutamiento de Subred

### Configurar Nodo de Salida

```bash
# On the exit node machine
sudo tailscale up --advertise-exit-node

# On the client machine, use the exit node
sudo tailscale up --exit-node=<exit-node-ip>

# Verify exit node routing
curl ifconfig.me  # Should show exit node's public IP
```

### Configuración del Enrutador de Subred

```bash
# Advertise local subnets through Tailscale
sudo tailscale up --advertise-routes=10.0.0.0/24,192.168.1.0/24

# Enable IP forwarding on Linux
echo 'net.ipv4.ip_forward = 1' | sudo tee -a /etc/sysctl.conf
echo 'net.ipv6.conf.all.forwarding = 1' | sudo tee -a /etc/sysctl.conf
sudo sysctl -p

# Accept routes on client
sudo tailscale up --accept-routes
```

## Tailscale SSH (SSH Zero Trust)

Tailscale SSH reemplaza la gestión tradicional de claves SSH con acceso basado en identidad.

```bash
# Enable Tailscale SSH on a server
sudo tailscale up --ssh

# Connect using Tailscale SSH (no SSH keys needed)
ssh user@hostname  # Authenticates via Tailscale identity

# Session recording (audit logging)
# Configure in ACL policy:
# "ssh": [{"action": "check", "src": [...], "dst": [...], "users": [...]}]
# "check" action requires re-authentication and records sessions
```

## Configuración de MagicDNS

```bash
# MagicDNS is enabled by default in new tailnets
# Access devices by hostname instead of IP
ping my-server  # Resolves via MagicDNS

# Custom DNS configuration via admin console
# Split DNS: route specific domains to internal DNS servers
# Global nameservers: override default DNS resolution
```

## Autohospedado con Headscale

```bash
# Install Headscale (open-source Tailscale control server)
wget https://github.com/juanfont/headscale/releases/latest/download/headscale_linux_amd64
chmod +x headscale_linux_amd64
sudo mv headscale_linux_amd64 /usr/local/bin/headscale

# Create configuration
sudo mkdir -p /etc/headscale
sudo headscale generate config > /etc/headscale/config.yaml

# Edit config for your environment
# Key settings:
#   server_url: https://headscale.example.com
#   listen_addr: 0.0.0.0:8080
#   private_key_path: /etc/headscale/private.key
#   db_type: sqlite3
#   db_path: /var/lib/headscale/db.sqlite

# Start Headscale
sudo headscale serve

# Create user and pre-auth key
headscale users create myorg
headscale preauthkeys create --user myorg --reusable --expiration 24h

# Connect Tailscale client to Headscale
tailscale up --login-server https://headscale.example.com
```

## Endurecimiento de Seguridad

### Expiración y Rotación de Claves

```bash
# Set key expiry in admin console (default: 180 days)
# Force re-authentication periodically

# Disable key expiry for servers (use auth keys instead)
sudo tailscale up --authkey=tskey-auth-xxxxx

# Pre-auth keys for automated deployment
# Create ephemeral, single-use keys for CI/CD
```

### Autorización de Dispositivos

```json
{
  "nodeAttrs": [
    {
      "target": ["autogroup:members"],
      "attr": [
        "mullvad:deny",
        "funnel:deny"
      ]
    }
  ],
  "autoApprovers": {
    "routes": {
      "10.0.0.0/24": ["group:sre"],
      "192.168.0.0/16": ["group:sre"]
    },
    "exitNode": ["group:sre"]
  }
}
```

### Bloqueo de Red (Tailnet Lock)

```bash
# Initialize network lock with signing keys
tailscale lock init

# Add trusted signing keys
tailscale lock add nodekey:xxxxx

# All new nodes require signing before joining
# Prevents unauthorized nodes from joining the tailnet
```

## Monitoreo y Observabilidad

```bash
# View network status
tailscale status --json | jq '.Peer | to_entries[] | {name: .value.HostName, online: .value.Online, os: .value.OS}'

# Check connection quality
tailscale ping <peer-ip>

# View network map
tailscale netcheck

# Audit logs available in Tailscale admin console
# Integration with SIEM via webhook or API
```

## Patrones de Integración

### Integración con Service Mesh

```bash
# Tailscale as sidecar for service-to-service communication
# Each service gets a Tailscale identity
# ACLs enforce service-to-service access policies

# Example: API service can only reach database service
# ACL: tag:api -> tag:database:5432
```

### Integración con Pipelines CI/CD

```bash
# Use ephemeral auth keys in CI/CD
export TS_AUTHKEY=tskey-auth-xxxxx-ephemeral
tailscale up --authkey=$TS_AUTHKEY --hostname=ci-runner-$CI_JOB_ID

# Access internal resources during build/deploy
# Node automatically removed when container stops
```

## Referencias

- [Documentación de Tailscale](https://tailscale.com/kb/)
- [Cómo Funciona Tailscale](https://tailscale.com/blog/how-tailscale-works)
- [Documentación de ACL de Tailscale](https://tailscale.com/kb/1018/acls/)
- [Headscale - Servidor de Control de Código Abierto](https://github.com/juanfont/headscale)
- [Protocolo WireGuard](https://www.wireguard.com/protocol/)
- [Tailscale SSH](https://tailscale.com/kb/1193/tailscale-ssh/)
