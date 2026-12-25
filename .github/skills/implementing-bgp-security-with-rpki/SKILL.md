---
name: implementing-bgp-security-with-rpki
description: Implementa la validación de origen de rutas BGP basada en RPKI creando
  Autorizaciones de Origen de Ruta (ROAs) en los RIR (ARIN, RIPE, APNIC, AFRINIC,
  LACNIC), desplegando software validador (Routinator, FORT, OctoRPKI) y configurando
  el protocolo RPKI-to-Router y políticas de aceptación/rechazo ROV en routers Cisco
  IOS-XE y Juniper Junos. Usar al endurecer BGP contra secuestro o filtraciones de
  rutas, o al configurar políticas de filtrado ROV en routers de producción.
domain: cybersecurity
subdomain: network-security
tags:
- bgp
- rpki
- route-origin-validation
- rov
- roa
- route-hijacking
- internet-routing
- bgp-security
- prefix-hijack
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
---

# Implementar Seguridad BGP con RPKI

## Descripción General

La Infraestructura de Clave Pública de Recursos (RPKI) proporciona validación criptográfica de los orígenes de rutas BGP para prevenir el secuestro de rutas (route hijacking) y filtraciones accidentales. RPKI permite a los operadores de red crear Autorizaciones de Origen de Ruta (ROAs) que declaran qué Sistemas Autónomos (AS) están autorizados para originar prefijos IP específicos. Los routers BGP validan los anuncios de ruta recibidos frente a los datos RPKI mediante Validación de Origen de Ruta (ROV), rechazando rutas con orígenes inválidos. Esta habilidad cubre la creación de ROAs en Registros Regionales de Internet (RIR), el despliegue de validadores RPKI, la configuración de ROV en routers Cisco IOS-XE y Juniper Junos y la implementación de políticas de filtrado BGP según el estado de validación RPKI.


## Cuándo Usar

- Al desplegar o configurar capacidades de seguridad BGP con RPKI en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Espacio de direcciones IP asignado por un RIR (ARIN, RIPE, APNIC, AFRINIC, LACNIC)
- Acceso al portal de miembros del RIR para crear ROAs
- Routers BGP (Cisco IOS-XE 16.x+, Juniper Junos 12.2+ o similar)
- Servidor Linux para validador/caché RPKI (Routinator, FORT u OctoRPKI)
- Comprensión de enrutamiento BGP y conceptos de AS path

## Conceptos Clave

### Arquitectura RPKI

```
┌──────────────────────────────────────────────┐
│           Regional Internet Registries        │
│    (ARIN, RIPE, APNIC, AFRINIC, LACNIC)      │
│                                               │
│  ┌─────────────────────────────────────────┐  │
│  │  Trust Anchor (Root CA Certificate)      │  │
│  │  ├── CA Certificate (ISP/Organization)   │  │
│  │  │   ├── ROA: AS64512 → 198.51.100.0/24 │  │
│  │  │   └── ROA: AS64512 → 2001:db8::/32   │  │
│  │  └── CA Certificate (Another Org)        │  │
│  │      └── ROA: AS64513 → 203.0.113.0/24  │  │
│  └─────────────────────────────────────────┘  │
└──────────────────────────────────────────────┘
                     │ rsync/RRDP
                     ▼
         ┌──────────────────────┐
         │  RPKI Validator/Cache │  (Routinator, FORT, OctoRPKI)
         │  Validates ROAs       │
         │  Serves VRPs to RTR   │
         └──────────────────────┘
                     │ RTR Protocol (TCP 8323)
                     ▼
         ┌──────────────────────┐
         │  BGP Router           │
         │  Performs ROV          │
         │  Applies policy:      │
         │   Valid → Accept      │
         │   Invalid → Reject    │
         │   NotFound → Accept   │
         └──────────────────────┘
```

### Estados de Validación RPKI

| Estado | Significado | Acción Recomendada |
|--------|-------------|--------------------|
| **Valid** | Existe ROA; AS de origen y prefijo coinciden | Aceptar ruta (preferir) |
| **Invalid** | Existe ROA, pero el AS de origen o longitud de prefijo no coinciden | Rechazar ruta |
| **NotFound** | Ningún ROA cubre este prefijo | Aceptar (pero con menor preferencia) |

### Autorización de Origen de Ruta (ROA)

Una ROA es un objeto firmado que declara:
- **Prefijo**: El rango de direcciones IP (p. ej., 198.51.100.0/24)
- **AS de Origen**: El AS autorizado para originar este prefijo (p. ej., AS64512)
- **Longitud Máxima**: Longitud máxima del prefijo que puede anunciarse (p. ej., /24)

## Flujo de Trabajo

### Paso 1: Crear ROAs en tu RIR

**ARIN (Norteamérica):**
1. Iniciar sesión en el portal ARIN Online
2. Navegar a Routing Security > Route Origin Authorizations
3. Crear ROA:
   - Prefijo: 198.51.100.0/24
   - AS de Origen: AS64512
   - Longitud Máxima: /24 (igual a la longitud del prefijo para evitar secuestro de subprefijos)
4. Firmar y enviar

**RIPE NCC (Europa):**
1. Iniciar sesión en el LIR Portal de RIPE NCC
2. Navegar a Certification (RPKI) > ROAs
3. Crear ROA con prefijo, AS de origen y longitud máxima de prefijo

### Paso 2: Desplegar Validador RPKI (Routinator)

```bash
# Install Routinator on Ubuntu
sudo apt install -y routinator

# Or install via Cargo (Rust)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo install routinator

# Initialize Routinator (accept TALs)
routinator init --accept-arin-rpa

# Start Routinator in RTR server mode
routinator server \
  --rtr 0.0.0.0:8323 \
  --http 0.0.0.0:8080 \
  --refresh 600 \
  --retry 60 \
  --expire 7200

# Run as systemd service
cat > /etc/systemd/system/routinator.service << 'SYSTEMD'
[Unit]
Description=Routinator RPKI Validator
After=network.target

[Service]
Type=simple
User=routinator
ExecStart=/usr/bin/routinator server --rtr 0.0.0.0:8323 --http 0.0.0.0:8080
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
SYSTEMD

sudo systemctl enable routinator
sudo systemctl start routinator

# Verify Routinator is serving data
curl http://localhost:8080/api/v1/status
curl http://localhost:8080/api/v1/validity/AS64512/198.51.100.0/24

# View Validated ROA Payloads (VRPs)
routinator vrps --format json | head -50
```

### Paso 3: Configurar ROV en Cisco IOS-XE

```
! Configure RPKI cache server connection
router bgp 64512
 bgp rpki server tcp 10.0.5.50 port 8323 refresh 600

! Verify RPKI session
show bgp rpki server
show bgp rpki table

! Create route-map for RPKI-based filtering
route-map RPKI-FILTER permit 10
 match rpki valid
 set local-preference 200

route-map RPKI-FILTER permit 20
 match rpki not-found
 set local-preference 100

route-map RPKI-FILTER deny 30
 match rpki invalid

! Apply to BGP neighbors
router bgp 64512
 address-family ipv4 unicast
  neighbor 198.51.100.1 route-map RPKI-FILTER in
  neighbor 203.0.113.1 route-map RPKI-FILTER in

 address-family ipv6 unicast
  neighbor 2001:db8::1 route-map RPKI-FILTER in

! Verify ROV operation
show bgp ipv4 unicast rpki validation
show bgp ipv4 unicast 198.51.100.0/24
show ip bgp rpki table
show ip bgp neighbors 198.51.100.1 rpki state
```

### Paso 4: Configurar ROV en Juniper Junos

```
# Configure RPKI cache connection
set routing-options validation group RPKI-VALIDATORS session 10.0.5.50 port 8323
set routing-options validation group RPKI-VALIDATORS session 10.0.5.50 refresh-time 600
set routing-options validation group RPKI-VALIDATORS session 10.0.5.50 hold-time 7200
set routing-options validation group RPKI-VALIDATORS session 10.0.5.50 record-lifetime 7200

# Create validation policy
set policy-options policy-statement RPKI-POLICY term valid from validation-database valid
set policy-options policy-statement RPKI-POLICY term valid then validation-state valid
set policy-options policy-statement RPKI-POLICY term valid then local-preference 200
set policy-options policy-statement RPKI-POLICY term valid then accept

set policy-options policy-statement RPKI-POLICY term invalid from validation-database invalid
set policy-options policy-statement RPKI-POLICY term invalid then validation-state invalid
set policy-options policy-statement RPKI-POLICY term invalid then reject

set policy-options policy-statement RPKI-POLICY term unknown from validation-database unknown
set policy-options policy-statement RPKI-POLICY term unknown then validation-state unknown
set policy-options policy-statement RPKI-POLICY term unknown then local-preference 100
set policy-options policy-statement RPKI-POLICY term unknown then accept

# Apply to BGP peers
set protocols bgp group TRANSIT import RPKI-POLICY
set protocols bgp group PEERS import RPKI-POLICY

# Verify
show validation session
show validation database
show validation statistics
show route validation-state invalid
```

### Paso 5: Monitorear el Despliegue RPKI

```python
#!/usr/bin/env python3
"""Monitor RPKI ROV deployment health and coverage statistics."""

import json
import sys
import urllib.request


class RPKIMonitor:
    def __init__(self, routinator_url: str = "http://localhost:8080"):
        self.routinator_url = routinator_url

    def get_status(self) -> dict:
        """Get Routinator server status."""
        url = f"{self.routinator_url}/api/v1/status"
        try:
            with urllib.request.urlopen(url) as resp:
                return json.loads(resp.read())
        except Exception as e:
            print(f"Error connecting to Routinator: {e}")
            return {}

    def check_validity(self, asn: int, prefix: str) -> dict:
        """Check RPKI validity of a prefix/origin pair."""
        url = f"{self.routinator_url}/api/v1/validity/AS{asn}/{prefix}"
        try:
            with urllib.request.urlopen(url) as resp:
                return json.loads(resp.read())
        except Exception as e:
            return {"error": str(e)}

    def get_vrp_count(self) -> int:
        """Get total number of Validated ROA Payloads."""
        status = self.get_status()
        return status.get("vrpsCount", 0)

    def report(self, prefixes_to_check: list):
        """Generate RPKI monitoring report."""
        status = self.get_status()

        print(f"\n{'='*60}")
        print("RPKI MONITORING REPORT")
        print(f"{'='*60}")
        print(f"\nRoutinator Status:")
        print(f"  Version: {status.get('version', 'Unknown')}")
        print(f"  VRPs Total: {status.get('vrpsCount', 'N/A')}")
        print(f"  Last Update: {status.get('lastUpdateDone', 'N/A')}")

        if prefixes_to_check:
            print(f"\nPrefix Validity Checks:")
            for asn, prefix in prefixes_to_check:
                result = self.check_validity(asn, prefix)
                validity = result.get("validated_route", {}).get(
                    "validity", {}).get("state", "error")
                print(f"  AS{asn} -> {prefix}: {validity.upper()}")


if __name__ == "__main__":
    monitor = RPKIMonitor()

    # Check own prefixes
    own_prefixes = [
        (64512, "198.51.100.0/24"),
    ]

    monitor.report(own_prefixes)
```

## Mejores Prácticas

- **Crear ROAs para Todos los Prefijos** - Firma ROAs para cada prefijo que anuncie tu organización
- **Longitud Máxima = Longitud de Prefijo** - Configura max-length igual a la longitud del prefijo anunciado para evitar secuestro de subprefijos
- **Validador Dual** - Ejecuta dos validadores RPKI independientes para redundancia
- **Política Blanda Primero** - Comienza registrando rutas RPKI inválidas antes de descartarlas
- **Monitorear Vencimiento de ROA** - Configura alertas para certificados ROA próximos a expirar
- **Coordinar con Proveedores Upstream** - Notifica a los proveedores de tránsito sobre tu despliegue RPKI
- **Probar con Looking Glass** - Verifica que tus ROAs sean visibles usando validadores RPKI públicos

## Referencias

- [RPKI Documentation](https://rpki.readthedocs.io/en/latest/)
- [Cloudflare RPKI Blog](https://blog.cloudflare.com/rpki/)
- [NLnet Labs Routinator](https://www.nlnetlabs.nl/projects/rpki/routinator/)
- [RIPE NCC RPKI Dashboard](https://rpki.ripe.net/)
- [RFC 6480 - RPKI Architecture](https://www.rfc-editor.org/rfc/rfc6480)
- [RFC 6811 - BGP Origin AS Validation](https://www.rfc-editor.org/rfc/rfc6811)
