---
name: implementacion-de-segmentacion-de-red-con-zonas-de-firewall
description: Diseña e implementa segmentación de red utilizando zonas de seguridad de firewall,
  VLAN, ACL entre zonas y microsegmentación a nivel de carga de trabajo para restringir el
  movimiento lateral este-oeste y aplicar acceso de mínimo privilegio. Usar al diseñar zonas de
  seguridad, redactar políticas de firewall entre zonas o cumplir requisitos de segmentación de
  PCI DSS, HIPAA, NIST 800-53 o confianza cero para entornos de red dinámicos o tradicionales.
domain: cybersecurity
subdomain: network-security
tags:
- segmentacion-de-red
- zonas-de-firewall
- vlan
- microsegmentacion
- movimiento-lateral
- confianza-cero
- acl
- trafico-este-oeste
- pci-dss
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
- T1021
---

# Implementación de segmentación de red con zonas de firewall

## Descripción general

La segmentación de red divide una red plana en zonas de seguridad aisladas con límites aplicados por firewall para contener brechas, restringir el movimiento lateral y aplicar acceso de mínimo privilegio entre cargas de trabajo. La segmentación es un control fundamental requerido por PCI DSS, HIPAA, NIST 800-53 y las arquitecturas de confianza cero. La segmentación moderna combina enfoques tradicionales basados en VLAN con microsegmentación a nivel de carga de trabajo para un control granular del tráfico este-oeste. Esta habilidad cubre el diseño de arquitecturas de zonas, la configuración de políticas de firewall entre zonas, la implementación de segmentación VLAN en switches y el despliegue de microsegmentación para entornos dinámicos.

## Cuándo usarlo

- Al implementar o configurar capacidades de segmentación de red con zonas de firewall en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Documentación de topología de red con inventario de activos
- Firewall compatible con políticas basadas en zonas (Palo Alto, Fortinet, Cisco Firepower)
- Switches administrados con soporte VLAN (troncales 802.1Q)
- Documentación de flujos de tráfico o datos NetFlow para análisis de línea base
- Requisitos de cumplimiento (alcance PCI DSS, límites de ePHI bajo HIPAA)

## Conceptos clave

### Niveles de arquitectura de zonas

| Zona | Nivel de confianza | Ejemplos | Política de acceso |
|------|--------------------|----------|--------------------|
| **Internet** | Ninguno | Internet público | Denegación predeterminada de entrada |
| **DMZ** | Bajo | Servidores web, relés de correo, DNS | Entrada limitada, salida restringida |
| **Guest** | Bajo | Wi-Fi de invitados, red de visitantes | Solo Internet, sin acceso interno |
| **Corporate** | Medio | Estaciones de trabajo, impresoras | Acceso controlado a recursos internos |
| **Server/Data Center** | Alto | Servidores de aplicaciones, bases de datos | ACL estrictas, acceso administrativo limitado |
| **PCI CDE** | Crítico | Sistemas de pago, datos de tarjetas | Aislamiento conforme a PCI DSS |
| **Management** | Crítico | Dispositivos de red, hipervisores, IPMI | Altamente restringido, solo mediante servidor puente |
| **OT/SCADA** | Crítico | Sistemas de control industrial | Aislado físicamente (air-gapped) o con firewall estricto |

### Enfoques de segmentación

| Enfoque | Alcance | Granularidad | Caso de uso |
|---------|---------|--------------|-------------|
| **Segmentación VLAN** | Capa 2 | Nivel de subred | Separación por departamento, aislamiento de invitados |
| **Zonas de firewall** | Capa 3-7 | Zona a zona | Aplicación de políticas entre zonas |
| **ACL en routers** | Capa 3-4 | Subred/puerto | Filtrado rápido en límites de enrutamiento |
| **Microsegmentación** | Capa 3-7 | Nivel de carga de trabajo | Confianza cero, entornos de contenedores |
| **SGT/TrustSec** | Capa 2-7 | Basado en etiquetas | Segmentación basada en identidad |

## Flujo de trabajo

### Paso 1: Mapear flujos de tráfico y definir zonas

Antes de implementar la segmentación, capture la línea base del tráfico:

```bash
# Capture NetFlow data to understand existing traffic patterns
nfdump -R /var/cache/nfdump/ -s srcip/bytes -n 50

# Identify east-west traffic between subnets
nfdump -R /var/cache/nfdump/ -s record/bytes \
  'src net 10.0.0.0/8 and dst net 10.0.0.0/8' -n 100

# Map application dependencies
# Document which servers need to communicate with which other servers
```

### Paso 2: Configurar VLAN en switches

```
! Core switch VLAN configuration
vlan 10
 name Management
vlan 20
 name Corporate-Users
vlan 30
 name Servers
vlan 40
 name PCI-CDE
vlan 50
 name Guest
vlan 60
 name DMZ
vlan 99
 name Native-Unused

! Trunk port to firewall
interface GigabitEthernet1/0/1
 description Trunk-to-Firewall
 switchport trunk encapsulation dot1q
 switchport mode trunk
 switchport trunk allowed vlan 10,20,30,40,50,60
 switchport trunk native vlan 99
 switchport nonegotiate

! Access port for corporate users
interface range GigabitEthernet1/0/2-24
 switchport mode access
 switchport access vlan 20
 spanning-tree portfast

! Access port for servers
interface range GigabitEthernet1/0/25-36
 switchport mode access
 switchport access vlan 30

! Prevent VLAN hopping
interface range GigabitEthernet1/0/37-48
 switchport mode access
 switchport access vlan 99
 shutdown
```

### Paso 3: Configurar políticas de zona de firewall

**Política basada en zonas de Palo Alto:**

```
# Define zones on firewall sub-interfaces
set network interface ethernet ethernet1/1 layer3 units ethernet1/1.10 tag 10 ip 10.0.10.1/24
set network interface ethernet ethernet1/1 layer3 units ethernet1/1.20 tag 20 ip 10.0.20.1/24
set network interface ethernet ethernet1/1 layer3 units ethernet1/1.30 tag 30 ip 10.0.30.1/24
set network interface ethernet ethernet1/1 layer3 units ethernet1/1.40 tag 40 ip 10.0.40.1/24

set zone Management network layer3 ethernet1/1.10
set zone Corporate network layer3 ethernet1/1.20
set zone Servers network layer3 ethernet1/1.30
set zone PCI-CDE network layer3 ethernet1/1.40

# Inter-zone policies (deny by default, explicitly allow)

# Corporate -> Servers (only specific apps)
set rulebase security rules Corp-to-Servers from Corporate to Servers
set rulebase security rules Corp-to-Servers application [ web-browsing ssl dns smtp ]
set rulebase security rules Corp-to-Servers action allow
set rulebase security rules Corp-to-Servers profile-setting group Standard-Profiles

# Corporate -> PCI (DENY)
set rulebase security rules Corp-to-PCI from Corporate to PCI-CDE
set rulebase security rules Corp-to-PCI action deny log-end yes

# Servers -> PCI (only payment processing)
set rulebase security rules Servers-to-PCI from Servers to PCI-CDE
set rulebase security rules Servers-to-PCI source [ 10.0.30.10 ]
set rulebase security rules Servers-to-PCI destination [ 10.0.40.10 ]
set rulebase security rules Servers-to-PCI application [ ssl ]
set rulebase security rules Servers-to-PCI service service-https
set rulebase security rules Servers-to-PCI action allow

# Management -> All (admin access via jump box)
set rulebase security rules Mgmt-Admin from Management to [ Servers PCI-CDE ]
set rulebase security rules Mgmt-Admin source [ 10.0.10.50 ]
set rulebase security rules Mgmt-Admin application [ ssh rdp ]
set rulebase security rules Mgmt-Admin source-user [ admin-group ]
set rulebase security rules Mgmt-Admin action allow

# Intra-zone deny (prevent lateral movement within zone)
set rulebase security rules Deny-Intrazone from Corporate to Corporate
set rulebase security rules Deny-Intrazone action deny log-end yes

# Default deny all
set rulebase security rules Deny-All from any to any
set rulebase security rules Deny-All action deny log-end yes
```

### Paso 4: Implementar ACL de enrutamiento inter-VLAN

Para filtrado adicional de capa 3 en el router/switch L3:

```
! ACL: Corporate can only reach specific server ports
ip access-list extended CORP-TO-SERVERS
 permit tcp 10.0.20.0 0.0.0.255 10.0.30.0 0.0.0.255 eq 80
 permit tcp 10.0.20.0 0.0.0.255 10.0.30.0 0.0.0.255 eq 443
 permit tcp 10.0.20.0 0.0.0.255 10.0.30.0 0.0.0.255 eq 25
 permit udp 10.0.20.0 0.0.0.255 10.0.30.10 0.0.0.0 eq 53
 deny ip 10.0.20.0 0.0.0.255 10.0.30.0 0.0.0.255 log

! ACL: PCI CDE isolation
ip access-list extended PCI-ISOLATION
 permit tcp host 10.0.30.10 host 10.0.40.10 eq 443
 permit tcp 10.0.10.50 0.0.0.0 10.0.40.0 0.0.0.255 eq 22
 deny ip any 10.0.40.0 0.0.0.255 log

! Apply ACLs to VLAN interfaces
interface Vlan20
 ip address 10.0.20.1 255.255.255.0
 ip access-group CORP-TO-SERVERS out

interface Vlan40
 ip address 10.0.40.1 255.255.255.0
 ip access-group PCI-ISOLATION in
```

### Paso 5: Validar la segmentación

```python
#!/usr/bin/env python3
"""Network segmentation validation - tests connectivity between zones."""

import subprocess
import sys
import json
from datetime import datetime


class SegmentationValidator:
    """Test network segmentation controls between zones."""

    def __init__(self):
        self.results = []

    def test_connectivity(self, src_desc: str, dst_ip: str, port: int,
                          protocol: str = "tcp", expected: str = "blocked"):
        """Test if connectivity exists between source and destination."""
        try:
            if protocol == "tcp":
                cmd = ["nc", "-z", "-w", "3", dst_ip, str(port)]
            elif protocol == "udp":
                cmd = ["nc", "-z", "-u", "-w", "3", dst_ip, str(port)]
            elif protocol == "icmp":
                cmd = ["ping", "-c", "1", "-W", "3", dst_ip]
            else:
                return

            result = subprocess.run(cmd, capture_output=True, timeout=5)
            actual = "open" if result.returncode == 0 else "blocked"

        except subprocess.TimeoutExpired:
            actual = "blocked"
        except FileNotFoundError:
            actual = "error"

        status = "PASS" if actual == expected else "FAIL"

        self.results.append({
            "source": src_desc,
            "destination": f"{dst_ip}:{port}/{protocol}",
            "expected": expected,
            "actual": actual,
            "status": status,
        })

        symbol = "[+]" if status == "PASS" else "[!]"
        print(f"  {symbol} {src_desc} -> {dst_ip}:{port}/{protocol} "
              f"| Expected: {expected} | Actual: {actual} | {status}")

    def run_validation(self):
        """Run segmentation validation tests."""
        print(f"\n{'='*70}")
        print("NETWORK SEGMENTATION VALIDATION")
        print(f"{'='*70}")
        print(f"Date: {datetime.now().isoformat()}\n")

        # Tests that SHOULD be blocked
        print("[*] Testing controls that should BLOCK traffic:")
        self.test_connectivity("Corporate", "10.0.40.10", 443, "tcp", "blocked")
        self.test_connectivity("Corporate", "10.0.40.10", 22, "tcp", "blocked")
        self.test_connectivity("Guest", "10.0.30.10", 80, "tcp", "blocked")
        self.test_connectivity("Guest", "10.0.20.1", 0, "icmp", "blocked")

        # Tests that SHOULD be allowed
        print("\n[*] Testing controls that should ALLOW traffic:")
        self.test_connectivity("Corporate", "10.0.30.10", 443, "tcp", "open")
        self.test_connectivity("Corporate", "10.0.30.10", 80, "tcp", "open")
        self.test_connectivity("Management", "10.0.30.10", 22, "tcp", "open")

        # Summary
        passed = sum(1 for r in self.results if r["status"] == "PASS")
        failed = sum(1 for r in self.results if r["status"] == "FAIL")
        print(f"\n{'='*70}")
        print(f"Results: {passed} PASSED, {failed} FAILED out of {len(self.results)} tests")

        if failed > 0:
            print(f"\n[!] FAILED TESTS:")
            for r in self.results:
                if r["status"] == "FAIL":
                    print(f"  - {r['source']} -> {r['destination']}: "
                          f"expected {r['expected']}, got {r['actual']}")

        # Save report
        report = {
            "date": datetime.now().isoformat(),
            "total_tests": len(self.results),
            "passed": passed,
            "failed": failed,
            "results": self.results,
        }
        report_path = f"segmentation_test_{datetime.now().strftime('%Y%m%d')}.json"
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\nReport saved to: {report_path}")


if __name__ == "__main__":
    validator = SegmentationValidator()
    validator.run_validation()
```

## Prácticas recomendadas

- **Denegación predeterminada** - Comience con reglas `deny-all` entre zonas y permita explícitamente solo el tráfico requerido
- **Documentar flujos** - Mapee todos los flujos legítimos de tráfico antes de implementar restricciones
- **Segmentar por sensibilidad** - Agrupe los activos por clasificación de datos y alcance de cumplimiento
- **Control intra-zona** - Bloquee el movimiento lateral dentro de las zonas, no solo entre zonas
- **Limitar el acceso de gestión** - Restrinja el plano de gestión a una zona dedicada con servidores puente (jump boxes)
- **Validación periódica** - Pruebe los controles de segmentación trimestralmente con herramientas automatizadas
- **Monitorear tráfico denegado** - Registre y revise el tráfico denegado entre zonas para refinar las políticas
- **Reducción del alcance PCI** - Utilice la segmentación para minimizar el alcance del entorno de datos de titulares de tarjetas PCI DSS

## Referencias

- [Guía de microsegmentación Zero Trust de CISA](https://www.cisa.gov/sites/default/files/2025-07/ZT-Microsegmentation-Guidance-Part-One_508c.pdf)
- [NIST SP 800-125B - Configuración segura de redes virtuales](https://csrc.nist.gov/publications/detail/sp/800-125b/final)
- [PCI DSS v4.0 - Segmentación de red](https://www.pcisecuritystandards.org/)
- [Mejores prácticas de segmentación de red de Faddom 2025](https://faddom.com/10-network-segmentation-best-practices-to-know-in-2025/)
