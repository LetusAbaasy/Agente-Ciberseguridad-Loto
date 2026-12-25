---
name: evaluacion-de-ciberseguridad-de-red-electrica
description: Realiza evaluaciones de ciberseguridad de infraestructura de red eléctrica abarcando generación, subestaciones de transmisión, distribución y centros de control EMS, cubriendo verificación de cumplimiento NERC CIP, análisis de protocolos de subestación IEC 61850 (GOOSE/MMS) y seguridad de redes sincrofasoriales (PMU) frente a amenazas como Industroyer/CrashOverride. Úsese para evaluaciones periódicas NERC CIP, revisiones de seguridad de automatización de subestaciones o EMS/SCADA o auditorías de cumplimiento de entidades regionales; no usar para sistemas fuera de BES ni evaluaciones OT genéricas sin especificaciones de red eléctrica.
domain: cybersecurity
subdomain: ot-ics-security
tags:
- seguridad-ot
- ics
- scada
- control-industrial
- iec62443
- nerc-cip
- red-electrica
- subestacion
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-05
- GV.OC-02
mitre_attack:
- T1078
- T1190
- T1059
- T0816
- T0836
---

# Evaluación de Ciberseguridad de Red Eléctrica

## Cuándo Usar

- Al realizar evaluaciones periódicas de ciberseguridad de instalaciones de red eléctrica según requisitos NERC CIP
- Al evaluar sistemas de automatización de subestaciones que utilizan protocolos IEC 61850 GOOSE y MMS
- Al evaluar la seguridad de un Sistema de Gestión de Energía (EMS) o centro de control SCADA
- Al evaluar redes sincrofasoriales (PMU) y sistemas de monitoreo de área amplia
- Al prepararse para auditorías de cumplimiento de entidades regionales o revisiones internas de seguridad

**No usar** para sistemas no-BES por debajo de los umbrales de registro de NERC, para evaluaciones OT generales sin especificaciones de red eléctrica (véase `performing-ot-network-security-assessment`), ni para evaluación de seguridad física de instalaciones de generación sin alcance cibernético.

## Requisitos Previos

- Comprensión de la arquitectura de red eléctrica (generación, transmisión, distribución)
- Familiaridad con estándares NERC CIP y categorización de sistemas cibernéticos BES
- Conocimiento de protocolos de red eléctrica (IEC 61850, IEC 60870-5-104, DNP3, ICCP/TASE.2)
- Herramientas de monitoreo pasivo para análisis de tráfico de red de subestaciones
- Acceso a documentación de arquitectura EMS/SCADA y diagramas de red

## Flujo de Trabajo

### Paso 1: Mapear la Arquitectura Cibernética de la Red Eléctrica

Identifique y documente todos los sistemas cibernéticos que soportan las operaciones de la red, incluyendo EMS, SCADA, automatización de subestaciones e infraestructura de comunicaciones.

```yaml
# Power Grid Cyber Architecture Assessment
facility_type: "Regional Transmission Organization Control Center"

ems_systems:
  primary_ems:
    vendor: "GE Grid Solutions"
    product: "EMS/SCADA (formerly XA/21)"
    functions:
      - "State estimation"
      - "Automatic generation control (AGC)"
      - "Security-constrained economic dispatch"
      - "Contingency analysis"
    protocols:
      - "ICCP/TASE.2 (inter-control center)"
      - "DNP3 (substation RTU polling)"
      - "IEC 60870-5-104 (substation polling)"

  backup_control_center:
    location: "Geographically diverse backup site"
    sync_method: "Real-time database mirroring"
    switchover_time: "< 5 minutes"

substation_automation:
  count: 145
  system_types:
    - vendor: "ABB"
      product: "RTU560"
      protocol: "DNP3 over TCP/IP"
      count: 85
    - vendor: "SEL"
      product: "SEL-3530 RTAC"
      protocol: "IEC 61850 MMS + GOOSE"
      count: 40
    - vendor: "Siemens"
      product: "SICAM A8000"
      protocol: "IEC 60870-5-104"
      count: 20

  communications:
    primary: "MPLS WAN (carrier-provided)"
    backup: "Licensed microwave radio"
    last_mile: "Fiber optic to substation"

synchrophasor_network:
  pmu_count: 75
  pdc: "GE PDC (Phasor Data Concentrator)"
  communication: "IEEE C37.118.2 over dedicated network"
  data_rate: "30-60 samples per second"
```

### Paso 2: Evaluar la Seguridad de la Automatización de Subestaciones

Evalúe la automatización de subestaciones basada en IEC 61850 en cuanto a seguridad de protocolos, controles de acceso y segmentación de red.

```python
#!/usr/bin/env python3
"""Power Grid Substation Security Assessor.

Evaluates security of IEC 61850-based substation automation
systems including GOOSE messaging, MMS client/server, and
network architecture.
"""

import json
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime


@dataclass
class SubstationFinding:
    finding_id: str
    severity: str
    category: str
    title: str
    description: str
    affected_systems: list
    nerc_cip_ref: str
    iec_62351_ref: str
    remediation: str


class SubstationAssessment:
    """Assesses cybersecurity of substation automation systems."""

    def __init__(self, substation_name):
        self.name = substation_name
        self.findings = []
        self.counter = 1

    def assess_iec61850_security(self, config):
        """Assess IEC 61850 protocol security."""

        # GOOSE message authentication
        if not config.get("goose_authentication"):
            self.findings.append(SubstationFinding(
                finding_id=f"SUB-{self.counter:03d}",
                severity="critical",
                category="Protocol Security",
                title="IEC 61850 GOOSE Messages Lack Authentication",
                description=(
                    "GOOSE messages used for protection signaling between IEDs "
                    "are not authenticated. An attacker on the station bus could "
                    "inject false trip/close commands to circuit breakers."
                ),
                affected_systems=config.get("goose_publishers", []),
                nerc_cip_ref="CIP-005-7 R1.5 - ESP internal communications",
                iec_62351_ref="IEC 62351-6 - GOOSE/SV authentication",
                remediation=(
                    "Implement IEC 62351-6 GOOSE authentication using digital "
                    "signatures. Deploy VLAN isolation for GOOSE traffic as interim."
                ),
            ))
            self.counter += 1

        # MMS service access control
        if not config.get("mms_authentication"):
            self.findings.append(SubstationFinding(
                finding_id=f"SUB-{self.counter:03d}",
                severity="high",
                category="Protocol Security",
                title="MMS Client Connections Lack Authentication",
                description=(
                    "MMS (Manufacturing Message Specification) connections to IEDs "
                    "do not require client authentication. Any device on the station "
                    "bus can read/write IED configuration and operate breakers."
                ),
                affected_systems=config.get("mms_servers", []),
                nerc_cip_ref="CIP-007-6 R5 - System Access Controls",
                iec_62351_ref="IEC 62351-4 - MMS security profiles",
                remediation="Enable TLS for MMS connections per IEC 62351-4.",
            ))
            self.counter += 1

        # Station bus segmentation
        if not config.get("station_bus_segmented"):
            self.findings.append(SubstationFinding(
                finding_id=f"SUB-{self.counter:03d}",
                severity="high",
                category="Network Architecture",
                title="Flat Station Bus Network Without Segmentation",
                description=(
                    "Station bus connects all IEDs, HMI, engineering access, "
                    "and WAN gateway on a single VLAN without segmentation."
                ),
                affected_systems=["All station bus devices"],
                nerc_cip_ref="CIP-005-7 R1 - ESP boundary",
                iec_62351_ref="IEC 62351-10 - Security architecture",
                remediation=(
                    "Segment station bus into VLANs: protection IEDs, "
                    "measurement IEDs, station HMI, and WAN gateway."
                ),
            ))
            self.counter += 1

    def assess_remote_access(self, config):
        """Assess remote access security for substations."""
        if config.get("direct_vendor_access"):
            self.findings.append(SubstationFinding(
                finding_id=f"SUB-{self.counter:03d}",
                severity="critical",
                category="Remote Access",
                title="Direct Vendor Remote Access to Substation Without MFA",
                description=(
                    "Vendor support has direct VPN access to substation network "
                    "without traversing an intermediate system or requiring MFA."
                ),
                affected_systems=["Substation WAN gateway"],
                nerc_cip_ref="CIP-005-7 R2 - Remote Access Management",
                iec_62351_ref="IEC 62351-8 - Role-based access control",
                remediation=(
                    "Route vendor access through corporate jump server with MFA. "
                    "Implement session recording per CIP-005-7 R2.4."
                ),
            ))
            self.counter += 1

    def generate_report(self):
        """Generate substation assessment report."""
        report = []
        report.append("=" * 70)
        report.append(f"SUBSTATION CYBERSECURITY ASSESSMENT: {self.name}")
        report.append(f"Date: {datetime.now().isoformat()}")
        report.append("=" * 70)

        for sev in ["critical", "high", "medium", "low"]:
            findings = [f for f in self.findings if f.severity == sev]
            if findings:
                report.append(f"\n--- {sev.upper()} ({len(findings)}) ---")
                for f in findings:
                    report.append(f"  [{f.finding_id}] {f.title}")
                    report.append(f"    {f.description[:100]}...")
                    report.append(f"    NERC CIP: {f.nerc_cip_ref}")
                    report.append(f"    Remediation: {f.remediation[:80]}...")

        return "\n".join(report)


if __name__ == "__main__":
    assessment = SubstationAssessment("Substation Alpha - 345kV")

    assessment.assess_iec61850_security({
        "goose_authentication": False,
        "mms_authentication": False,
        "station_bus_segmented": False,
        "goose_publishers": ["SEL-411L-01", "SEL-411L-02", "SEL-487E-01"],
        "mms_servers": ["SEL-3530-RTAC", "ABB-REF615-01"],
    })

    assessment.assess_remote_access({
        "direct_vendor_access": True,
    })

    print(assessment.generate_report())
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| IEC 61850 | Estándar internacional para redes y sistemas de comunicación en subestaciones, que usa GOOSE para señalización de protección y MMS para datos SCADA |
| GOOSE | Generic Object Oriented Substation Event: protocolo multicast para señalización rápida de protección punto a punto entre IED (tiempo de disparo < 4 ms) |
| MMS | Manufacturing Message Specification: protocolo cliente/servidor para leer/escribir datos de IED y operar interruptores |
| IEC 62351 | Serie de estándares de seguridad para protocolos de comunicación de sistemas de potencia que proporciona autenticación y cifrado para IEC 61850, DNP3 e IEC 104 |
| ICCP/TASE.2 | Inter-Control Center Communications Protocol para intercambio de datos entre centros de control de diferentes empresas de servicios públicos |
| Sincrofasor (PMU) | Unidad de Medición Fasorial que proporciona mediciones sincronizadas en tiempo de voltaje/corriente a 30-60 muestras por segundo para monitoreo de área amplia |

## Herramientas y Sistemas

- **Dragos Platform**: Plataforma de seguridad OT con inteligencia de amenazas específica sobre grupos dirigidos a redes eléctricas (ELECTRUM, KAMACITE)
- **SEL-3620 Ethernet Security Gateway**: Dispositivo de seguridad para subestaciones que proporciona cifrado, control de acceso y detección de intrusiones
- **GRIDsure**: Marco de evaluación de ciberseguridad para redes eléctricas de Idaho National Laboratory
- **Wireshark con Disector IEC 61850**: Análisis de protocolos para tráfico GOOSE y MMS en subestaciones

## Formato de Salida

```
Power Grid Cybersecurity Assessment Report
=============================================
Facility: [Name and Type]
NERC Registration: [Entity ID]
BES Impact Rating: [High/Medium/Low]

SUBSTATION FINDINGS: [N]
EMS/SCADA FINDINGS: [N]
COMMUNICATION FINDINGS: [N]

NERC CIP COMPLIANCE:
  CIP-002: [Status]
  CIP-005: [Status]
  CIP-007: [Status]
```
