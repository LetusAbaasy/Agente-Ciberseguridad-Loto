---
name: implementing-network-deception-with-honeypots
description: Deploy and manage network honeypots using OpenCanary, T-Pot, or Cowrie
  to detect unauthorized access, lateral movement, and attacker reconnaissance.
domain: cybersecurity
subdomain: deception-technology
tags:
- deception
- honeypot
- opencanary
- cowrie
- t-pot
- detection
- lateral-movement
- network-security
nist_csf:
- DE.CM-01
- DE.AE-06
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1021
- T1550
---

# Implementación de engaño de red con honeypots

## Cuándo usarlo

- When deploying deception technology a detect lateral movement
- a Crear early warning indicators para red intrusion
- During seguridad architecture design a add detection depth
- When monitoring para no autorizado interno scanning o credential theft
- a gather threat intelligence on attacker techniques y tools

## Requisitos previos

- Linux server o VM para honeypot deployment (Ubuntu 22.04+ recommended)
- Python 3.8+ with pip para OpenCanary installation
- Docker para T-Pot o containerized deployment
- red segment with appropriate VLAN configuration
- SIEM integration para alert forwarding (syslog, webhook, o file-basado)
- Firewall rules allowing inbound connections a honeypot services

## Flujo de trabajo

1. **Plan Deployment**: Select honeypot types y red placement strategy.
2. **Instalar Honeypot**: Implementar OpenCanary, Cowrie, o T-Pot on dedicated host.
3. **Configurar Services**: Habilitar emulated services (SSH, HTTP, SMB, FTP, RDP).
4. **Set Up Alerting**: Configurar log forwarding a SIEM y alert channels.
5. **Implementar Canary Tokens**: Place credential files, shares, y DNS entries.
6. **Supervisar Interactions**: Analizar honeypot logs para attacker activity.
7. **Tune y Maintain**: Actualizar configurations basado on detection results.

## Conceptos clave

| Concept | descripción |
|---------|-------------|
| OpenCanary | Lightweight Python honeypot with modular servicio emulation |
| Cowrie | medio-interaction SSH/Telnet honeypot capturing commands |
| T-Pot | Multi-honeypot platform with ELK stack visualization |
| Canary Token | Tripwire credential o file that alerts when accessed |
| bajo-Interaction | Emulates services at protocol nivel without full OS |
| alto-Interaction | Full OS honeypot capturing complete attacker sessions |

## Herramientas y sistemas

| Tool | propósito |
|------|---------|
| OpenCanary | Modular honeypot daemon with servicio emulation |
| Cowrie | SSH/Telnet honeypot with session recording |
| T-Pot | All-en-one multi-honeypot platform |
| Dionaea | Malware-capturing honeypot para exploit detection |
| Splunk/Elastic | SIEM para honeypot alert aggregation |

## Formato de salida

```
Alert: HONEYPOT-[SERVICE]-[DATE]-[SEQ]
Honeypot: [Hostname/IP]
Service: [SSH/HTTP/SMB/FTP/RDP]
Source IP: [Attacker IP]
Interaction: [Login attempt/Port scan/File access]
Credentials Used: [Username:Password if applicable]
Commands Executed: [For SSH honeypots]
Risk Level: [Critical/High/Medium/Low]
```
