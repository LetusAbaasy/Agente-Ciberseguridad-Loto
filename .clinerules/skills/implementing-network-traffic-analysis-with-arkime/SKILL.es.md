---
name: implementing-network-traffic-analysis-with-arkime
description: Consulta la captura completa de paquetes de Arkime (anteriormente Moloch) mediante su API para buscar sesiones, descargar PCAP, detectar beaconing de C2 mediante estadísticas de intervalo y jitter, detectar túneles DNS mediante el análisis de la longitud de las consultas y marcar emisores de certificados TLS conocidos como maliciosos, usando los scripts incluidos en scripts/agent.py. Úsalo al investigar flujos de red sospechosos o realizar análisis forense de captura completa de paquetes en una implementación de Arkime.
domain: cybersecurity
subdomain: network-security
tags:
- network-security
- arkime
- full-packet-capture
- nta
- pcap-analysis
- network-forensics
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
- T1095
language: es
---


# Implementación del análisis del tráfico de red con Arkime


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de análisis del tráfico de red con Arkime en tu entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de seguridad de red
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias necesarias instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Instrucciones

1. Instalar dependencias: `pip install requests`
2. Configurar la URL y las credenciales del visor de Arkime.
3. Ejecutar el agente para consultar sesiones de Arkime y analizar el tráfico:
   - Buscar sesiones por IP, puerto, protocolo o expresión
   - Descargar datos PCAP para análisis forense
   - Detectar beaconing de C2 mediante el análisis de intervalos de conexión
   - Identificar túneles DNS mediante estadísticas de longitud de consultas
   - Marcar conexiones con emisores de certificados TLS conocidos como maliciosos

```bash
python scripts/agent.py --arkime-url https://arkime.local:8005 --user admin --password secret --output arkime_report.json
```

## Ejemplos

### Detección de beaconing
```
Source: 10.1.2.50 -> 185.220.101.34:443
Sessions: 288 over 24 hours
Avg interval: 300s, Jitter: 4.2%
Verdict: HIGH confidence C2 beaconing (jitter < 5%)
```
