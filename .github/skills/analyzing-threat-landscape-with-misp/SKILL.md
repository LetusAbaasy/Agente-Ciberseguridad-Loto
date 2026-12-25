---
name: analyzing-threat-landscape-with-misp
description: consulta a MISP (malware información Sharing plataforma) instance via PyMISP
  a compute evento statistics, IOC type breakdowns, amenaza actor galaxy clusters,
  y tag trends, y generate amenaza landscape reports con temporal trends. Usa
  cuando asked a analizar amenaza intelligence datos, summarize top amenaza actors o
  malware families, o producen a CTI landscape informe de MISP eventos.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- threat-intelligence
- misp
- threat-landscape
- ioc-analysis
- cti
- threat-sharing
d3fend_techniques:
- archivo Metadata Consistency validación
- Application Protocol comando Análisis
- Identifier Análisis
- Content Format Conversion
- Message Análisis
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1566
- T1071.001
- T1568
- T1583.001
- T1102
---
# Análisis de amenaza Landscape con MISP

## Cuándo usarlo

- Cuando investigando incidentes de seguridad que requieren análisis de amenaza landscape con MISP
- Cuando construyendo reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando validando cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de inteligencia de amenazas
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de testing

## Instructions

1. Instala dependencias: `pip install pymisp`
2. Configura URL de MISP y clave API.
3. Ejecuta el agente para generar análisis de amenaza landscape:
   - Extrae estadísticas de eventos por nivel de amenaza y rango de fecha
   - Analiza distribuciones de tipos de atributos (IP, dominio, hash, URL)
   - Identifica técnicas top de MITRE ATT&CK de etiquetas de eventos
   - Rastrea actividad de actores de amenaza mediante clusters de galaxy
   - Genera análisis de tendencias temporales de envío de IOCs

```bash
python scripts/agent.py --misp-url https://misp.local --api-key YOUR_KEY --days 90 --output landscape_report.json
```

## Ejemplos

### Resumen de amenaza Landscape
```
Period: Last 90 days
Events analyzed: 1,247
Top threat level: High (43%)
Top attribute type: ip-dst (31%), domain (22%), sha256 (18%)
Top MITRE technique: T1566 Phishing (89 events)
Top threat actor: APT28 (34 events)
```