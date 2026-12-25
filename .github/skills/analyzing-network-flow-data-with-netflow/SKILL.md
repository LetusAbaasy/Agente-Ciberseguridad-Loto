---
name: analyzing-network-flow-data-with-netflow
description: Analiza registros de NetFlow v9 y IPFIX para detectar anomalías volumétricas, escaneo de puertos, exfiltración de datos y patrones de beaconing C2. Utiliza la biblioteca Python netflow para decodificar registros de flujo, construir bases de tráfico y aplicar análisis estadístico para identificar flujos con conteos de bytes anómalos, duraciones de conexión y patrones temporales periódicos.
domain: cybersecurity
subdomain: network-security
tags:
- análisis
- red
- flow
- datos
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1071
- T1048
- T1046
- T1095
---
# Análisis de datos de flujo red con Netflow


## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren análisis de datos de flujo red con netflow
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de seguridad red
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de testing

## Instructions

1. Instala dependencias: `pip install netflow`
2. Recopila datos NetFlow/IPFIX de routers o usa el recolector integrado: `python -m netflow.collector -p 9995`
3. Parsea los datos capturados de flujo mediante `netflow.parse_packet()`.
4. Analiza flujos para:
   - Escaneo de puertos: una fuente a múltiples destinos en el mismo puerto
   - Exfiltración de datos: flujos salientes con alto conteo de bytes hacia destinos inusuales
   - Beaconing C2: conexiones periódicas con intervalos consistentes
   - Anomalías volumétricas: picos de tráfico por encima de umbrales de base
5. Genera un informe priorizado de hallazgos.

```bash
python scripts/agent.py --flow-file captured_flows.json --output netflow_report.json
```

## Ejemplos

### Parse NetFlow v9 Packet
```python
import netflow
data, _ = netflow.parse_packet(raw_bytes, templates={})
for flow in data.flows:
    print(flow.IPV4_SRC_ADDR, flow.IPV4_DST_ADDR, flow.IN_BYTES)
```