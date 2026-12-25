---
name: performing-dns-tunneling-detection
description: 'Detecta túneles DNS mediante el cálculo de la entropía de Shannon de los nombres
  de consulta DNS, el análisis de las distribuciones de longitud de las consultas, la inspección
  de las cargas de los registros TXT y la identificación de una cardinalidad alta de subdominios.
  Utiliza scapy para el análisis de capturas de paquetes y métodos estadísticos para distinguir
  el DNS legítimo de los canales encubiertos. Úsalo al buscar exfiltración de datos.

  '
domain: cybersecurity
subdomain: security-operations
tags:
- dns-tunneling
- exfiltration-detection
- shannon-entropy
- dns-analysis
- threat-detection
- security-operations
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1048
- T1041
---

# Detección de túneles DNS


## Cuándo usarlo

- Al realizar evaluaciones de seguridad que incluyan la detección de túneles DNS
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar actividades programadas de pruebas o auditorías de seguridad
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias necesarias instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Analiza el tráfico DNS para detectar indicadores de túneles DNS mediante el análisis de entropía y
métodos estadísticos aplicados a las características de los nombres de consulta.

```python
import math
from collections import Counter

def shannon_entropy(data):
    if not data:
        return 0
    counter = Counter(data)
    length = len(data)
    return -sum((c/length) * math.log2(c/length) for c in counter.values())

# Legitimate domain: low entropy (~3.0-3.5)
print(shannon_entropy("www.google.com"))
# DNS tunnel: high entropy (~4.0-5.0)
print(shannon_entropy("aGVsbG8gd29ybGQ.tunnel.example.com"))
```

Indicadores clave de detección:
1. Entropía de Shannon alta en los nombres de consulta (> 3.5 para las etiquetas de subdominio)
2. Nombres de consulta inusualmente largos (> 50 caracteres)
3. Volumen alto de solicitudes de registros TXT a un solo dominio
4. Cantidad alta de subdominios únicos por dominio principal
5. Distribución de caracteres no estándar en las etiquetas

## Ejemplos

```python
from scapy.all import rdpcap, DNS, DNSQR
packets = rdpcap("dns_traffic.pcap")
for pkt in packets:
    if pkt.haslayer(DNSQR):
        query = pkt[DNSQR].qname.decode()
        entropy = shannon_entropy(query)
        if entropy > 4.0:
            print(f"Suspicious: {query} (entropy={entropy:.2f})")
```