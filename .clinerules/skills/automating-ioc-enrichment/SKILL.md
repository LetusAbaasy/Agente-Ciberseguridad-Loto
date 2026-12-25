---`r`n---
name: automatización-de-enriquecimiento-de-ioc
description: 'Automatiza el enriquecimiento de indicadores críticos de compromiso bruto con contexto de inteligencia de amenazas multi-fuente utilizando plataformas SOAR, pipelines de Python o playbooks de TIP para reducir el tiempo de triaje del analista y estandarizar las salidas de enriquecimiento. Utiliza cuando se construyen flujos automatizados de enriquecimiento integrados con alertas de SIEM, pipelines de envío de correo electrónico o procesamiento masivo de IOC desde feeds de amenazas. Se activa para solicitudes que involucran enriquecimiento SOAR, Cortex XSOAR, Splunk SOAR, TheHive, pipelines de enriquecimiento en Python o procesamiento automatizado de IOC.

  '
domain: ciberseguridad
subdomain: inteligencia-de-amenazas
tags:
- SOAR
- enriquecimiento
- IOC
- Cortex-XSOAR
- Splunk-SOAR
- VirusTotal
- automatización
- CTI
- NIST-CSF
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1071.001
- T1583.001
- T1588.001
- T1590.005
- T1596
---`r`n# Automatización de Enriquecimiento de IOC

## Cuándo Usar

Usa esta habilidad cuando:
- Estés construyendo un playbook SOAR que enriquezca automáticamente alertas de SIEM con contexto de inteligencia de amenazas antes de enrutarlas a analistas
- Crees una pipeline de Python para el enriquecimiento masivo de IOC desde envíos de correo phishing
- Reduzcas el tiempo medio de triaje del analista (MTTT) prellenando el contexto de alerta con datos de VT, Shodan y MISP

**No uses** esta habilidad para decisiones de bloqueo completamente automatizadas sin revisión humana — la automatización de enriquecimiento debe informar las decisiones, no ejecutar bloques autónomamente para acciones de alto impacto.

## Requisitos Previos

- Plataforma SOAR (Cortex XSOAR, Splunk SOAR, Tines o n8n) o entorno de Python 3.9+
- Claves API: VirusTotal, AbuseIPDB, Shodan y al menos un TIP (MISP o OpenCTI)
- Punto de conexión de integración SIEM para consumo de alertas
- Presupuestos documentados por API (VT: 4/min gratuito, 500/min enterprise)

## Flujo de Trabajo

### Paso 1: Diseñar la Arquitectura del Pipeline de Enriquecimiento

Define el flujo de enriquecimiento para cada tipo de IOC:
```
SIEM Alert â†’ Extract IOCs â†’ Classify Type â†’ Route to enrichment functions
  IP Address â†’ AbuseIPDB + Shodan + VirusTotal IP + MISP
  Domain â†’ VirusTotal Domain + PassiveTotal + Shodan + MISP
  URL â†’ URLScan.io + VirusTotal URL + Google Safe Browse
  File Hash â†’ VirusTotal Files + MalwareBazaar + MISP
â†’ Aggregate results â†’ Calculate confidence score â†’ Update alert â†’ Notify analyst
```

### Paso 2: Implementar Funciones de Enriquecimiento en Python

```python
import requests
import time
from dataclasses import dataclass, field
from typing import Optional

RATE_LIMIT_DELAY = 0.25  # 4 requests/second for VT free tier

@dataclass
class EnrichmentResult:
    ioc_value: str
    ioc_type: str
    vt_malicious: int = 0
    vt_total: int = 0
    abuse_confidence: int = 0
    shodan_ports: list = field(default_factory=list)
    misp_events: list = field(default_factory=list)
    confidence_score: int = 0

def enrich_ip(ip: str, vt_key: str, abuse_key: str, shodan_key: str) -> EnrichmentResult:
    result = EnrichmentResult(ip, "ip")

    # VirusTotal IP lookup
    vt_resp = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": vt_key}
    )
    if vt_resp.status_code == 200:
        stats = vt_resp.json()["data"]["attributes"]["last_analysis_stats"]
        result.vt_malicious = stats.get("malicious", 0)
        result.vt_total = sum(stats.values())

    time.sleep(RATE_LIMIT_DELAY)

    # AbuseIPDB
    abuse_resp = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": abuse_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90}
    )
    if abuse_resp.status_code == 200:
        result.abuse_confidence = abuse_resp.json()["data"]["abuseConfidenceScore"]

    # Calculate composite confidence score
    result.confidence_score = min(
        (result.vt_malicious / max(result.vt_total, 1)) * 60 +
        (result.abuse_confidence / 100) * 40, 100
    )

    return result

def enrich_hash(sha256: str, vt_key: str) -> EnrichmentResult:
    result = EnrichmentResult(sha256, "sha256")
    vt_resp = requests.get(
        f"https://www.virustotal.com/api/v3/files/{sha256}",
        headers={"x-apikey": vt_key}
    )
    if vt_resp.status_code == 200:
        stats = vt_resp.json()["data"]["attributes"]["last_analysis_stats"]
        result.vt_malicious = stats.get("malicious", 0)
        result.vt_total = sum(stats.values())
        result.confidence_score = int((result.vt_malicious / max(result.vt_total, 1)) * 100)
    return result
```

### Paso 3: Construir un Playbook SOAR (Cortex XSOAR)

En Cortex XSOAR, crea un playbook de enriquecimiento:
1. **Trigger**: Alerta creada en SIEM (vía webhook o polling)
2. **Extraer IOCs**: Usa la tarea "Extract Indicators" con patrones regex para IP, dominio, URL, hash
3. **Enriquecimiento paralelo**: Distribuye simultáneamente a múltiples tareas de enriquecimiento
4. **Enriquecimiento VT**: Llama a `!vt-file-scan` o `!vt-ip-scan`
5. **Verificación AbuseIPDB**: Llama a `!abuseipdb-check-ip`
6. **Búsqueda MISP**: Llama a `!misp-search` para cruzar referencias
7. **Agregación de puntuaciones**: Tarea de transformación en Python que calcula la puntuación compuesta
8. **Ruteo condicional**: Si puntuación ≥70 → Cola de alta prioridad; si 40–69 → Media; <40 → Cerrar automáticamente con nota
9. **Enriquecimiento de alertas**: Escribe los resultados de enriquecimiento al contexto de la alerta para visualización del analista

### Paso 4: Manejar Límites de Tasa y Fallos

```python
import time
from functools import wraps

def rate_limited(max_per_second):
    min_interval = 1.0 / max_per_second
    def decorator(func):
        last_called = [0.0]
        @wraps(func)
        def wrapper(*args, **kwargs):
            elapsed = time.time() - last_called[0]
            wait = min_interval - elapsed
            if wait > 0:
                time.sleep(wait)
            result = func(*args, **kwargs)
            last_called[0] = time.time()
            return result
        return wrapper
    return decorator

def retry_on_429(max_retries=3):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(max_retries):
                response = func(*args, **kwargs)
                if response.status_code == 429:
                    retry_after = int(response.headers.get("Retry-After", 60))
                    time.sleep(retry_after)
                else:
                    return response
        return wrapper
    return decorator
```

### Paso 5: Métricas y Ajustes

Monitorea el rendimiento de la pipeline semanalmente:
- **Latencia de enriquecimiento**: Objetivo <30 segundos desde el disparador de alerta hasta la salida enriquecida
- **Tasa de éxito API**: Objetivo >99% (identifica eventos de límite o fallos)
- **Tasa de verdaderos positivos**: Monitorea las sobrescrituras del analista sobre puntuaciones automáticas de confianza
- **Costo**: Monitorea el volumen de llamadas API frente al presupuesto (VT Enterprise: $X por 1M consultas)

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **SOAR** | Orquestación, Automatización y Respuesta de Seguridad — plataforma para automatizar flujos de trabajo de seguridad e integrar herramientas dispares |
| **Playbook de Enriquecimiento** | Secuencia automática de workflows que añade inteligencia contextual a eventos de seguridad brutos |
| **Límite de Tasa** | Restricciones impuestas por proveedores API sobre la frecuencia de solicitudes (ej. VT gratuito: 4 peticiones/minuto); las pipelines deben respetar estos límites |
| **Puntuación Compuesta de Confianza** | Una sola puntuación que agrega señales de múltiples fuentes de enriquecimiento usando una fórmula ponderada |
| **Patrón Fan-out** | Ejecución simultánea de múltiples consultas de enriquecimiento para minimizar la latencia total |

## Herramientas y Sistemas

- **Cortex XSOAR (Palo Alto)**: SOAR empresarial con 700+ integraciones del marketplace incluyendo VT, MISP, Shodan y AbuseIPDB
- **Splunk SOAR (Phantom)**: Plataforma SOAR con playbooks basados en Python; integración nativa con SIEM Splunk
- **Tines**: Plataforma SOAR sin código con automatización impulsada por webhooks; coste efectivo para equipos pequeños
- **TheHive + Cortex**: Plataforma de respuesta a incidentes y enriquecimiento open-source con enriquecimiento observable mediante analizadores de Cortex

## Errores Comunes

- **Bloqueo por latencia de enriquecimiento**: Si el enriquecimiento tarda >5 minutos, los analistas comienzan a trabajar con alertas no enriquecidas, contrarrestando el propósito. Establece límites de timeout y proporciona resultados parciales.
- **Sin caché**: Consultar el mismo IOC 50 veces genera costos API innecesarios. Cacha los resultados de enriquecimiento por defecto durante 24 horas.
- **Ignorar fallos de API silenciosamente**: Las llamadas fallidas de enriquecimiento deben registrarse y activar lógica de recuperación, no producir resultados vacíos que aparezcan como IOCs limpios.
- **Automatizar bloqueos basados solo en la puntuación de enriquecimiento**: Las puntuaciones compuestas contienen falsos positivos; requieren confirmación humana para decisiones de bloqueo contra infraestructura compartida.