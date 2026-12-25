---
name: hunting-for-beaconing-with-frequency-analysis
description: 'Identifica patrones de beaconing de comando y control en el tráfico de red aplicando análisis estadístico de frecuencia, cálculo de jitter y puntuación del coeficiente de variación para detectar callbacks periódicos desde endpoints comprometidos.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- beaconing
- c2-detection
- frequency-analysis
- network-traffic
- RITA
- jitter-detection
- mitre-t1071
d3fend_techniques:
- File Metadata Consistency Validation
- Certificate Analysis
- Application Protocol Command Analysis
- Content Format Conversion
- File Content Analysis
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1071
---

# Búsqueda de Beaconing mediante Análisis de Frecuencia

## Cuándo Usar

- Al buscar de forma proactiva endpoints comprometidos que se comuniquen con infraestructura C2
- Después de que informes de inteligencia de amenazas indiquen frameworks C2 activos dirigidos a tu sector
- Cuando los registros de red muestren conexiones salientes periódicas hacia destinos desconocidos
- Durante ejercicios de purple team para validar las capacidades de detección de C2
- Al investigar una posible brecha y necesitar identificar canales C2 activos

## Requisitos Previos

- Registros de proxy de red/firewall con marcas de tiempo y datos de destino (mínimo 24 horas)
- `conn.log`, `dns.log` y `ssl.log` de Zeek o datos equivalentes de NetFlow/IPFIX
- Plataforma SIEM con capacidad de análisis estadístico (Splunk, Elastic, Microsoft Sentinel)
- RITA (Real Intelligence Threat Analytics) o AC-Hunter para análisis automatizado de beacons
- Fuentes de inteligencia de amenazas para enriquecimiento de reputación de dominios/IPs

## Flujo de Trabajo

1. **Definir Parámetros del Beacon**: Establecer umbrales de detección: coeficiente de variación (CV) inferior a 0.20 indica fuerte periodicidad, mínimo 50 conexiones en 24 horas, intervalo promedio entre 30 segundos y 24 horas.
2. **Recopilar Telemetría de Red**: Agregar registros de proxy, consultas DNS, registros de conexión de firewall y metadatos de Zeek en la plataforma de análisis.
3. **Calcular Intervalos de Conexión**: Para cada par origen-destino, calcular la diferencia de tiempo entre conexiones consecutivas y derivar el intervalo medio, la desviación estándar y el CV.
4. **Aplicar Análisis de Jitter**: Los frameworks C2 sofisticados como Cobalt Strike añaden jitter (aleatoriedad) a los intervalos del beacon. La puerta trasera Sunburst enviaba beacons cada 15 minutos más/menos 90 segundos. Analizar patrones de jitter para detectar incluso beaconing aleatorio.
5. **Filtrar Tráfico Periódico Legítimo**: Excluir fuentes de *beaconing* conocidas como legítimas, incluyendo Windows Update, actualizaciones de firmas antivirus, sincronización NTP, servicios heartbeat de SaaS y comprobaciones de estado de CDN.
6. **Analizar la Consistencia del Tamaño de Datos**: Los paquetes heartbeat de C2 suelen tener tamaños de carga útil consistentes. Calcular el CV de los bytes transferidos por conexión: una baja varianza sugiere comunicación automatizada.
7. **Enriquecer con Inteligencia de Amenazas**: Verificar los destinos de *beaconing* identificados frente a VirusTotal, datos de registro WHOIS (marcar dominios con menos de 30 días de antigüedad), registros de transparencia de certificados e historial de DNS pasivo.
8. **Correlacionar con Telemetría de Endpoints**: Mapear las IPs de origen del *beaconing* a nombres de host mediante registros DHCP y luego correlacionar con eventos de creación de procesos (Sysmon Event ID 1, 3) para identificar el proceso responsable.
9. **Puntuar y Priorizar**: Asignar puntuaciones de riesgo basadas en el valor del CV, antigüedad del dominio, coincidencias de TI, consistencia del tamaño de datos y uso de puertos sospechosos. Escalar hallazgos de alta confianza.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1071.001 | Protocolo de capa de aplicación: protocolos web (beaconing HTTP/HTTPS) |
| T1071.004 | Protocolo de capa de aplicación: DNS (tunelización C2 basada en DNS) |
| T1573 | Canal cifrado (comunicación C2 cifrada TLS/SSL) |
| T1568.002 | Resolución dinámica: algoritmos de generación de dominios |
| Coeficiente de Variación | Desviación estándar dividida por la media; valores inferiores a 0.20 indican periodicidad |
| Jitter | Variación aleatoria añadida al intervalo del beacon para evadir detección |
| Puntuación Beacon de RITA | Puntuación compuesta a partir de regularidad de conexión, consistencia de tamaño y recuento de conexiones |
| Huella JA3/JA4 | Huella de cliente TLS para identificar firmas de frameworks C2 |
| DNS Fast-Flux | Resolución DNS que cambia rápidamente utilizada para proteger infraestructura C2 |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| RITA (Real Intelligence Threat Analytics) | Puntuación automatizada de beacons a partir de registros de Zeek |
| AC-Hunter | Plataforma comercial de threat hunting con detección de beacons |
| Splunk | Análisis estadístico de beacons basado en SPL con `streamstats` |
| Elastic Security | Detección de anomalías con ML para comportamiento periódico de red |
| Zeek | Recolección de metadatos de red (`conn.log`, `dns.log`, `ssl.log`) |
| Suricata | IDS de red con extracción de huellas TLS JA3/JA4 |
| FLARE | Detección de perfiles C2 y patrones de beacon |
| VirusTotal | Enriquecimiento de reputación de dominios e IPs |

## Consultas de Detección

### Splunk -- Análisis de Frecuencia de Beacon HTTP/S
```spl
index=proxy OR index=firewall
| where NOT match(dest, "(?i)(microsoft|google|amazonaws|cloudflare|akamai)")
| bin _time span=1s
| stats count by src_ip dest _time
| streamstats current=f last(_time) as prev_time by src_ip dest
| eval interval=_time-prev_time
| stats count avg(interval) as avg_interval stdev(interval) as stdev_interval
  min(interval) as min_interval max(interval) as max_interval by src_ip dest
| where count > 50
| eval cv=stdev_interval/avg_interval
| where cv < 0.20 AND avg_interval > 30 AND avg_interval < 86400
| sort cv
| table src_ip dest count avg_interval stdev_interval cv
```

### KQL -- Detección de Beacon en Microsoft Sentinel
```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteIPType == "Public"
| summarize ConnectionTimes=make_list(Timestamp), Count=count() by DeviceName, RemoteIP, RemoteUrl
| where Count > 50
| extend Intervals = array_sort_asc(ConnectionTimes)
| mv-apply Intervals on (
    extend NextTime = next(Intervals)
    | where isnotempty(NextTime)
    | extend IntervalSec = datetime_diff('second', NextTime, Intervals)
    | summarize AvgInterval=avg(IntervalSec), StdDev=stdev(IntervalSec)
)
| extend CV = StdDev / AvgInterval
| where CV < 0.2 and AvgInterval > 30
| sort by CV asc
```

### Regla Sigma -- Detección de Patrón de Beaconing
```yaml
title: Potential C2 Beaconing Pattern Detected
status: experimental
logsource:
    category: proxy
detection:
    selection:
        dst_ip|cidr: '!10.0.0.0/8'
    timeframe: 24h
    condition: selection | count(dst) by src_ip > 50
level: medium
tags:
    - attack.command_and_control
    - attack.t1071.001
```

## Escenarios Comunes

1. **Beacon de Cobalt Strike**: Intervalo predeterminado de 60 segundos con jitter configurable de 0-50% sobre HTTPS. Los perfiles C2 maleables pueden imitar patrones de tráfico legítimo.
2. **Sunburst/SUNSPOT**: Periodo de latencia de 12-14 días, seguido de beaconing cada 12-14 minutos con jitter aleatorio, diseñado para evadir el análisis de frecuencia.
3. **C2 por Tunelización DNS**: Exfiltración de datos codificados mediante consultas DNS TXT/CNAME hacia dominios controlados por el atacante, detectable por alta entropía de subdominios y volumen de consultas.
4. **Sliver C2**: Framework C2 moderno con protocolos HTTPS, mTLS y WireGuard, e intervalos de beacon configurables con soporte integrado de jitter.
5. **Abuso de Servicios Legítimos**: Comunicación C2 a través de APIs de Slack, Discord, Telegram o almacenamiento en la nube, haciendo ineficaz el filtrado basado en destinos.

## Formato de Salida

```
Hunt ID: TH-BEACON-[DATE]-[SEQ]
Source IP: [Internal IP]
Source Host: [Hostname from DHCP/DNS]
Destination: [Domain/IP]
Protocol: [HTTP/HTTPS/DNS]
Beacon Interval: [Average seconds]
Jitter Estimate: [Percentage]
Coefficient of Variation: [CV value]
Connection Count: [Total connections in window]
Data Size CV: [Payload consistency metric]
Domain Age: [Days since registration]
TI Match: [Yes/No -- source]
Risk Score: [0-100]
Risk Level: [Critical/High/Medium/Low]
Indicators: [List of triggered risk factors]
```
