---
name: hunting-for-command-and-control-beaconing
description: 'Detecta patrones de beaconing C2 en el tráfico de red mediante análisis de frecuencia, detección de jitter y reputación de dominios para identificar endpoints comprometidos que se comunican con infraestructura de adversarios.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- c2
- beaconing
- network-analysis
- proactive-detection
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

# Búsqueda de Beaconing de Comando y Control

## Cuándo Usar

- Al buscar de forma proactiva sistemas comprometidos en la red
- Después de que la inteligencia de amenazas indique frameworks C2 dirigidos a tu sector
- Al investigar conexiones salientes periódicas hacia dominios sospechosos
- Durante la respuesta a incidentes para identificar canales C2 activos
- Cuando los registros de consultas DNS muestren patrones inusuales hacia dominios específicos

## Requisitos Previos

- Registros de proxy de red/firewall con URL completa y datos de temporización
- Registros de consultas DNS (DNS pasivo, registros del servidor DNS o Event ID 22 de Sysmon)
- Registros de conexión de red de Zeek/Bro o datos NetFlow
- SIEM con capacidades de análisis estadístico (Splunk, Elastic)
- Fuentes de inteligencia de amenazas para reputación de dominios/IPs

## Flujo de Trabajo

1. **Identificar Características de Beaconing**: Definir qué constituye *beaconing* (intervalos regulares, tamaños de carga pequeños, destinos consistentes, patrones de jitter).
2. **Recopilar Telemetría de Red**: Agregar registros de proxy, consultas DNS y metadatos de conexión para su análisis.
3. **Aplicar Análisis de Frecuencia**: Identificar conexiones con intervalos regulares utilizando métodos estadísticos (desviación estándar, coeficiente de variación).
4. **Filtrar Tráfico Conocido como Legítimo**: Excluir tráfico periódico legítimo (Windows Update, actualizaciones de AV, servicios heartbeat, NTP).
5. **Analizar Reputación de Dominios/IPs**: Verificar los destinos de *beaconing* identificados frente a inteligencia de amenazas, datos WHOIS y registros de transparencia de certificados.
6. **Investigar Contexto del Endpoint**: Correlacionar la actividad de *beaconing* con creación de procesos, contexto de usuario y cambios en el sistema de archivos de los endpoints de origen.
7. **Confirmar y Responder**: Validar la actividad C2, bloquear la comunicación e iniciar la respuesta a incidentes.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1071 | Protocolo de capa de aplicación (C2 HTTP/HTTPS/DNS) |
| T1071.001 | Protocolos web (beaconing HTTP/S) |
| T1071.004 | DNS (C2 por tunelización DNS) |
| T1573 | Canal cifrado |
| T1572 | Tunelización de protocolo |
| T1568 | Resolución dinámica (DGA, fast-flux) |
| T1132 | Codificación de datos en C2 |
| T1095 | Protocolo no de capa de aplicación |
| Intervalo de Beacon | Tiempo entre conexiones de verificación C2 |
| Jitter | Variación aleatoria en el intervalo del beacon |
| DGA | Algoritmo de generación de dominios |
| Fast-Flux | Resolución DNS que cambia rápidamente |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| RITA (Real Intelligence Threat Analytics) | Detección automatizada de beacons en registros de Zeek |
| Splunk | Análisis estadístico de beacons con SPL |
| Elastic Security | Detección de anomalías basada en ML para beaconing |
| Zeek/Bro | Recolección de metadatos de conexiones de red |
| Suricata | IDS de red con huellas JA3/JA4 |
| VirusTotal | Verificación de reputación de dominios e IPs |
| PassiveDNS | Datos históricos de resolución DNS |
| Flare | Detección de perfiles C2 |

## Escenarios Comunes

1. **Beacon de Cobalt Strike**: *Beaconing* HTTP/HTTPS con tiempo de espera y jitter configurables hacia perfiles C2 maleables.
2. **C2 por Tunelización DNS**: Exfiltración de datos y recepción de comandos mediante consultas DNS TXT/CNAME codificadas hacia dominios controlados por el atacante.
3. **Sliver C2 sobre HTTPS**: Framework C2 moderno que utiliza HTTPS con intervalos de beacon configurables y *domain fronting*.
4. **C2 Basado en DGA**: Malware que genera dominios aleatorios diariamente, mientras el adversario registra próximos dominios para C2.
5. **Abuso de Servicios Legítimos**: C2 sobre servicios legítimos en la nube (Azure, AWS, Slack, Discord, Telegram).

## Formato de Salida

```
Hunt ID: TH-C2-[DATE]-[SEQ]
Source IP: [Internal IP]
Source Host: [Hostname]
Destination: [Domain/IP]
Protocol: [HTTP/HTTPS/DNS/Custom]
Beacon Interval: [Average seconds]
Jitter: [Percentage]
Connection Count: [Total connections]
Data Volume: [Bytes sent/received]
First Seen: [Timestamp]
Last Seen: [Timestamp]
Domain Age: [Days]
TI Match: [Yes/No - source]
Risk Level: [Critical/High/Medium/Low]
```
