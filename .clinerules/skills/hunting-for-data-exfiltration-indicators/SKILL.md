---
name: hunting-for-data-exfiltration-indicators
description: 'Busca indicios de exfiltración de datos analizando telemetría de red de Zeek y Suricata en busca de flujos inusuales, tunelización DNS mediante consultas TXT grandes/frecuentes, cargas a almacenamiento personal en la nube y abuso de canales cifrados, correlacionados con inteligencia de amenazas sobre dominios de destino. Usar al buscar robo de datos en un entorno comprometido, investigar volúmenes salientes inusuales o determinar qué datos fueron robados durante la respuesta a incidentes.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- mitre-attack
- data-exfiltration
- dlp
- network-analysis
- proactive-detection
atlas_techniques:
- AML.T0024
- AML.T0056
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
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
- T1048
---

# Búsqueda de Indicadores de Exfiltración de Datos

## Cuándo Usar

- Al buscar robo de datos en entornos comprometidos
- Después de detectar volúmenes o patrones inusuales de transferencia saliente de datos
- Al investigar posibles robos de datos por amenazas internas
- Durante la respuesta a incidentes para determinar qué datos fueron robados
- Cuando la inteligencia de amenazas indique campañas de exfiltración dirigidas a tu sector

## Requisitos Previos

- Registros de proxy de red/firewall con métricas de transferencia de datos a nivel de bytes
- Solución DLP o CASB con visibilidad de cargas en la nube
- Registros de consultas DNS para detección de exfiltración por DNS
- Registros de puerta de enlace de correo electrónico para monitoreo de archivos adjuntos
- SIEM con capacidades de detección de anomalías en volumen de datos

## Flujo de Trabajo

1. **Definir Canales de Exfiltración**: Identificar canales potenciales (cargas HTTP/S, tunelización DNS, archivos adjuntos de correo, almacenamiento en la nube, medios extraíbles, protocolos cifrados).
2. **Establecer Línea Base de Flujos Normales**: Establecer volúmenes base de transferencia saliente por usuario, host y destino durante una ventana de 30 días.
3. **Detectar Anomalías de Volumen**: Identificar hosts o usuarios que transfieran significativamente más datos que la línea base hacia destinos externos.
4. **Analizar Destinos de Transferencia**: Verificar dominios/IPs de destino con inteligencia de amenazas e identificar dominios recién registrados, almacenamiento personal en la nube e infraestructura extranjera.
5. **Inspeccionar Abuso de Protocolos**: Buscar tunelización DNS (consultas TXT grandes/frecuentes), tunelización ICMP o datos ocultos en protocolos permitidos.
6. **Correlacionar con Acceso a Archivos**: Vincular los indicadores de exfiltración con eventos de acceso a archivos en recursos compartidos sensibles, bases de datos o repositorios.
7. **Informar y Contener**: Documentar hallazgos con evidencia, estimar la exposición de datos y recomendar acciones de contención.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1041 | Exfiltración sobre canal C2 |
| T1048 | Exfiltración sobre protocolo alternativo |
| T1048.001 | Exfiltración sobre protocolo cifrado simétrico no C2 |
| T1048.002 | Exfiltración sobre protocolo cifrado asimétrico no C2 |
| T1048.003 | Exfiltración sobre protocolo sin cifrar/ofuscado no C2 |
| T1567 | Exfiltración sobre servicio web |
| T1567.002 | Exfiltración a almacenamiento en la nube |
| T1052 | Exfiltración sobre medio físico |
| T1029 | Transferencia programada |
| T1030 | Límites de tamaño de transferencia de datos (staging) |
| T1537 | Transferencia de datos a cuenta en la nube |
| T1020 | Exfiltración automatizada |

## Herramientas y Sistemas

| Herramienta | Propósito |
|-------------|-----------|
| Splunk | SIEM para análisis de volumen de datos y consultas SPL |
| Zeek | Metadatos de red para análisis de flujos de datos |
| Microsoft Defender for Cloud Apps | CASB para exfiltración en la nube |
| Netskope | DLP en la nube y detección de exfiltración |
| Suricata | IDS de red para detección de anomalías de protocolo |
| RITA | Detección de exfiltración DNS y beaconing |
| ExtraHop | Análisis de tráfico de red para flujos de datos |

## Escenarios Comunes

1. **Exfiltración a Almacenamiento en la Nube**: Un usuario sube documentos sensibles a Google Drive o Dropbox personal a través del navegador.
2. **Tunelización DNS**: El malware exfiltra datos codificados en consultas de subdominios DNS hacia un servidor de nombres controlado por el atacante.
3. **Carga HTTPS**: Un sistema comprometido envía grandes bloques de datos mediante POST a un servidor C2 sobre HTTPS cifrado.
4. **Exfiltración mediante Adjuntos de Correo**: Una amenaza interna reenvía documentos sensibles a cuentas de correo personales.
5. **Preparación y Compresión**: El adversario prepara datos en archivos comprimidos antes de una exfiltración lenta para evitar ser detectado.

## Formato de Salida

```
Hunt ID: TH-EXFIL-[DATE]-[SEQ]
Exfiltration Channel: [HTTP/DNS/Email/Cloud/USB]
Source: [Host/User]
Destination: [Domain/IP/Service]
Data Volume: [Bytes/MB/GB]
Time Period: [Start - End]
Protocol: [HTTPS/DNS/SMTP/SMB]
Files Involved: [Count/Types]
Risk Level: [Critical/High/Medium/Low]
Confidence: [High/Medium/Low]
```
