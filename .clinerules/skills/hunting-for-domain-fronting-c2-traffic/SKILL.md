---
name: hunting-for-domain-fronting-c2-traffic
description: 'Detecta tráfico C2 con domain fronting analizando discrepancias entre SNI y la cabecera HTTP Host en registros de proxy e inspeccionando inconsistencias en certificados TLS con pyOpenSSL. Usar al buscar tráfico de comando y control oculto tras dominios legítimos de CDN o al investigar registros de proxy/TLS en busca de señales de evasión mediante domain fronting.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- domain-fronting
- c2-detection
- tls-inspection
- proxy-logs
- pyopenssl
- threat-hunting
- network-security
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Network Traffic Community Deviation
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

# Búsqueda de Tráfico C2 con Domain Fronting

## Descripción General

El *domain fronting* (MITRE ATT&CK T1090.004) es una técnica en la que los atacantes utilizan diferentes nombres de dominio en el campo TLS SNI y en la cabecera HTTP Host para camuflar tráfico C2 tras dominios legítimos alojados en CDN. Esta habilidad detecta el *domain fronting* analizando registros de proxy/puerta de enlace web para encontrar discrepancias entre SNI y la cabecera Host, examinando certificados TLS para identificar proveedores CDN, marcando conexiones donde el SNI apunta a un dominio de alta reputación pero la cabecera Host apunta a un dominio controlado por el atacante, y correlacionando con rangos de IP conocidos de proveedores CDN.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran búsqueda de tráfico C2 con *domain fronting*
- Al construir reglas de detección o consultas de threat hunting para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Registros de proxy web o puerta de enlace web segura con campos SNI y cabecera Host
- Python 3.8+ con las bibliotecas `pyOpenSSL` y `cryptography`
- Inspección TLS habilitada en el proxy para visibilidad de la cabecera Host
- Listas de rangos de IP de proveedores CDN (CloudFront, Azure CDN, Cloudflare)

## Pasos

1. Analizar registros de proxy para obtener conexiones que incluyan tanto el campo SNI como la cabecera Host
2. Comparar el dominio SNI con la cabecera HTTP Host en busca de discrepancias
3. Extraer los campos Subject y SAN del certificado TLS utilizando `pyOpenSSL`
4. Identificar conexiones alojadas en CDN mediante el emisor del certificado y los rangos de IP
5. Marcar casos de *domain fronting* de alta confianza donde SNI y Host difieran en IPs de CDN
6. Asignar puntuación a las alertas según el diferencial de reputación de los dominios
7. Generar informe de detección con contexto de flujo de red

## Salida Esperada

Informe JSON con los indicadores de *domain fronting* detectados, pares SNI-Host, detalles del certificado, identificación del proveedor CDN, puntuaciones de confianza y mapeo a técnicas MITRE ATT&CK.
