---
name: realizacion-de-analisis-de-trafico-de-red-con-tshark
description: Automatiza el análisis de tráfico de red utilizando tshark (CLI de Wireshark) y pyshark para calcular estadísticas de distribución de protocolos, detectar flujos sospechosos como escaneos de puertos y beaconing, extraer IOC (IP, dominios, URL) e identificar patrones de túneles DNS en archivos PCAP. Úsalo cuando se requiera un análisis automatizado y repetible de capturas de paquetes en lugar de inspección interactiva.
domain: cybersecurity
subdomain: network-security
tags:
- tshark
- pyshark
- pcap
- analisis-de-paquetes
- forense-de-red
- wireshark
- analisis-de-trafico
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
- T1005
---

# Realización de análisis de tráfico de red con TShark

## Descripción general

Esta habilidad automatiza el análisis de capturas de paquetes mediante `tshark` (CLI de Wireshark) y `pyshark` (envoltorio de Python). Extrae estadísticas de distribución de protocolos, identifica flujos de red sospechosos (escaneos de puertos, beaconing, exfiltración de datos), extrae IOC (IP, dominios, URL) y detecta patrones de túneles DNS a partir de archivos PCAP.

## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren análisis de tráfico de red con tshark
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- `tshark` (CLI de Wireshark) instalado y en el `PATH`
- Python 3.8+ con la biblioteca `pyshark`
- Archivo de captura PCAP o PCAPNG para analizar

## Pasos

1. **Extraer estadísticas de protocolos** — Generar estadísticas de jerarquía de protocolos y conversaciones a partir de la captura
2. **Identificar principales emisores** — Clasificar las IP de origen y destino por volumen y número de conexiones
3. **Detectar flujos sospechosos** — Marcar patrones de escaneo de puertos, uso inusual de puertos y conexiones de alta frecuencia
4. **Extraer IOC de red** — Obtener direcciones IP únicas, dominios de consultas DNS y URL del tráfico HTTP
5. **Analizar tráfico DNS** — Detectar túneles DNS mediante consultas a subdominios de alta entropía y exceso de registros TXT
6. **Generar informe de análisis** — Producir un informe estructurado con resúmenes de flujos e indicadores de amenaza

## Salida esperada

- Informe JSON con estadísticas de protocolos y principales emisores
- Detecciones de flujos sospechosos con niveles de severidad
- IOC extraídos (IP, dominios, URL)
- Resultados del análisis de anomalías DNS