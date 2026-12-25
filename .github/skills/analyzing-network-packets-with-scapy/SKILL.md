---
name: analizando-paquetes-red-con-scapy
description: Usa Scapy para craftar, enviar, capturar y descomponer paquetes TCP/UDP/ICMP/DNS, analizar archivos pcap, implementar escaneos SYN, y detectar tráfico anómalo como paquetes fragmentados o malformados. Úsalo cuando realices reconocimiento rojo autorizado, análisis forense de nivel de protocolo, o construyas sistemas de detección de anomalías de tráfico durante pruebas de seguridad.
domain: ciberseguridad
subdomain: seguridad-red
tags:
- scapy
- analisis-de-paquetes
- forensic-red
- descomposicion-de-protocolos
- pcap
- analisis-de-trafico
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1040
- T1071
- T1046
- T1557
---
# Análisis de Paquetes Red con Scapy

## Descripción general

Scapy es una biblioteca de manipulación de paquetes en Python que permite crear, enviar, capturar y descomponer paquetes red a nivel granular de protocolos. Esta habilidad cubre el uso de Scapy para tareas relevantes en seguridad, incluyendo la creación de paquetes TCP/UDP/ICMP, análisis de archivos pcap, extracción de valores de campos de protocolo, implementación de escaneos SYN, análisis de consultas DNS y detección de patrones de tráfico anómalo como paquetes fragmentados inusuales o encabezados malformados.

## Cuándo usarlo

- Cuando investigues incidentes de seguridad que requieran el análisis de paquetes red con Scapy
- Cuando construyas reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando analistas SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando valides la cobertura de supervisión de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.8+ con la biblioteca `scapy` instalada (`pip install scapy`)
- Privilegios root/administrador para operaciones de socket raw (captura, envío)
- Npcap (Windows) o libpcap (Linux) para captura de paquetes
- Autorización para realizar operaciones de paquetes en la red objetivo

## Pasos

1. Lectura y parseo de archivos pcap/pcapng con `dpdcap()` para análisis sin conexión
2. Extracción de capas de protocolo (IP, TCP, UDP, DNS, HTTP) y valores de campos
3. Cálculo de estadísticas de tráfico: top talkers, distribución de protocolos, frecuencia de puertos
4. Detección de patrones SYN flood mediante análisis de ratios de flags TCP
5. Identificación de indicadores de exfiltración DNS mediante análisis de longitud y entropía de consultas
6. Creación de paquetes de prueba personalizados para pruebas rojas autorizadas
7. Exportación de hallazgos como informe estructurado en JSON

## Salida esperada

Informe JSON que contiene estadísticas de paquetes, distribución de protocolos, IPs de origen/destino más activas, anomalías detectadas (ataques SYN flood, indicadores de túnel DNS, ataques por fragmentación), y resúmenes por flujo.