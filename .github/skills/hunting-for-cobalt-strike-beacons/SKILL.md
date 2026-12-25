---
name: hunting-for-cobalt-strike-beacons
description: 'Detecta tráfico de comando y control de beacons de Cobalt Strike utilizando firmas de certificados TLS predeterminados (serial 8BB00EE), huellas JA3/JA3S/JARM, coincidencia de patrones de perfiles HTTP malleable C2 y análisis de jitter/intervalos de beacon, implementado con registros de red de Zeek, reglas IDS de Suricata y análisis PCAP en Python. Usar al buscar callbacks de beacons de Cobalt Strike en tráfico de red o al construir reglas de detección para este framework C2.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- cobalt-strike
- beacon
- threat-hunting
- c2
- zeek
- suricata
- ja3
- jarm
- network-forensics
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

# Búsqueda de Beacons de Cobalt Strike

## Descripción General

Cobalt Strike es el framework de comando y control más utilizado tanto por red teams como por actores de amenazas. Beacon, su carga útil principal, se comunica con los *team servers* mediante perfiles HTTP/HTTPS/DNS configurables que pueden imitar tráfico legítimo. Sin embargo, las configuraciones predeterminadas y los patrones de comportamiento siguen siendo detectables mediante análisis de certificados TLS (número de serie predeterminado `8BB00EE`), huellas JA3/JA3S, análisis de jitter e intervalos de beacon y coincidencia de patrones de perfiles HTTP maleables. Esta habilidad cubre la creación de capacidades de detección utilizando registros de red de Zeek, reglas IDS de Suricata y análisis de PCAP basado en Python para identificar callbacks de beacons en el tráfico de red.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran búsqueda de beacons de Cobalt Strike
- Al construir reglas de detección o consultas de threat hunting para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Zeek 6.0+ con los paquetes JA3 y HASSH instalados
- Suricata 7.0+ con el conjunto de reglas Emerging Threats
- Python 3.9+ con las bibliotecas `scapy` y `dpkt`
- Capturas de tráfico de red (PCAP) o registros de Zeek en vivo
- RITA (Real Intelligence Threat Analytics) para puntuación de beacons
- Fuentes de inteligencia de amenazas con IOCs conocidos de Cobalt Strike

## Pasos

### Paso 1: Análisis de Certificados TLS
Detectar certificados predeterminados de Cobalt Strike utilizando huellas JA3S, números de serie de certificados y huellas JARM en `ssl.log` de Zeek.

### Paso 2: Análisis de Intervalos de Beacon
Analizar los patrones de temporización de conexiones para identificar intervalos de callback regulares con jitter configurable, característicos del comportamiento de un beacon.

### Paso 3: Detección de Perfiles HTTP
Comparar patrones de solicitudes HTTP (rutas URI, cabeceras, user-agents) con perfiles C2 maleables conocidos.

### Paso 4: Correlacionar y Puntuar
Combinar múltiples indicadores (TLS + temporización + perfil HTTP) en una puntuación compuesta de confianza de beacon.

## Salida Esperada

Informe JSON con los candidatos a beacon detectados, puntuaciones de confianza, huellas TLS, análisis de temporización, coincidencias de perfiles HTTP y acciones de respuesta recomendadas.
