---
name: analyzing-cobaltstrike-malleable-c2-profiles
description: Parsear y analizar perfiles C2 maleables de Cobalt Strike con dissect.cobaltstrike (perfiles y configuraciones beacon-payload) y pyMalleableC2 (análisis AST) para extraer transformaciones HTTP/DNS, URI, encabezados, sleep/jitter y comportamiento de inyección, luego generar firmas de detección de red. Utilizar cuando se esté reverse-engineering un perfil maleable capturado o al construir detectores contra el tráfico de Beacon de Cobalt Strike.
domain: cybersecurity
subdomain: malware-analysis
tags:
- cobalt-strike
- malleable-c2
- c2-detection
- beacon-analysis
- network-signatures
- threat-hunting
- red-team-tools
nist_csf:
- DE.AE-02
- RS.AN-03
- ID.RA-01
- DE.CM-01
mitre_attack:
- T1071.001
- T1573.002
- T1001.003
- T1090.004
- T1102
---
# Análisis de perfiles C2 maleables de CobaltStrike

## Descripción general

Los perfiles Cobalt Strike Malleable C2 son scripts de lenguaje específico de dominio que personalizan la forma en que Beacon se comunica con el servidor del equipo, definiendo transformaciones de solicitud/respuesta HTTP, intervalos de suspensión, valores de fluctuación, agentes de usuario, rutas URI y comportamiento de inyección de procesos. Los actores de amenazas utilizan perfiles maleables para disfrazar el tráfico C2 como servicios legítimos (Amazon, Google, Slack). El análisis de estos perfiles revela indicadores de red para la detección: patrones URI, encabezados HTTP, transformaciones POST/GET, configuraciones DNS y técnicas de inyección de procesos. La biblioteca ` dissect.cobaltstrike ` puede analizar archivos de perfil y extraer configuraciones de cargas útiles de balizas, mientras que ` pyMalleableC2 ` proporciona análisis basado en AST- utilizando la gramática de Lark para la manipulación y validación de perfiles programáticos.

## Cuándo utilizar

- Al investigar incidentes de seguridad que requieren analizar perfiles c2 maleables de cobaltstrike
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.9+ con ` dissect.cobaltstrike ` y/o ` pyMalleableC2 `
- Ejemplos de perfiles Maleable C2 (disponibles en repositorios públicos)
- Comprensión del protocolo HTTP y el modelo de comunicación de baliza Cobalt Strike.
- Herramientas de monitoreo de red (Suricata/Snort) para implementación de firmas.
- Herramientas de análisis PCAP para validación de tráfico.

## Pasos

1. Instalar bibliotecas: ` pip install dissect.cobaltstrike ` o ` pip install pyMalleableC2 `
2. Analizar perfil con ` C2Profile.from_path("profile.profile")`
3. Extraiga las configuraciones del bloque HTTP GET/POST (URI, encabezados, parámetros)
4. Identificar cadenas de agentes de usuario y objetivos falsos
5. Extraiga el tiempo de suspensión, el porcentaje de fluctuación y la configuración de la baliza DNS
6. Analizar la configuración de inyección del proceso (generación, técnica de asignación)
7. Genere firmas Suricata/Snort a partir de indicadores de red extraídos
8. Compare el perfil con colecciones de perfiles de actores de amenazas conocidos
9. Extraer URI de preparación y mecanismos de entrega de carga útil
10. Producir un informe de detección con IOC y firmas de red recomendadas.

## Salida esperada

Un informe JSON que contiene URI C2 extraídos, encabezados HTTP, agentes de usuario, configuraciones de suspensión/jitter, configuración de inyección de procesos, rutas de proceso generadas, configuraciones de DNS y reglas de detección compatibles con Suricata generadas.