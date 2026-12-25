---
name: deteccion-de-uso-de-shadow-it-en-la-nube
description: Detecta uso no autorizado de servicios SaaS y en la nube (shadow IT) analizando registros de acceso de proxy, registros de consultas DNS y datos de firewall/netflow con Python pandas para agregar tráfico por dominio, clasificar dominios según categorías SaaS conocidas y puntuar el riesgo por volumen de datos y número de usuarios. Úsalo al auditar una organización en busca de uso no autorizado de nube/SaaS o generar un informe de descubrimiento de shadow IT con recomendaciones de remediación.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- shadow-IT
- descubrimiento-SaaS
- registros-proxy
- analisis-DNS
- netflow
- seguridad-en-la-nube
- pandas
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1567.002
- T1526
- T1078.004
- T1213
---

# Detección de Uso de Shadow IT en la Nube

## Visión General

Shadow IT se refiere a aplicaciones SaaS y servicios en la nube no autorizados que se utilizan sin aprobación de TI. Esta habilidad analiza registros de proxy, registros de consultas DNS y datos de firewall/netflow para identificar uso no autorizado de servicios en la nube, clasificar dominios descubiertos frente a categorías SaaS conocidas, medir volúmenes de transferencia de datos y marcar servicios de alto riesgo según su postura de seguridad y requisitos de cumplimiento.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar uso de shadow IT en la nube
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Python 3.9+ con `pandas`, `tldextract`
- Registros de proxy (formato Squid, Zscaler o Palo Alto) o registros de consultas DNS
- Catálogo/lista de bloqueo de aplicaciones SaaS para clasificación
- Registros de firewall de red con resolución FQDN (opcional)

## Pasos

1. Analizar registros de acceso de proxy y extraer dominios de destino con volúmenes de tráfico
2. Analizar registros de consultas DNS para identificar dominios de servicios en la nube resueltos
3. Agregar tráfico por dominio usando pandas — bytes totales, conteos de solicitudes y usuarios únicos
4. Clasificar dominios frente a categorías SaaS conocidas (almacenamiento, correo, herramientas de desarrollo, IA)
5. Marcar servicios no autorizados que no estén en la lista de aplicaciones aprobadas
6. Calcular puntuaciones de riesgo según volumen de datos, número de usuarios y categoría del servicio
7. Generar informe de descubrimiento de shadow IT con recomendaciones de remediación

## Salida Esperada

- Informe JSON listando los servicios en la nube descubiertos con volúmenes de tráfico, conteo de usuarios, puntuaciones de riesgo y estado de aprobación
- Principales servicios no autorizados clasificados por riesgo de exfiltración de datos
