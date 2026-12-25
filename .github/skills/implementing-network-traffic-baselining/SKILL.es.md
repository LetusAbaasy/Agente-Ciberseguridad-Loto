---
name: implementing-network-traffic-baselining
description: Crea líneas base del tráfico de red a partir de exportaciones CSV o JSON de NetFlow/IPFIX mediante Python pandas, calculando distribuciones de volumen por hora y día, estadísticas por host y de protocolo/puerto, y perfiles de los principales comunicadores; después marca valores atípicos mediante detección de anomalías con puntuación z e IQR. Úsalo cuando un analista de SOC necesite establecer patrones normales de tráfico y poner de manifiesto desviaciones como picos de exfiltración de datos, beaconing o uso inusual de puertos a partir de datos históricos de flujos.
domain: cybersecurity
subdomain: network-security
tags:
- netflow
- ipfix
- traffic-analysis
- baselining
- anomaly-detection
- pandas
- network-monitoring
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
language: es
---

# Implementación de la creación de líneas base del tráfico de red

## Descripción general

La creación de líneas base del tráfico de red establece patrones normales de comunicación mediante el análisis de datos históricos de NetFlow/IPFIX para crear perfiles estadísticos del comportamiento esperado. Esta habilidad usa Python pandas para calcular distribuciones horarias y diarias del tráfico, recuentos de bytes y paquetes por host, proporciones de protocolos y perfiles de los principales comunicadores. Las anomalías se detectan mediante umbrales de puntuación z y métodos de valores atípicos basados en IQR (rango intercuartílico), lo que permite a los analistas de SOC identificar desviaciones como picos de exfiltración de datos, patrones de beaconing y uso inusual de puertos.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de creación de líneas base del tráfico de red en tu entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Datos de flujos NetFlow v5/v9 o IPFIX exportados como CSV o JSON
- Python 3.8+ con las bibliotecas pandas y numpy
- Datos históricos de flujos (se recomiendan al menos 7 días para la línea base)

## Pasos

1. Ingerir registros de NetFlow/IPFIX desde exportaciones CSV o JSON
2. Calcular distribuciones horarias y diarias del volumen de tráfico (bytes, paquetes y flujos)
3. Crear perfiles de línea base por IP de origen con media, mediana y desviación estándar
4. Calcular líneas base de distribución de protocolos y puertos
5. Aplicar detección de anomalías mediante puntuación z para identificar valores atípicos estadísticos
6. Marcar como posibles anomalías los flujos que superen umbrales basados en IQR
7. Generar un informe de línea base con alertas de anomalías

## Salida esperada

Informe JSON que contiene líneas base del tráfico (perfiles horarios/diarios), estadísticas por host, anomalías detectadas con puntuaciones z y clasificaciones de los principales comunicadores con indicadores de desviación.
