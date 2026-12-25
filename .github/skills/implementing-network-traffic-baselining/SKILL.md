---
name: implementacion-de-lineas-base-del-trafico-de-red
description: Construye líneas base del tráfico de red a partir de exportaciones CSV o JSON de
  NetFlow/IPFIX utilizando Python pandas, calculando distribuciones de volumen por hora y por día,
  estadísticas por host y por protocolo/puerto, y perfiles de mayores emisores (top talkers), para
  luego marcar valores atípicos mediante detección de anomalías por puntuación z (z-score) e IQR.
  Usar cuando un analista del SOC necesite establecer patrones normales de tráfico y detectar
  desviaciones como picos de exfiltración de datos, beaconing o uso inusual de puertos a partir
  de datos históricos de flujo.
domain: cybersecurity
subdomain: network-security
tags:
- netflow
- ipfix
- analisis-de-trafico
- lineas-base
- deteccion-de-anomalias
- pandas
- monitoreo-de-red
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
---

# Implementación de líneas base del tráfico de red

## Descripción general

Las líneas base del tráfico de red establecen patrones normales de comunicación analizando datos históricos de NetFlow/IPFIX para crear perfiles estadísticos del comportamiento esperado. Esta habilidad utiliza Python pandas para calcular distribuciones de tráfico por hora y por día, recuentos de bytes/paquetes por host, proporciones de protocolos y perfiles de los N mayores emisores (top-N talkers). Las anomalías se detectan utilizando umbrales de puntuación z (z-score) y métodos de valores atípicos IQR (rango intercuartílico), lo que permite a los analistas del SOC identificar desviaciones como picos de exfiltración de datos, patrones de beaconing y uso inusual de puertos.

## Cuándo usarlo

- Al implementar o configurar capacidades de líneas base del tráfico de red en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Datos de flujo NetFlow v5/v9 o IPFIX exportados como CSV o JSON
- Python 3.8+ con las librerías `pandas` y `numpy`
- Datos históricos de flujo (se recomienda un mínimo de 7 días para la línea base)

## Pasos

1. Ingerir registros de NetFlow/IPFIX desde exportaciones CSV o JSON
2. Calcular las distribuciones de volumen de tráfico por hora y por día (bytes, paquetes, flujos)
3. Construir perfiles de línea base por IP de origen con media, mediana y desviación estándar
4. Calcular líneas base de distribución de protocolos y puertos
5. Aplicar detección de anomalías por puntuación z (z-score) para identificar valores atípicos estadísticos
6. Marcar los flujos que excedan los umbrales basados en IQR como anomalías potenciales
7. Generar el informe de línea base con alertas de anomalías

## Salida esperada

Informe JSON que contiene líneas base de tráfico (perfiles por hora y por día), estadísticas por host, anomalías detectadas con puntuaciones z y clasificaciones de mayores emisores (top talkers) con indicadores de desviación.
