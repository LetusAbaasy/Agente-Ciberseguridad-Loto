---
name: detección-de-amenazas-internas-con-ueba
description: Implementa User and Entity Behavior Analytics (UEBA) usando Elasticsearch/OpenSearch
  para construir líneas base de comportamiento, calcular puntuaciones de anomalía, realizar
  análisis de grupos de pares y alertar sobre indicadores de amenazas internas como exfiltración
  de datos, abuso de privilegios y acceso no autorizado. Úsalo al construir o ajustar un
  pipeline de UEBA en lugar de una caza manual puntual.
domain: ciberseguridad
subdomain: detección-de-amenazas
tags:
- ueba
- amenaza-interna
- detección-de-anomalías
- elasticsearch
- análisis-de-comportamiento
- aprendizaje-automático
- siem
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-06
- ID.RA-05
mitre_attack:
- T1078
- T1190
- T1059
- T1048
- T1041
---

# Detección de Amenazas Internas con UEBA

## Visión General

User and Entity Behavior Analytics (UEBA) va más allá de la detección estática basada en reglas para modelar el comportamiento normal de usuarios, hosts y aplicaciones, y luego marcar desviaciones estadísticamente significativas que puedan indicar amenazas internas. Usando Elasticsearch como backend analítico, esta habilidad cubre la construcción de líneas base de comportamiento a partir de registros de autenticación, eventos de acceso a archivos y actividad de red, el cálculo de puntuaciones de riesgo mediante desviación estadística y comparación con grupos de pares, y la correlación de múltiples indicadores de baja confianza en alertas de amenazas internas de alta confianza.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar amenazas internas con UEBA
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Clúster de Elasticsearch 8.x u OpenSearch 2.x con datos de auditoría de seguridad
- Fuentes de registro: autenticación de Active Directory, VPN, DLP, acceso a servidor de archivos, correo electrónico
- Python 3.9+ con la biblioteca cliente `elasticsearch`
- Período base de más de 30 días de datos de actividad normal de usuarios
- Grupos de pares definidos según departamento, rol o función laboral

## Pasos

### Paso 1: Ingerir y Normalizar Registros de Actividad
Configura pipelines de registros para ingerir registros de autenticación, acceso a archivos, correo electrónico y red en Elasticsearch con un campo unificado de identidad de usuario.

### Paso 2: Construir Líneas Base de Comportamiento
Calcula líneas base por usuario para horarios de inicio de sesión, volumen de datos, uso de aplicaciones y patrones de acceso en una ventana móvil de 30 días mediante agregaciones de Elasticsearch.

### Paso 3: Calcular Puntuaciones de Anomalía
Compara la actividad actual frente a las líneas base usando desviación z-score y comparación con grupos de pares para generar puntuaciones de riesgo por usuario.

### Paso 4: Correlacionar y Alertar
Combina múltiples indicadores anómalos (horarios inusuales + descargas masivas + acceso a nuevos sistemas) en puntuaciones de riesgo compuestas que activen flujos de trabajo de investigación en el SOC.

## Salida Esperada

Informe JSON que contenga puntuaciones de riesgo por usuario, detalles de actividad anómala, desviaciones respecto al grupo de pares y acciones de investigación recomendadas.
