---
name: deteccion-de-configuraciones-erroneas-de-cuentas-de-almacenamiento-azure
description: Audita cuentas de almacenamiento Azure Blob y ADLS en busca de exposición de acceso
  público, tokens SAS débiles o de larga duración, cifrado en reposo faltante, tráfico solo HTTPS
  deshabilitado y versiones obsoletas de TLS, utilizando el SDK de Python azure-mgmt-storage para
  generar un informe con puntuación de riesgo. Úsese al evaluar cuentas de almacenamiento de una
  suscripción de Azure por configuraciones erróneas, construir controles de postura de seguridad en
  la nube o investigar una sospecha de exposición de datos mediante acceso público a blobs.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- Azure
- cuentas-de-almacenamiento
- almacenamiento-blob
- ADLS
- tokens-SAS
- cifrado
- acceso-publico
- configuracion-erronea-nube
- azure-mgmt-storage
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1530
- T1078.004
- T1619
- T1580
---

# Detección de configuraciones erróneas de cuentas de almacenamiento de Azure

## Descripción general

Las cuentas de almacenamiento de Azure son un objetivo frecuente para los atacantes debido al acceso público mal configurado, tokens SAS de larga duración, falta de cifrado y versiones obsoletas de TLS. Esta habilidad utiliza el SDK de Python `azure-mgmt-storage` con `StorageManagementClient` para enumerar todas las cuentas de almacenamiento en una suscripción, inspeccionar sus propiedades de seguridad, listar contenedores blob para verificar la configuración de acceso público y generar un informe de auditoría con puntuación de riesgo identificando configuraciones erróneas críticas.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar configuraciones erróneas de cuentas de almacenamiento de Azure
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.9+ con `azure-mgmt-storage` y `azure-identity`
- Entidad de servicio (service principal) de Azure con rol Reader en la suscripción objetivo
- Variables de entorno: `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_SUBSCRIPTION_ID`

## Áreas clave de detección

1. **Acceso público a blobs** — `allow_blob_public_access` habilitado en la cuenta de almacenamiento o contenedores individuales configurados con nivel de acceso Blob/Container
2. **Aplicación de HTTPS** — `enable_https_traffic_only` deshabilitado, lo que permite tráfico HTTP sin cifrar
3. **Versión mínima de TLS** — cuentas que aceptan TLS 1.0 o TLS 1.1 en lugar de un mínimo de TLS 1.2
4. **Cifrado en reposo** — cifrado del servicio de almacenamiento no habilitado o sin claves administradas por el cliente
5. **Reglas de red** — acción predeterminada establecida en `Allow` en lugar de `Deny`, exponiendo el almacenamiento a todas las redes
6. **Riesgos de tokens SAS** — SAS a nivel de cuenta con permisos excesivamente amplios o duración excesiva

## Salida

Informe en JSON con hallazgos por cuenta, calificaciones de gravedad (Critical/High/Medium/Low) y recomendaciones de remediación alineadas con los controles de CIS Azure Benchmark.
