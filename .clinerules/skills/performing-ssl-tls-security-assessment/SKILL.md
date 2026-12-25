---
name: evaluacion-de-seguridad-ssl-tls
description: >-
  Evalúa configuraciones de servidores SSL/TLS utilizando la biblioteca de escaneo
  de Python sslyze para analizar versiones de protocolo admitidas, fortaleza de suites
  de cifrado, validación de cadena de certificados, cumplimiento de HSTS, grapado OCSP
  (OCSP stapling) y vulnerabilidades conocidas como Heartbleed y ROBOT. Úsese al realizar
  una evaluación de seguridad de la configuración TLS de un servidor o al verificar la
  remediación de debilidades en cifrados/certificados.
domain: cybersecurity
subdomain: network-security
tags:
- seguridad-red
- ssl
- tls
- sslyze
- certificado
- suites-cifrado
- evaluacion-vulnerabilidades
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
- T1553
---
# Realización de evaluación de seguridad SSL/TLS

## Descripción general

Evalúe configuraciones de servidores SSL/TLS utilizando `sslyze`, una biblioteca de escaneo rápida basada en Python. Esta habilidad cubre la evaluación de versiones de protocolo admitidas (SSLv2/3, TLS 1.0-1.3), la fortaleza de suites de cifrado, la validación de cadenas de certificados, el cumplimiento de HSTS, el grapado OCSP y el escaneo de vulnerabilidades conocidas como Heartbleed, ROBOT y debilidades en la renegociación de sesiones.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren evaluación de seguridad SSL/TLS
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Python 3.9+ con la biblioteca `sslyze` (`pip install sslyze`)
- Acceso de red a los servidores HTTPS objetivo en el puerto 443
- Comprensión de las versiones del protocolo TLS y clasificaciones de suites de cifrado

## Pasos

### Paso 1: Configurar el escaneo del servidor
Cree un `ServerScanRequest` con `ServerNetworkLocation` especificando el nombre de host y puerto objetivo.

### Paso 2: Ejecutar el escaneo TLS
Utilice el `Scanner` de `sslyze` para encolar y ejecutar escaneos para todos los comandos de verificación TLS de forma concurrente.

### Paso 3: Analizar resultados
Evalúe las suites de cifrado aceptadas, la validez del certificado, las versiones de protocolo y los resultados del escaneo de vulnerabilidades.

### Paso 4: Generar informe de seguridad
Produzca un informe JSON con hallazgos de cumplimiento y recomendaciones de remediación.

## Salida esperada

Informe JSON con los protocolos admitidos, suites de cifrado aceptadas, detalles del certificado, resultados de vulnerabilidades (Heartbleed, ROBOT) y estado de HSTS.
