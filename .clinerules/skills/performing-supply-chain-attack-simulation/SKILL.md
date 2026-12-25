---
name: simulacion-de-ataque-a-la-cadena-de-suministro
description: >-
  Simula y detecta ataques a la cadena de suministro de software: detección de typosquatting
  mediante distancia de Levenshtein contra nombres populares de paquetes PyPI, pruebas de
  confusión de dependencias frente a registros privados, verificación de hashes SHA-256 de
  paquetes y escaneo de CVEs conocidos con pip-audit. Úsese al auditar las dependencias de un
  proyecto en busca de paquetes maliciosos o confundidos, o al evaluar el riesgo en la cadena
  de suministro de registros de paquetes.
domain: cybersecurity
subdomain: application-security
tags:
- cadena-de-suministro
- typosquatting
- confusion-dependencias
- verificacion-paquetes
- pip-audit
- PyPI
- analisis-composicion-software
nist_csf:
- PR.PS-01
- PR.PS-04
- ID.RA-01
- PR.DS-10
mitre_attack:
- T1078
- T1190
- T1059
- T1195
- T1554
---

# Realización de simulación de ataque a la cadena de suministro

## Descripción general

Los ataques a la cadena de suministro de software explotan la confianza en los registros de paquetes mediante typosquatting (registrar nombres similares a paquetes populares), confusión de dependencias (publicar paquetes públicos con versiones superiores que coinciden con nombres privados) y distribución de paquetes comprometidos. Esta habilidad detecta estos vectores de ataque calculando la distancia de Levenshtein entre nombres de paquetes y paquetes populares de PyPI, verificando la integridad de los paquetes mediante comparación de hashes SHA-256, escaneando CVEs conocidos con pip-audit y probando el orden de resolución de dependencias ante vulnerabilidades de confusión.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren simulación de ataques a la cadena de suministro
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Python 3.9+ con `pip-audit`, `Levenshtein` y `requests`
- Acceso a la API JSON de PyPI (https://pypi.org/pypi/{package}/json)
- Acceso de red para la recuperación de metadatos de paquetes


> **Aviso legal:** Esta habilidad es únicamente para pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no sean de su propiedad o para los cuales no tenga permiso por escrito es ilegal y puede violar las leyes de fraude informático.

## Áreas clave de detección

1. **Typosquatting** — comparar nombres de paquetes contra los principales paquetes de PyPI usando umbrales de distancia de edición
2. **Confusión de dependencias** — verificar si los nombres de paquetes internos existen en el PyPI público con números de versión superiores
3. **Verificación de hashes** — descargar paquetes y verificar que los resúmenes SHA-256 coincidan con los hashes publicados
4. **Escaneo de vulnerabilidades** — auditar los paquetes instalados contra las bases de datos de avisos OSV y PyPA
5. **Anomalías de metadatos** — marcar paquetes con correos electrónicos de autor sospechosos, páginas de inicio faltantes o fechas de primera carga muy recientes

## Salida

Informe JSON con puntuaciones de riesgo por paquete, vectores de ataque detectados, resultados de verificación de hashes y hallazgos de CVE.
