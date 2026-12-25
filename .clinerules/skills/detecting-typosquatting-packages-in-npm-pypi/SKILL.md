---
name: deteccion-de-paquetes-typosquatting-en-npm-y-pypi
description: 'Detecta ataques de typosquatting en los registros de paquetes npm y PyPI
  analizando la similitud de nombres mediante distancia de Levenshtein y otras métricas de cadena,
  examinando heurísticas de fecha de publicación para identificar paquetes creados recientemente que imitan
  paquetes establecidos, y marcando anomalías en el conteo de descargas donde paquetes sospechosos
  tienen un uso desproporcionadamente bajo respecto a sus objetivos legítimos. El analista
  consulta la API JSON de PyPI y la API del registro npm para recopilar metadatos de paquetes para
  comparación automatizada. Se activa para solicitudes que involucren detección de typosquatting de paquetes,
  análisis de confusión de dependencias, identificación de paquetes maliciosos o caza de amenazas en la
  cadena de suministro de software en registros de paquetes.

  '
domain: ciberseguridad
subdomain: seguridad-cadena-de-suministro
tags:
- typosquatting
- npm
- pypi
- cadena-de-suministro
- seguridad-de-paquetes
- Levenshtein
- confusion-de-dependencias
- paquetes-maliciosos
nist_csf:
- GV.SC-01
- GV.SC-03
- GV.SC-06
- GV.SC-07
mitre_attack:
- T1195.001
- T1195.002
- T1608.001
- T1554
---
# Detección de Paquetes Typosquatting en npm y PyPI

## Cuándo Usar

- Al auditar dependencias de proyectos para identificar paquetes cuyos nombres son sospechosamente similares a librerías populares
- Al escanear proactivamente registros de paquetes en busca de paquetes recién publicados que puedan ser typosquats de los paquetes de tu organización
- Al investigar un posible compromiso de la cadena de suministro donde un desarrollador instaló un nombre de paquete mal escrito
- Al construir monitoreo automatizado que alerte cuando aparecen nuevos paquetes con nombres cercanos a dependencias críticas
- Al evaluar el perfil de riesgo de paquetes desconocidos antes de agregarlos al árbol de dependencias de un proyecto

**No usar** como única determinación de intención maliciosa; la similitud de nombres por sí sola no prueba que un paquete sea malicioso. No usar para solicitudes masivas automatizadas de eliminación sin revisión manual de los paquetes marcados. No usar contra registros privados sin autorización.

## Requisitos Previos

- Python 3.9+ con los paquetes `requests` y `python-Levenshtein` (o `rapidfuzz`) instalados
- Acceso de red a `https://pypi.org/pypi/<package>/json` (API JSON de PyPI) y `https://registry.npmjs.org/<package>` (API del registro npm)
- Una lista de paquetes populares o críticos para monitorear (p. ej., los 1000 principales paquetes de PyPI, lista de dependencias de la organización)
- Comprensión de patrones comunes de typosquatting: omisión, transposición, inserción y sustitución de caracteres, y manipulación de guiones/guiones bajos

## Flujo de Trabajo

### Paso 1: Construir la Lista de Vigilancia de Paquetes Objetivo

Establece el conjunto de paquetes legítimos a monitorear contra typosquats:

- **Extraer dependencias del proyecto**: Analiza `requirements.txt`, `Pipfile.lock`, `package.json` o `package-lock.json` para extraer todos los nombres de dependencias directas y transitivas
- **Incluir paquetes populares**: Complementa con objetivos de alto valor del top 1000 de descargas de PyPI (disponible en `https://hugovk.github.io/top-pypi-packages/`) o principales paquetes npm por descargas
- **Agregar paquetes de la organización**: Incluye cualquier paquete publicado por tu organización que los atacantes puedan imitar para interceptar instalaciones internas
- **Normalizar nombres**: PyPI trata guiones, guiones bajos y puntos como equivalentes (normalización PEP 503: `re.sub(r"[-_.]+", "-", name).lower()`). Los nombres de paquetes npm distinguen entre mayúsculas y minúsculas, pero los paquetes con alcance usan el formato `@scope/name`. Normaliza antes de comparar.

### Paso 2: Generar Nombres Candidatos de Typosquat

Produce posibles variantes de typosquat para cada paquete objetivo:

- **Omisión de caracteres**: Elimina un carácter a la vez (`requests` -> `rquests`, `requets`, `reqests`)
- **Transposición de caracteres**: Intercambia caracteres adyacentes (`requests` -> `erquests`, `rqeuests`, `reques ts`)
- **Sustitución de caracteres**: Reemplaza caracteres por teclas adyacentes usando un mapa de distancia QWERTY (`requests` -> `rrquests`, `requesta`)
- **Inserción de caracteres**: Inserta caracteres comunes en cada posición (`requests` -> `rrequests`, `reqquests`)
- **Manipulación de separadores**: Para nombres con guiones, prueba eliminar, duplicar o reemplazar separadores (`my-package` -> `mypackage`, `my--package`, `my_package`)
- **Ataques comunes de prefijo/sufijo**: Antepón o agrega cadenas comunes (`python-requests`, `requests-python`, `requests2`, `requests-lib`)

### Paso 3: Consultar las APIs de Registros para Paquetes Candidatos

Verifica si los nombres candidatos generados realmente existen en el registro:

- **API JSON de PyPI**: Envía `GET https://pypi.org/pypi/<candidate>/json` para cada candidato. Una respuesta `200` indica que el paquete existe; `404` indica que no. Extrae de la respuesta: `info.name`, `info.version`, `info.author`, `info.summary`, `info.home_page`, `info.project_urls` y `releases` (por versión con marcas de tiempo `upload_time_iso_8601`).
- **API del registro npm**: Envía `GET https://registry.npmjs.org/<candidate>` con `Accept: application/json`. Extrae: `name`, `description`, `dist-tags.latest`, `time.created`, `time.modified`, `maintainers` y `versions`.
- **Limitación de tasa**: PyPI no publica límites de tasa pero respeta tasas razonables (1-2 solicitudes/segundo). El registro npm devuelve `429` al superar el límite; implementa retroceso exponencial.
- **Optimización por lotes**: Para listas grandes de candidatos, paraleliza solicitudes con reutilización de conexiones (`requests.Session`) y limita la concurrencia para evitar activar protecciones contra abuso.

### Paso 4: Analizar Metadatos del Paquete en Busca de Señales de Sospecha

Puntúa cada paquete candidato existente frente a múltiples señales heurísticas:

- **Distancia de Levenshtein**: Calcula la distancia de edición entre el nombre candidato y el objetivo. Los paquetes con distancia 1-2 de un paquete popular son sospechosos de alta prioridad. El análisis histórico muestra que 18 de 40 typosquats conocidos tenían distancia de Levenshtein de 2 o menos de sus objetivos.
- **Recencia de fecha de publicación**: Compara la fecha de primera publicación del candidato contra la del objetivo. Un paquete creado años después de su cuasi-homónimo es más sospechoso. Marca paquetes creados en los últimos 90 días que sean similares a paquetes publicados hace años.
- **Disparidad en conteo de descargas**: Compara descargas semanales. Los paquetes legítimos con nombres similares suelen tener conteos comparables o explicables. Un paquete con 50 descargas frente a su cuasi-homónimo con 5 millones es sospechoso. Las estadísticas de PyPI están disponibles vía BigQuery (`pypistats.org/api/`); npm ofrece descargas en `https://api.npmjs.org/downloads/point/last-week/<package>`.
- **Análisis de autor y mantenedor**: Verifica si el autor del candidato coincide con el autor del paquete legítimo. Autores diferentes para nombres casi idénticos aumentan la sospecha.
- **Similitud de descripción**: Compara descripciones de paquetes. Los typosquats frecuentemente copian o parafrasean de cerca la descripción del paquete objetivo para parecer legítimos.
- **Conteo de versiones**: Los paquetes legítimos suelen tener muchas versiones a lo largo del tiempo. Un paquete con solo 1-2 versiones y un nombre similar a uno popular es sospechoso.
- **Análisis de URL de repositorio**: Verifica si el candidato enlaza al mismo repositorio que el objetivo (probable fork/espejo legítimo) o no tiene URL de repositorio (sospechoso).

### Paso 5: Puntuar, Clasificar e Informar Hallazgos

Combina señales en una puntuación de riesgo compuesta y genera un informe accionable:

- **Puntuación ponderada**: Asigna pesos a cada señal. Ejemplo: distancia Levenshtein 1 = 40 puntos, distancia 2 = 25 puntos, creado < 90 días = 15 puntos, proporción de descargas < 0.001 = 15 puntos, autor diferente = 10 puntos, una sola versión = 5 puntos. Total sobre 100.
- **Clasificación por umbral**: Puntuación >= 70: riesgo ALTO (probable typosquat), 40-69: riesgo MEDIO (requiere revisión manual), < 40: riesgo BAJO (probable legítimo)
- **Generar informe**: Para cada paquete marcado, incluye el objetivo que imita, todos los valores de señal, la puntuación compuesta, enlaces directos a ambos paquetes en el registro y una recomendación (bloquear, investigar o permitir)
- **Salida accionable**: Produce una lista de bloqueo de nombres de paquetes marcados importable en listas de denegación del gestor de paquetes, motores de políticas CI/CD o reglas de proxy del repositorio de artefactos

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Typosquatting** | Registrar un nombre de paquete muy similar a un paquete popular, explotando errores tipográficos comunes para engañar a desarrolladores e instalar código malicioso |
| **Distancia de Levenshtein** | Número mínimo de ediciones de un solo carácter (inserciones, eliminaciones, sustituciones) para transformar una cadena en otra; métrica principal de similitud de nombres |
| **Confusión de Dependencias** | Ataque más amplio a la cadena de suministro donde atacantes publican paquetes maliciosos en registros públicos con nombres que coinciden con paquetes privados internos |
| **Normalización PEP 503** | Especificación de empaquetado de Python que trata guiones, guiones bajos y puntos como equivalentes en nombres de paquetes (`my-package`, `my_package`, `my.package`) |
| **Distancia QWERTY** | Métrica de distancia consciente de la distribución del teclado que mide cuán cerca están dos teclas, usada para detectar sustituciones por teclas adyacentes |
| **Combosquatting** | Variante de typosquatting donde atacantes anteponen o agregan palabras comunes a un nombre de paquete (p. ej., `requests-security`, `python-requests`) |
| **StarJacking** | Ataque donde un paquete typosquat enlaza su URL de repositorio al GitHub del paquete legítimo para inflar su credibilidad aparente |

## Herramientas y Sistemas

- **API JSON de PyPI**: API REST en `https://pypi.org/pypi/<package>/json` que devuelve metadatos del paquete incluyendo nombre, autor, versiones, fechas de subida y URLs del proyecto
- **API del registro npm**: API REST en `https://registry.npmjs.org/<package>` que devuelve metadatos incluyendo mantenedores, historial de versiones, fechas de creación e info de distribución
- **python-Levenshtein / rapidfuzz**: Librerías de Python para cálculo rápido de distancia de cadenas, soportando Levenshtein, Damerau-Levenshtein, Jaro-Winkler y otras métricas
- **API de pypistats.org**: Proporciona estadísticas de descargas para paquetes PyPI, permitiendo comparar descargas entre presuntos typosquats y sus objetivos
- **API de conteo de descargas npm**: Endpoint en `https://api.npmjs.org/downloads/point/<period>/<package>` que proporciona estadísticas de descargas para paquetes npm

## Escenarios Comunes

### Escenario: Auditoría de un Proyecto Python en Busca de Dependencias Typosquat

**Contexto**: Un equipo de seguridad descubre que la estación de trabajo de un desarrollador fue comprometida tras instalar un paquete Python. El equipo de respuesta a incidentes necesita auditar todas las dependencias del proyecto buscando posibles typosquats y establecer monitoreo continuo.

**Enfoque**:
1. Analizar `requirements.txt` y `Pipfile.lock` para extraer las 87 dependencias directas y transitivas
2. Generar candidatos de typosquat para cada dependencia mediante omisión, transposición, sustitución y manipulación de separadores, produciendo aprox. 2.400 nombres candidatos
3. Consultar la API JSON de PyPI para cada candidato, encontrando 34 que realmente existen como paquetes publicados
4. Puntuar cada candidato existente: 3 paquetes superan los 70 puntos (riesgo ALTO) con distancia de Levenshtein 1, creados en los últimos 60 días, versión única y menos de 100 descargas
5. La revisión manual confirma que 2 de los 3 son typosquats maliciosos con código ofuscado que exfiltra variables de entorno durante la instalación
6. Bloquear los paquetes maliciosos en el proxy de artefactos de la organización, reportar a PyPI para eliminación vía `security@pypi.org` y agregar las 87 dependencias a la lista de vigilancia continua
7. Implementar el agente de detección como tarea CI programada semanal que alerte sobre nuevos hallazgos de riesgo ALTO

**Errores Comunes**:
- No normalizar nombres de paquetes PyPI según PEP 503 antes de comparar, omitiendo coincidencias entre variantes con guiones y guiones bajos
- Configurar el umbral de distancia de Levenshtein demasiado bajo (solo 1) y perder typosquats a distancia 2 que usan sustituciones dobles
- Depender únicamente de la similitud de nombres sin revisar señales de metadatos, generando altos falsos positivos en nombres legítimamente similares
- No contemplar paquetes con alcance en npm (`@scope/name`), que tienen reglas de nomenclatura distintas a los paquetes sin alcance
- Consultar los registros demasiado agresivamente y sufrir limitación de tasa o bloqueo de IP

## Formato de Salida

```
## Typosquatting Detection Report

**Scan Date**: 2026-03-19
**Registry**: PyPI
**Packages Monitored**: 87
**Candidates Generated**: 2,412
**Candidates Found in Registry**: 34
**Flagged as Suspicious**: 5

### HIGH Risk (Score >= 70)

| Suspect Package | Target Package | Levenshtein | Created | Downloads | Score |
|----------------|---------------|-------------|---------|-----------|-------|
| reqeusts       | requests      | 1           | 2026-02-28 | 43     | 92    |
| requsets       | requests      | 1           | 2026-03-01 | 12     | 88    |
| numpyy         | numpy         | 1           | 2026-01-15 | 67     | 78    |

### Recommendation
- BLOCK: reqeusts, requsets, numpyy (add to artifact proxy deny-list)
- REPORT: Submit malware reports to security@pypi.org with package names and evidence
- MONITOR: Continue weekly scans for the full dependency watchlist
```
