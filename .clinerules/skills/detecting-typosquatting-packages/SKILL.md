---
name: deteccion-de-paquetes-typosquatting
description: Marca nombres de paquetes mal escritos, suplantados y typosquatting en npm, PyPI y crates.io antes de su instalación, usando distancia de edición, proximidad de teclado y coincidencia contra corpus de objetivos conocidos con typomania, oss-find-squats de Microsoft OSSGadget y pypi-scan. Úsalo antes de agregar una nueva dependencia, como puerta CI/CD en pull requests, al revisar listas de dependencias generadas por IA ("slopsquatting") o al auditar el diff de un archivo lock en busca de un paquete intercambiado.
domain: ciberseguridad
subdomain: seguridad-cadena-de-suministro
tags:
- seguridad-cadena-de-suministro
- typosquatting
- registro-de-paquetes
- npm
- pypi
- typomania
- ossgadget
- cribado-de-dependencias
nist_csf:
- ID.RA-09
mitre_attack:
- T1195.002
---
# Detección de Paquetes Typosquatting

> **Solo Uso Autorizado:** Esta habilidad es para seguridad defensiva de la cadena de suministro de software, cribado de paquetes e investigación autorizada. Usa las técnicas de coincidencia contra corpus y consulta de registros aquí descritas solo contra registros que estés autorizado a consultar a escala y paquetes que planees evaluar para tu propia organización. El raspado masivo automatizado de registros puede violar los términos de servicio.

## Visión General

El typosquatting es un ataque a la cadena de suministro de software (MITRE ATT&CK **T1195.002 — Compromiso de la Cadena de Suministro: Comprometer la Cadena de Suministro de Software**) en el cual un adversario publica un paquete malicioso cuyo nombre es casi idéntico al de un paquete legítimo popular — `reqeusts` por `requests`, `python-sqlite` por `sqlite3`, `crossenv` por `cross-env`. Un desarrollador que teclea mal el nombre, copia un nombre de un tutorial envenenado o confía en una lista de dependencias generada por IA (la variante "slopsquatting", donde los modelos alucinan nombres de paquetes que luego los atacantes registran) instala el paquete suplantado en su lugar. Como la mayoría de los ecosistemas ejecutan scripts durante la instalación (`postinstall` en npm, `setup.py`/hooks de compilación en PyPI), el payload se ejecuta de inmediato con los privilegios del desarrollador.

Esta habilidad cubre la detección proactiva previa a la instalación: examinar un nombre de paquete candidato contra un corpus de nombres populares/confiables usando las mismas primitivas de mutación de nombres que emplean los atacantes, y luego clasificar las coincidencias de alto riesgo. El detector canónico de código abierto es **typomania** (Rust Foundation), un port en Rust de la herramienta académica **typogard** ("Defending Against Package Typosquatting", Universidad de Kansas); typomania impulsa las comprobaciones en vivo de typosquatting en crates.io. La cobertura entre ecosistemas proviene de **`oss-find-squats` de Microsoft OSSGadget** y, para PyPI, **IQTLabs `pypi-scan`**. El conjunto de datos **typosquatting-dataset** de ecosyste-ms ofrece un corpus de referencia curado de squats conocidos mapeados a sus objetivos legítimos.

Fuentes: Rust Foundation `typomania` (https://github.com/rustfoundation/typomania), Microsoft OSSGadget, ecosyste-ms typosquatting-dataset y guía de cadena de suministro OWASP CI/CD / SLSA.

## Cuándo Usar

- Antes de agregar una nueva dependencia a `package.json`, `requirements.txt`, `pyproject.toml` o `Cargo.toml`
- Como una puerta CI/CD que examina cada nombre de dependencia recién introducido en un pull request
- Al revisar una lista de dependencias generada por IA o tomada de tutoriales (revisión de "slopsquatting")
- Durante la revisión de seguridad del diff de un lockfile para detectar un squat intercambiado o recién fijado
- Al construir una barrera de protección en el registro o proxy que bloquee instalaciones de presuntos squats

## Requisitos Previos

- Toolchain de Rust (`cargo`) para compilar/usar typomania, o una versión precompilada de OSSGadget
- Python 3.8+ para pypi-scan y el script auxiliar de esta habilidad
- Acceso de red a la API pública del registro objetivo (npmjs.org, pypi.org, crates.io)
- Un corpus de nombres de paquetes "populares" para el ecosistema (conteos de descargas o una lista top-N)

Instala las herramientas:

```bash
# typomania (library + example harness) — Rust Foundation
git clone https://github.com/rustfoundation/typomania
cd typomania
cargo build --release
cargo run --example registry   # demonstrates the Harness against a fake registry

# OSSGadget (Microsoft) — cross-ecosystem squat finder
# Download a release binary, then:
oss-find-squats pkg:npm/requests          # purl syntax
oss-find-squats pkg:pypi/reqeusts

# pypi-scan (IQTLabs) — PyPI typosquat enumerator
git clone https://github.com/IQTLabs/pypi-scan
cd pypi-scan
pip install -r requirements.txt

# ecosyste-ms ground-truth dataset of known squats
git clone https://github.com/ecosyste-ms/typosquatting-dataset
```

## Objetivos

- Generar el conjunto candidato de squats para un nombre legítimo dado usando las primitivas estándar de mutación
- Examinar un nombre de paquete candidato contra un corpus de nombres populares y marcar coincidencias cercanas
- Enriquecer cada presunto squat con metadatos del registro (antigüedad, descargas, mantenedor, scripts de instalación)
- Puntuar y clasificar hallazgos para suprimir falsos positivos (forks legítimos, paquetes con alcance)
- Integrar la comprobación en CI/CD como puerta bloqueante para nuevas dependencias

## Mapeo MITRE ATT&CK

| ID Técnica | Nombre | Táctica |
|------------|--------|---------|
| T1195.002 | Compromiso de la Cadena de Suministro: Comprometer Cadena de Suministro de Software | Acceso Inicial |

Una dependencia typosquatting es el vehículo de entrega para T1195.002: el atacante compromete la cadena de suministro de la víctima no vulnerando un paquete real, sino logrando que se instale un clon malicioso en su lugar. El comportamiento posterior relacionado frecuentemente incluye T1059 (Intérprete de Comandos y Scripts) mediante hooks de instalación y T1041/T1567 (Exfiltración) de tokens y variables de entorno.

## Flujo de Trabajo

### Paso 1: Construir el corpus de nombres populares
El detector necesita un conjunto de referencia de nombres legítimos con los cuales comparar. Descarga los principales paquetes por conteo de descargas para el ecosistema.

```bash
# PyPI: top packages dataset (Hugo van Kemenade's top-pypi-packages)
curl -s https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json \
  -o top-pypi-packages.json

# npm: query the registry's most-depended-upon search
curl -s 'https://registry.npmjs.org/-/v1/search?text=not:unstable&popularity=1.0&size=250' \
  -o npm-top.json

# crates.io: top crates by downloads
curl -s 'https://crates.io/api/v1/crates?sort=downloads&per_page=100' \
  -H 'User-Agent: typosquat-screen (security@example.com)' -o crates-top.json
```

### Paso 2: Generar squats candidatos con las primitivas estándar de mutación
typomania/typogard aplican un conjunto fijo de transformaciones de nombre que reflejan el comportamiento real de atacantes. Reprodúcelas para comprender qué debe capturar el cribado:

```text
1. Repeated characters     requests  -> reqquests
2. Omitted characters      requests  -> requsts
3. Swapped/transposed      requests  -> reqeusts
4. Swapped words           python-dateutil -> dateutil-python
5. Common typos (1-edit)   requests  -> rewuests   (keyboard adjacency)
6. Homophones / vowel swap requests  -> requeasts
7. Version / suffix tricks lodash    -> lodashs, lodash-js
8. Delimiter swaps         cross-env -> crossenv, cross_env
9. Scope confusion (npm)   @types/node -> types-node
```

Ejecuta el harness de typomania, que implementa estas primitivas de forma reutilizable detrás de los traits `Corpus` y `Harness`:

```bash
# In the typomania checkout: feed your popular corpus, then check a name.
# The Harness::check method (parallelized via rayon) compares the candidate
# against every corpus entry using the squatting primitives.
cargo run --example registry -- --corpus top-pypi-packages.json --name reqeusts
```

### Paso 3: Examinar con OSSGadget `oss-find-squats`
OSSGadget consulta el registro en vivo, genera mutaciones del paquete suministrado e informa qué nombres mutados existen realmente como paquetes publicados.

```bash
# Find names that squat on a legitimate package, checking which exist in the registry
oss-find-squats pkg:npm/lodash
oss-find-squats pkg:pypi/requests

# Reverse direction: given a SUSPECT name, find the legitimate package it mimics
oss-find-squats --quiet pkg:npm/loadsh
```

### Paso 4: Enumerar squats de PyPI con `pypi-scan`
```bash
cd pypi-scan
# Find candidate typosquats of a specific package
python pypi_scan.py -p requests

# Scan the top-N most-downloaded PyPI packages for existing squats
python pypi_scan.py -n 50
```

### Paso 5: Enriquecer presuntos squats con metadatos del registro
Un nombre casi idéntico solo es sospechoso si también es joven, tiene pocas descargas o incluye scripts de instalación. Obtén metadatos para triaje:

```bash
# npm package metadata: creation time, maintainers, scripts
curl -s https://registry.npmjs.org/loadsh | \
  python -c 'import sys,json;d=json.load(sys.stdin);v=d["dist-tags"]["latest"];print("created:",d["time"]["created"]);print("scripts:",d["versions"][v].get("scripts",{}))'

# npm download counts (last week)
curl -s https://api.npmjs.org/downloads/point/last-week/loadsh

# PyPI JSON API: release history and author
curl -s https://pypi.org/pypi/reqeusts/json | \
  python -c 'import sys,json;d=json.load(sys.stdin);i=d["info"];print(i["name"],i["author"],i["home_page"]);print("releases:",list(d["releases"].keys()))'
```

### Paso 6: Puntuar, clasificar y confirmar
Combina señales en una puntuación de riesgo. Riesgo alto = pequeña distancia de edición respecto a un nombre popular Y (antigüedad del paquete < 90 días O descargas < 1000 O presencia de `postinstall`/`preinstall`/llamadas de red en tiempo de instalación). Cruza con el conjunto de datos de squats conocidos de ecosyste-ms:

```bash
# Is this name a documented squat?
grep -i 'loadsh' typosquatting-dataset/data/*.csv
```

Confirma la intención maliciosa inspeccionando (solo en un sandbox/VM) los scripts de instalación y el tarball fuente — nunca ejecutes `npm install` ni `pip install` en un paquete sospechoso en tu estación de trabajo.

### Paso 7: Hacer cumplir en CI/CD
Agrega una puerta bloqueante que examine cada nuevo nombre de dependencia introducido por un PR:

```yaml
# .github/workflows/typosquat-gate.yml
name: typosquat-gate
on: [pull_request]
jobs:
  screen:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Screen new dependencies
        run: |
          git diff origin/${{ github.base_ref }}...HEAD -- package.json requirements.txt \
            | grep '^+' | python scripts/agent.py screen --ecosystem npm --corpus top.json --stdin
```

## Herramientas y Recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| typomania | Librería de detección de typosquatting en Rust (impulsa crates.io) | https://github.com/rustfoundation/typomania |
| OSSGadget `oss-find-squats` | Buscador de squats entre ecosistemas (purl) | https://github.com/microsoft/OSSGadget |
| pypi-scan | Enumerador de typosquats en PyPI | https://github.com/IQTLabs/pypi-scan |
| ecosyste-ms typosquatting-dataset | Datos de referencia curados de squats conocidos | https://github.com/ecosyste-ms/typosquatting-dataset |
| top-pypi-packages | Corpus de nombres populares en PyPI | https://hugovk.github.io/top-pypi-packages/ |
| OWASP CI/CD Security Top 10 | Guía de controles de cadena de suministro | https://owasp.org/www-project-top-10-ci-cd-security-risks/ |

## Referencia de Primitivas de Mutación

| Primitiva | Legítimo | Squat | Por qué funciona |
|-----------|----------|-------|------------------|
| Transposición | `requests` | `reqeusts` | Error de tecleo común |
| Omisión | `requests` | `requsts` | Carácter omitido |
| Repetición | `requests` | `reqquests` | Tecla pulsada doble |
| Cambio de delimitador | `cross-env` | `crossenv` | Ambigüedad guion vs sin guion |
| Orden de palabras | `python-dateutil` | `dateutil-python` | Nombre compuesto reordenado |
| Homóglifo/vocal | `requests` | `requeasts` | Similitud visual/fonética |
| Sufijo/alcance | `lodash` | `lodash-js`, `loadsh` | Variante "oficial" plausible |

## Criterios de Validación

- [ ] Corpus de nombres populares descargado para cada ecosistema en alcance
- [ ] Primitivas de mutación reproducidas y un squat conocido (p. ej., `loadsh`) marcado correctamente
- [ ] `typomania` / OSSGadget / `pypi-scan` ejecutados contra al menos un paquete real
- [ ] Presuntos squats enriquecidos con metadatos de antigüedad, descargas y scripts de instalación
- [ ] Hallazgos cruzados con el conjunto de datos de squats conocidos de ecosyste-ms
- [ ] Puntuación de riesgo suprime falsos positivos obvios (paquetes legítimos con alcance/fork)
- [ ] La puerta CI/CD examina los nuevos nombres de dependencias en cada pull request
- [ ] Ningún paquete sospechoso instalado fuera de un sandbox desechable
