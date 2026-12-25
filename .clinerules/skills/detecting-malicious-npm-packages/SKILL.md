---
name: detección-de-paquetes-npm-maliciosos
description: Clasifica paquetes de npm y archivos lockfile en busca de malware en scripts de instalación, exfiltración de credenciales y comportamiento tipo gusano usando GuardDog, inspección manual del tarball y detonación dinámica con monitoreo de red y sistema de archivos. Úsalo al evaluar una nueva dependencia, revisar un package.json/package-lock.json durante revisión de código, comparar lockfiles frente a versiones comprometidas de un aviso de cadena de suministro o investigar un host sospechoso de haber instalado un paquete troyanizado.
domain: ciberseguridad
subdomain: seguridad-de-la-cadena-de-suministro
tags:
- seguridad-de-la-cadena-de-suministro
- npm
- análisis-de-malware
- guarddog
- scripts-de-instalación
- exfiltración
- análisis-estático
- detección-de-amenazas
nist_csf:
- DE.CM-09
mitre_attack:
- T1195.002
---
# Detección de Paquetes npm Maliciosos

> **Aviso Legal:** Analiza los paquetes en un entorno aislado y desechable. Algunos paquetes maliciosos se ejecutan al instalarse (`npm install` ejecuta scripts de ciclo de vida automáticamente) o al importarse. Nunca analices un paquete sospechoso en una estación de trabajo con credenciales, claves SSH, tokens en la nube o acceso de red a producción. Esta habilidad es únicamente para análisis defensivo y respuesta autorizada a incidentes.

## Visión General

El registro de npm es el ecosistema de paquetes de software más grande del mundo y el más atacado en la cadena de suministro. Los paquetes maliciosos llegan a las víctimas mediante typosquatting (`expresss`, `crossenv`), confusión de dependencias, toma de cuentas o de mantenedores (el gusano Shai-Hulud de 2025 y el compromiso de `event-stream` son ejemplos clásicos) y starjacking. El peligro definitorio de npm es que `npm install` ejecuta automáticamente los scripts de ciclo de vida `preinstall`, `install` y `postinstall` con todos los privilegios del desarrollador **antes de invocar cualquier código de la aplicación**, por lo que simplemente instalar un paquete es suficiente para quedar comprometido. Aproximadamente el 2% de los paquetes de npm usan scripts de instalación, lo que los convierte tanto en algo común como en un potente vehículo de entrega de malware.

Los comportamientos maliciosos típicos incluyen: exfiltrar variables de entorno, tokens de `~/.npmrc`, claves SSH y credenciales en la nube a una URL controlada por el atacante; abrir shells inversas; desplegar criptomineros; leer y enviar `process.env`; ofuscar cargas útiles con base64/eval; y autopropagarse (comportamiento tipo gusano) robando el token de npm del mantenedor y republicando versiones troyanizadas de otros paquetes de su propiedad.

Esta habilidad proporciona un flujo de trabajo repetible de clasificación centrado en **GuardDog** (el escáner heurístico de código abierto de Datadog construido sobre Semgrep y reglas de metadatos), complementado con inspección manual del tarball, comprobaciones de compromiso en lockfiles contra listas de versiones maliciosas conocidas y detonación dinámica con monitoreo de red y sistema de archivos. El objetivo es decidir, de forma rápida y segura, si un paquete dado o el árbol de dependencias de un proyecto contiene código malicioso.

## Cuándo Usar

- Clasificar un paquete npm específico antes de agregarlo como dependencia.
- Evaluar un `package.json` / `package-lock.json` completo durante la revisión de código o al incorporar una biblioteca de terceros.
- Responder a un aviso de cadena de suministro (por ejemplo, una campaña de gusano) y verificar si tus lockfiles descargaron una versión conocida como maliciosa.
- Investigar un endpoint o runner de CI sospechoso de haber instalado un paquete troyanizado.
- Construir una puerta de control previa a la instalación en CI/CD que bloquee paquetes con indicadores maliciosos.

## Requisitos Previos

- Una máquina virtual aislada o contenedor desechable **sin credenciales de producción** y con capacidad de instantánea/reversión (snapshot/rollback).
- GuardDog:
  ```bash
  pip install guarddog
  # or run via Docker without local install:
  docker pull ghcr.io/datadog/guarddog
  alias guarddog='docker run --rm ghcr.io/datadog/guarddog'
  ```
- Node.js + npm (usa `--ignore-scripts` al descargar para análisis).
- `jq`, `tar` y opcionalmente OSV-Scanner para cruces de vulnerabilidades y paquetes maliciosos conocidos:
  ```bash
  go install github.com/google/osv-scanner/cmd/osv-scanner@v1
  ```
- Para análisis dinámico: un sandbox con registro de tráfico saliente (por ejemplo, `tcpdump`, un sumidero DNS o un espacio de nombres de red).

## Objetivos

- Escanear estáticamente un paquete npm (o todo un árbol de dependencias) en busca de heurísticas maliciosas sin ejecutarlo.
- Identificar abuso de scripts de instalación, exfiltración de entorno/credenciales, ofuscación y ejecución silenciosa de procesos.
- Cruzar las versiones fijadas en el lockfile frente a listas de versiones maliciosas conocidas / OSV.
- Detonar de forma segura un paquete sospechoso y observar el comportamiento de red y sistema de archivos.
- Extraer indicadores de compromiso (URLs, IPs, hashes) para bloqueo e inteligencia de amenazas.
- Emitir un veredicto defendible (benigno / sospechoso / malicioso) con evidencia.

## Mapeo MITRE ATT&CK

| ID de Técnica | Nombre de Técnica | Relevancia |
|---------------|-------------------|------------|
| T1195.002 | Supply Chain Compromise: Compromise Software Supply Chain | Técnica central: paquete npm troyanizado entregado a través del registro. |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Scripts de instalación / código de módulo malicioso ejecutan JavaScript del atacante. |
| T1552.001 | Unsecured Credentials: Credentials In Files | Los paquetes roban `~/.npmrc`, `.env`, claves SSH y archivos de credenciales en la nube. |
| T1041 | Exfiltration Over C2 Channel | Secretos robados enviados a endpoints HTTP(S) del atacante. |
| T1027 | Obfuscated Files or Information | La ofuscación base64/eval/hex oculta la carga útil de la revisión. |

## Flujo de Trabajo

### 1. Descargar el paquete sin ejecutarlo
Obtén el tarball con los scripts deshabilitados para que nada se ejecute durante la adquisición.
```bash
mkdir triage && cd triage
# Resolve the tarball URL and download it (no install, no scripts)
npm pack express@4.18.2            # produces express-4.18.2.tgz
# or for an arbitrary version:
npm view some-pkg@1.2.3 dist.tarball
curl -sL "$(npm view some-pkg@1.2.3 dist.tarball)" -o some-pkg.tgz
tar -xzf some-pkg.tgz              # extracts into ./package
```

### 2. Escanear un solo paquete con GuardDog
GuardDog aplica heurísticas de metadatos + código fuente e imprime qué reglas coincidieron.
```bash
# Scan the latest published version from the registry
guarddog npm scan express

# Scan a specific version
guarddog npm scan some-pkg --version 1.2.3

# Scan the local tarball / extracted directory you downloaded above
guarddog npm scan ./some-pkg.tgz
guarddog npm scan ./package/
```

### 3. Verificar todo un árbol de dependencias
`verify` escanea cada dependencia declarada en un manifiesto; ideal para revisión de código.
```bash
guarddog npm verify /path/to/repo/package.json
```

### 4. Enfocarse en las heurísticas de mayor señal
Filtra por las reglas de npm más indicativas de malware para reducir el ruido durante la clasificación.
```bash
guarddog npm scan some-pkg \
  --rules npm-install-script \
  --rules npm-serialize-environment \
  --rules npm-exec-base64 \
  --rules npm-silent-process-execution \
  --rules npm-obfuscation \
  --rules shady-links \
  --rules typosquatting
```

### 5. Emitir salida legible por máquina para pipelines
JSON para herramientas, SARIF para escaneo de código en GitHub.
```bash
guarddog npm scan some-pkg --output-format=json   > guarddog.json
guarddog npm verify package.json --output-format=sarif > guarddog.sarif
```

### 6. Inspeccionar manualmente scripts de ciclo de vida y código fuente
Los scripts de ciclo de vida son lo primero que se debe leer; la ofuscación y las URLs salientes son señales de alerta.
```bash
# Show all lifecycle hooks
jq '.scripts' package/package.json

# Hunt for exfiltration / execution primitives in the source
grep -rEn "child_process|exec\(|spawn|eval\(|Buffer\.from\(.*base64|process\.env|https?://" package/ \
  --include='*.js' --include='*.ts' | head -50
```

### 7. Cruzar lockfiles contra versiones maliciosas conocidas
Durante una campaña activa, compara las versiones fijadas con la lista de versiones maliciosas del aviso y ejecuta OSV.
```bash
# Extract resolved name@version pairs from a v3 lockfile
jq -r '.packages | to_entries[] | select(.key|startswith("node_modules/")) | "\(.key|ltrimstr("node_modules/"))@\(.value.version)"' package-lock.json

# OSV-Scanner flags known-vulnerable AND known-malicious (MAL-) advisories
osv-scanner --lockfile=package-lock.json
```

### 8. Detonar de forma segura con monitoreo (solo si el análisis estático no es concluyente)
Ejecuta la instalación dentro de un sandbox desechable y con monitoreo de red.
```bash
# In a throwaway container / VM with egress capture running (tcpdump -w capture.pcap):
npm install ./some-pkg.tgz            # scripts WILL run — sandbox only
# Baseline-diff the filesystem afterwards for writes outside node_modules,
# and inspect capture.pcap for unexpected DNS / HTTP beacons.
```

### 9. Extraer y operacionalizar IOCs
Extrae URLs, IPs y hashes para bloqueo e intercambio de inteligencia.
```bash
grep -rhoE "https?://[a-zA-Z0-9./?=_%:-]+" package/ | sort -u > urls.txt
sha256sum some-pkg.tgz package/*.js > hashes.txt
```

### 10. Ejecutar el asistente de clasificación incluido
`agent.py` orquesta GuardDog, inspección de scripts de ciclo de vida y extracción de IOCs en un solo informe.
```bash
python scripts/agent.py --package some-pkg --version 1.2.3 --output verdict.json
# or against a local tarball:
python scripts/agent.py --tarball ./some-pkg.tgz --output verdict.json
```

## Herramientas y Recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| GuardDog | Escáner heurístico de malware para npm/PyPI/Go | https://github.com/DataDog/guarddog |
| OSV-Scanner | Coincidencia de avisos conocidos de vulnerabilidad y malware (MAL-) | https://github.com/google/osv-scanner |
| OSV malicious DB | Avisos de paquetes maliciosos de código abierto | https://github.com/ossf/malicious-packages |
| npm lifecycle docs | Semántica de preinstall/install/postinstall | https://docs.npmjs.com/cli/v10/using-npm/scripts |
| Datadog Security Labs | Análisis y reglas de campañas de npm | https://securitylabs.datadoghq.com/ |
| Semgrep | Motor de reglas que usa GuardDog para heurísticas de código fuente | https://semgrep.dev/ |

## Criterios de Validación

- [ ] Paquete adquirido con scripts deshabilitados en un entorno aislado.
- [ ] `scan` de GuardDog ejecutado en la versión objetivo con resultados capturados.
- [ ] Árbol de dependencias completo procesado con `verify` de GuardDog cuando aplique.
- [ ] Scripts de ciclo de vida (`preinstall`/`install`/`postinstall`) leídos y evaluados.
- [ ] Versiones del lockfile cruzadas con OSV / listas de versiones maliciosas conocidas.
- [ ] Detonación dinámica realizada en un sandbox si el análisis estático no fue concluyente.
- [ ] IOCs (URLs, IPs, hashes) extraídos y registrados.
- [ ] Veredicto documentado (benigno / sospechoso / malicioso) con evidencia de respaldo.
- [ ] Hallazgos maliciosos reportados al registro y compartidos como inteligencia de amenazas.
