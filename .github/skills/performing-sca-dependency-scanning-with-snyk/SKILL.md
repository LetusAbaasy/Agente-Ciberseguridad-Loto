---
name: escaneo-dependencias-sca-con-snyk
description: 'Esta habilidad cubre la implementación de Análisis de Composición de Software (SCA) utilizando Snyk para detectar dependencias de código abierto vulnerables en canalizaciones CI/CD. Aborda el escaneo de manifiestos de paquetes y lockfiles, generación automatizada de pull requests de corrección, verificación de cumplimiento de licencias, monitoreo continuo de aplicaciones desplegadas e integración con GitHub, GitLab y Jenkins.

  '
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- sca
- snyk
- escaneo-de-dependencias
- sdlc-seguro
nist_csf:
- PR.PS-01
- GV.SC-07
- ID.IM-04
- PR.PS-04
mitre_attack:
- T1195
- T1554
- T1059.004
---

# Escaneo de Dependencias SCA con Snyk

## Cuándo Usar

- Cuando las aplicaciones usan paquetes de código abierto que pueden contener vulnerabilidades conocidas
- Cuando el cumplimiento exige rastrear y remediar dependencias vulnerables (PCI DSS, SOC 2)
- Cuando se necesitan pull requests (PR) automatizados de corrección para dependencias vulnerables en CI/CD
- Cuando el cumplimiento de licencias requiere visibilidad sobre obligaciones de licencias de código abierto
- Cuando se necesita monitoreo continuo para vulnerabilidades recién divulgadas en dependencias desplegadas

**No usar** para escanear código propietario de la aplicación en busca de vulnerabilidades lógicas (use SAST), para detección de vulnerabilidades en tiempo de ejecución (use DAST) ni únicamente para escaneo de paquetes del sistema operativo en contenedores (use Trivy como alternativa gratuita).

## Requisitos Previos

- Cuenta de Snyk (el plan gratuito cubre hasta 200 pruebas al mes para código abierto)
- Snyk CLI instalado o integración de Snyk con GitHub/GitLab configurada
- Variable de entorno `SNYK_TOKEN` configurada con el token de autenticación de la API
- Proyecto con manifiestos de paquetes compatibles: `package.json`, `requirements.txt`, `pom.xml`, `go.mod`, `Gemfile`, etc.

## Flujo de Trabajo

### Paso 1: Instalar y Autenticar Snyk CLI

```bash
# Install Snyk CLI
npm install -g snyk

# Authenticate with Snyk
snyk auth $SNYK_TOKEN

# Test the connection
snyk test --json | jq '.summary'
```

### Paso 2: Escanear Dependencias en la Canalización CI/CD

```yaml
# .github/workflows/dependency-scan.yml
name: Dependency Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 8 * * 1'  # Weekly Monday 8am

jobs:
  snyk-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '20'

      - name: Install dependencies
        run: npm ci

      - name: Run Snyk to check for vulnerabilities
        uses: snyk/actions/node@master
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
        with:
          args: >
            --severity-threshold=high
            --fail-on=upgradable
            --json-file-output=snyk-results.json

      - name: Upload results to Snyk
        if: always()
        uses: snyk/actions/node@master
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
        with:
          command: monitor
          args: --project-name=${{ github.repository }}

      - name: Upload SARIF
        if: always()
        run: |
          npx snyk-to-html -i snyk-results.json -o snyk-report.html
```

### Paso 3: Configurar Snyk para Múltiples Lenguajes

```bash
# Python project scanning
snyk test --file=requirements.txt --severity-threshold=high --json > snyk-python.json

# Java/Maven project
snyk test --file=pom.xml --severity-threshold=medium --json > snyk-java.json

# Go module scanning
snyk test --file=go.mod --severity-threshold=high --json > snyk-go.json

# Docker image dependency scanning
snyk container test myapp:latest --severity-threshold=high --json > snyk-container.json

# Monorepo: scan all projects
snyk test --all-projects --severity-threshold=high --json > snyk-all.json

# IaC scanning (bonus)
snyk iac test terraform/ --severity-threshold=medium --json > snyk-iac.json
```

### Paso 4: Configurar Políticas de Snyk para la Organización

```yaml
# .snyk policy file
ignore:
  SNYK-JS-LODASH-1018905:
    - '*':
        reason: "Prototype pollution in lodash. Not exploitable in our usage - no user input reaches affected function."
        expires: 2026-06-01T00:00:00.000Z
        created: 2026-02-23T00:00:00.000Z

  SNYK-PYTHON-REQUESTS-6241864:
    - '*':
        reason: "SSRF in requests redirect handling. Mitigated by allowlist at proxy layer."
        expires: 2026-04-01T00:00:00.000Z

patch: {}

# Severity threshold for CI failures
failOnSeverity: high
```

### Paso 5: Habilitar Pull Requests Automatizados de Corrección

```bash
# Snyk fix: generate fix PRs for vulnerable dependencies
snyk fix --dry-run  # Preview changes

# Apply fixes locally
snyk fix

# Enable auto-fix PRs via Snyk dashboard:
# 1. Navigate to Organization Settings > Integrations > GitHub
# 2. Enable "Automatic fix pull requests"
# 3. Set "Fix only direct dependencies" or "Fix direct and transitive"
# 4. Configure branch target (main or develop)
```

### Paso 6: Escaneo de Cumplimiento de Licencias

```bash
# Check license compliance
snyk test --json | jq '.licensesPolicy'

# Snyk license policy configuration via organization settings:
# - Approved licenses: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC
# - Restricted licenses: GPL-3.0, AGPL-3.0 (copyleft risk)
# - Unknown licenses: Flag for manual review
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| SCA | Análisis de Composición de Software: identifica vulnerabilidades y riesgos de licencias en dependencias de código abierto |
| Dependencia Transitiva | Dependencia de una dependencia directa, a menudo invisible para los desarrolladores pero que sigue siendo un vector de vulnerabilidad |
| Fix PR | Pull request automatizado generado por Snyk que actualiza una dependencia vulnerable a una versión parcheada |
| Snyk Monitor | Modo de monitoreo continuo que vigila proyectos desplegados en busca de vulnerabilidades recién divulgadas |
| Madurez del Exploit | Evaluación de Snyk sobre si una vulnerabilidad tiene exploits conocidos, prueba de concepto o ningún exploit conocido |
| Vulnerabilidad Alcanzable | Vulnerabilidad en una función que realmente es llamada por el código de la aplicación, no solo presente en la dependencia |
| Política de Licencias | Reglas a nivel de organización que definen qué licencias de código abierto están aprobadas, restringidas o requieren revisión |

## Herramientas y Sistemas

- **Snyk Open Source**: Herramienta SCA para escanear dependencias en más de 10 ecosistemas de lenguajes
- **Snyk CLI**: Interfaz de línea de comandos para escaneo local y en CI/CD de dependencias
- **Snyk Advisor**: Herramienta de puntuación de salud de paquetes que evalúa mantenimiento, popularidad y señales de seguridad
- **OWASP Dependency-Check**: Herramienta SCA alternativa gratuita que usa datos de NVD para coincidencia de vulnerabilidades
- **npm audit / pip-audit**: Herramientas de auditoría integradas específicas de cada lenguaje para comprobaciones básicas de vulnerabilidades

## Escenarios Comunes

### Escenario: Clasificación de una Vulnerabilidad Crítica en Dependencia Transitiva

**Contexto**: Snyk reporta una vulnerabilidad crítica de RCE en una dependencia transitiva (`log4j` en una aplicación Java). La dependencia directa no ha lanzado un parche.

**Enfoque**:
1. Use `snyk test --json` y examine la ruta de dependencia para identificar qué dependencia directa introduce la transitiva vulnerable
2. Verifique la madurez del exploit: si es "Mature" o "Proof of Concept", priorice de inmediato
3. Si no existe corrección directa, use el mecanismo de parches de Snyk o sobrescriba la versión transitiva en la configuración de compilación
4. Para Maven: añada una sección `<dependencyManagement>` para forzar la versión segura de la dependencia transitiva
5. Para npm: añada una sección `overrides` en `package.json` para fijar la versión segura
6. Añada una regla de ignorado en Snyk con fecha de expiración si aún no hay parche disponible
7. Monitoree la dependencia directa en espera de una versión que actualice la transitiva

**Errores Comunes**: Ignorar vulnerabilidades transitivas porque "no usamos esa función directamente" es riesgoso. Los atacantes pueden encadenar vulnerabilidades entre límites de dependencias. Sobrescribir versiones puede romper la compatibilidad de la API entre la dependencia directa y la transitiva.

## Formato de Salida

```
Snyk Dependency Scan Report
=============================
Project: org/web-application
Manifest: package.json
Dependencies: 342 (47 direct, 295 transitive)
Scan Date: 2026-02-23

VULNERABILITY SUMMARY:
  Critical: 1  (1 fixable)
  High: 4      (3 fixable)
  Medium: 12   (8 fixable)
  Low: 23      (15 fixable)

CRITICAL:
  SNYK-JS-EXPRESS-1234567
    Package: express@4.17.1 (direct)
    Severity: Critical (CVSS 9.8)
    Exploit: Mature
    Fix: Upgrade to express@4.21.0
    Path: express@4.17.1

HIGH:
  SNYK-JS-JSONWEBTOKEN-5678901
    Package: jsonwebtoken@8.5.1 (transitive)
    Severity: High (CVSS 7.6)
    Exploit: Proof of Concept
    Fix: Upgrade passport@0.7.0 (which upgrades jsonwebtoken)
    Path: passport@0.6.0 > jsonwebtoken@8.5.1

LICENSE ISSUES:
  [RESTRICTED] GPL-3.0: some-package@1.2.3 (transitive via other-pkg)

QUALITY GATE: FAILED (1 Critical with fix available)
```
