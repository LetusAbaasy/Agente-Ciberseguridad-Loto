---
name: integracion-de-sast-en-pipeline-de-github-actions
description: Integra escaneos SAST de CodeQL y Semgrep en GitHub Actions, cubriendo análisis en pull requests y pushes, ajuste de reglas para reducir falsos positivos, carga de resultados SARIF en GitHub Advanced Security y puertas de calidad que bloquean fusiones ante hallazgos de alta severidad. Úsese al añadir detección automatizada de vulnerabilidades de código en CI, aplicar SAST consistente en toda la organización o generar evidencia de cumplimiento SOC 2/PCI DSS/NIST SSDF.
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- sast
- codeql
- semgrep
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


# Integración de SAST en Pipeline de GitHub Actions

## Cuándo utilizarlo

- Cuando los equipos de desarrollo necesitan detección automatizada de vulnerabilidades a nivel de código en cada pull request
- Cuando los equipos de seguridad requieren aplicar SAST de forma consistente en todos los repositorios de la organización
- Al migrar de revisiones de seguridad manuales o periódicas a pruebas de seguridad continuas
- Cuando los marcos de cumplimiento (SOC 2, PCI DSS, NIST SSDF) exigen evidencia de análisis automatizado de código
- Cuando coexisten múltiples lenguajes en un monorepo y se necesita un escaneo unificado en un solo flujo de trabajo

**No utilizar** para detección de vulnerabilidades en tiempo de ejecución (usa DAST en su lugar), para escanear dependencias de terceros (usa herramientas SCA como Snyk) ni para escaneo de infraestructura como código (usa Checkov o tfsec).

## Requisitos previos

- Repositorio en GitHub con GitHub Actions habilitado
- Licencia de GitHub Advanced Security (requerida para CodeQL en repositorios privados; gratuita para repositorios públicos)
- Cuenta de Semgrep para reglas gestionadas y panel de Semgrep App (nivel gratuito disponible)
- Código del repositorio en un lenguaje compatible: Python, JavaScript/TypeScript, Java, C/C++, C#, Go, Ruby, Swift, Kotlin

## Flujo de trabajo

### Paso 1: Configurar el Flujo de Trabajo de Análisis CodeQL

Crea un flujo de trabajo de CodeQL que se ejecute en pull requests y de forma semanal programada para detectar vulnerabilidades en el código existente.

```yaml
# .github/workflows/codeql-analysis.yml
name: "CodeQL Analysis"

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]
  schedule:
    - cron: '30 2 * * 1'  # Weekly Monday 2:30 AM

jobs:
  analyze:
    name: Analyze (${{ matrix.language }})
    runs-on: ubuntu-latest
    permissions:
      actions: read
      contents: read
      security-events: write

    strategy:
      fail-fast: false
      matrix:
        language: ['javascript', 'python']

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Initialize CodeQL
        uses: github/codeql-action/init@v3
        with:
          languages: ${{ matrix.language }}
          queries: security-extended,security-and-quality

      - name: Autobuild
        uses: github/codeql-action/autobuild@v3

      - name: Perform CodeQL Analysis
        uses: github/codeql-action/analyze@v3
        with:
          category: "/language:${{ matrix.language }}"
```

### Paso 2: Añadir Escaneo Semgrep para Reglas Personalizadas

Semgrep complementa a CodeQL con escaneos más rápidos y soporte para reglas personalizadas basadas en patrones. Configúralo para cargar los resultados SARIF en la misma pestaña de seguridad de GitHub.

```yaml
# .github/workflows/semgrep.yml
name: "Semgrep SAST Scan"

on:
  pull_request:
    branches: [main, develop]
  push:
    branches: [main]

jobs:
  semgrep:
    name: Semgrep Scan
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read

    container:
      image: semgrep/semgrep:latest

    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Run Semgrep
        run: |
          semgrep ci \
            --config auto \
            --config p/owasp-top-ten \
            --config p/cwe-top-25 \
            --sarif --output semgrep-results.sarif \
            --severity ERROR \
            --error
        env:
          SEMGREP_APP_TOKEN: ${{ secrets.SEMGREP_APP_TOKEN }}

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep-results.sarif
          category: semgrep
```

### Paso 3: Crear Reglas Personalizadas de Semgrep para Patrones Organizacionales

Escribe reglas específicas de la organización para detectar patrones propios de tu base de código, como APIs internas obsoletas o configuraciones inseguras.

```yaml
# .semgrep/custom-rules.yml
rules:
  - id: hardcoded-database-url
    patterns:
      - pattern: |
          $DB_URL = "...$PROTO://...:...$PASS@..."
    message: |
      Hardcoded database connection string with credentials detected.
      Use environment variables or a secrets manager instead.
    languages: [python, javascript, typescript]
    severity: ERROR
    metadata:
      cwe: "CWE-798: Use of Hard-coded Credentials"
      owasp: "A07:2021 - Identification and Authentication Failures"

  - id: unsafe-deserialization
    patterns:
      - pattern-either:
          - pattern: pickle.loads(...)
          - pattern: yaml.load(..., Loader=yaml.Loader)
          - pattern: yaml.load(..., Loader=yaml.FullLoader)
    message: |
      Unsafe deserialization detected. Use safe alternatives to prevent
      remote code execution vulnerabilities.
    languages: [python]
    severity: ERROR
    metadata:
      cwe: "CWE-502: Deserialization of Untrusted Data"

  - id: missing-csrf-protection
    patterns:
      - pattern: |
          @app.route("...", methods=["POST"])
          def $FUNC(...):
              ...
      - pattern-not-inside: |
          @csrf.exempt
          ...
    message: "POST endpoint may lack CSRF protection."
    languages: [python]
    severity: WARNING
```

### Paso 4: Establecer Puertas de Calidad con Protección de Ramas

Configura reglas de protección de ramas que exijan aprobar las verificaciones SAST antes de fusionar, evitando que código vulnerable llegue a ramas de producción.

```bash
# Use GitHub CLI to set branch protection requiring SAST checks
gh api repos/{owner}/{repo}/branches/main/protection \
  --method PUT \
  --field required_status_checks='{"strict":true,"contexts":["Analyze (javascript)","Analyze (python)","Semgrep Scan"]}' \
  --field enforce_admins=true \
  --field required_pull_request_reviews='{"required_approving_review_count":1}'
```

### Paso 5: Ajustar y Suprimir Falsos Positivos

Gestiona los falsos positivos mediante filtros de consultas en CodeQL y anotaciones `nosemgrep` en Semgrep para mantener la confianza de los desarrolladores en los resultados.

```yaml
# codeql-config.yml - Custom CodeQL configuration
name: "Custom CodeQL Config"
queries:
  - uses: security-extended
  - uses: security-and-quality
  - excludes:
      id: js/unused-local-variable
paths-ignore:
  - '**/test/**'
  - '**/tests/**'
  - '**/vendor/**'
  - '**/node_modules/**'
  - '**/*.test.js'
  - '**/*.spec.py'
```

```python
# Example: Suppressing a known false positive in Semgrep
import subprocess

def run_safe_command(cmd_list):
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use
    result = subprocess.run(cmd_list, capture_output=True, text=True, shell=False)
    return result.stdout
```

### Paso 6: Agregar e Informar Hallazgos

Usa el panel de descripción general de seguridad de GitHub y configura notificaciones para alertas de seguridad en todos los repositorios.

```bash
# Query SARIF results via GitHub API for reporting
gh api repos/{owner}/{repo}/code-scanning/alerts \
  --jq '.[] | select(.state=="open") | {rule: .rule.id, severity: .rule.security_severity_level, file: .most_recent_instance.location.path, line: .most_recent_instance.location.start_line}'

# Count open alerts by severity
gh api repos/{owner}/{repo}/code-scanning/alerts \
  --jq '[.[] | select(.state=="open")] | group_by(.rule.security_severity_level) | map({severity: .[0].rule.security_severity_level, count: length})'
```

## Conceptos clave

| Término | Definición |
|------|------------|
| SAST | Pruebas estáticas de seguridad de aplicaciones — analiza el código fuente sin ejecutarlo para encontrar vulnerabilidades de seguridad |
| SARIF | Static Analysis Results Interchange Format — formato JSON estandarizado para expresar resultados de herramientas de análisis estático |
| CodeQL | Motor semántico de análisis de código de GitHub que trata el código como datos y lo consulta en busca de patrones vulnerables |
| Semgrep | Herramienta ligera de análisis estático basada en coincidencia de patrones para detectar errores y problemas de seguridad en múltiples lenguajes |
| Security Extended | Conjunto de consultas de CodeQL que incluye consultas de seguridad adicionales para un análisis más profundo |
| Puerta de Calidad | Punto de control automatizado que bloquea el avance del código por el pipeline si no cumple criterios de seguridad |
| Falso Positivo | Hallazgo de escaneo que identifica erróneamente código seguro como vulnerable, requiriendo supresión o ajuste |

## Herramientas y Sistemas

- **CodeQL**: Motor de análisis semántico de código de GitHub con análisis profundo de flujo de datos y seguimiento de contaminación (taint tracking)
- **Semgrep**: Herramienta SAST rápida y ligera de coincidencia de patrones con más de 3000 reglas comunitarias y soporte de reglas personalizadas
- **GitHub Advanced Security**: Plataforma que ofrece escaneo de código, escaneo de secretos y revisión de dependencias en GitHub
- **SARIF Viewer**: Extensión de VS Code para revisar resultados SARIF localmente durante el desarrollo
- **GitHub Security Overview**: Panel a nivel organizacional que agrega alertas de seguridad de todos los repositorios

## Escenarios comunes

### Escenario: Monorepo con Múltiples Lenguajes que Requiere SAST Unificado

**Contexto**: Un equipo de plataforma gestiona un monorepo con microservicios en Python, frontends en TypeScript y herramientas de infraestructura en Go. Las revisiones de seguridad se realizan manualmente cada trimestre, dejando pasar vulnerabilidades entre revisiones.

**Enfoque**:
1. Configura CodeQL con una estrategia de matriz que cubra Python, JavaScript y Go
2. Añade Semgrep con `--config auto` para detectar automáticamente el lenguaje y aplicar los conjuntos de reglas relevantes
3. Crea disparadores basados en rutas para que solo los directorios modificados de cada lenguaje activen sus respectivos escaneos
4. Sube todos los resultados SARIF a la pestaña Security de GitHub con categorías únicas por herramienta y lenguaje
5. Configura la protección de ramas para exigir que todos los trabajos SAST se aprueben antes de fusionar
6. Programa escaneos semanales completos del repositorio para detectar problemas en código sin cambios a partir de patrones CVE recién publicados

**Errores comunes**: Configurar CodeQL para analizar todos los lenguajes en cada PR aumenta significativamente el tiempo de CI. Usa filtros de rutas para ejecutar solo los escaneos relevantes. El `--config auto` de Semgrep puede habilitar reglas que se superpongan con los hallazgos de CodeQL y generen alertas duplicadas.

### Escenario: Reducción de la Fatiga por Alertas Debido a Alta Tasa de Falsos Positivos

**Contexto**: Tras habilitar SAST, los desarrolladores ignoran los hallazgos porque el 40 % son falsos positivos, debilitando el programa de seguridad.

**Enfoque**:
1. Exporta todas las alertas actuales y clasifícalas como verdadero positivo, falso positivo o informativo
2. Crea una configuración personalizada de CodeQL excluyendo los IDs de consulta ruidosos que generan más falsos positivos
3. Escribe patrones `.semgrepignore` para archivos de prueba, código generado y dependencias de terceros (vendor)
4. Establece una reunión semanal de triaje donde los líderes de seguridad y desarrollo revisen la adición de nuevas reglas
5. Monitorea la tasa de falsos positivos como métrica con objetivo inferior al 15 % para mantener la confianza del equipo de desarrollo

**Errores comunes**: Suprimir demasiadas reglas para reducir el ruido puede crear puntos ciegos. Valida siempre las supresiones frente al OWASP Top 10 y el CWE Top 25 para garantizar que las clases críticas de vulnerabilidades sigan cubiertas.

## Formato de salida

```
SAST Pipeline Scan Report
==========================
Repository: org/web-application
Branch: feature/user-auth-refactor
Scan Date: 2026-02-23
Commit: a1b2c3d4

CodeQL Results:
  Language    Queries Run   Findings   Critical   High   Medium
  javascript  312           4          1          2      1
  python      287           2          0          1      1

Semgrep Results:
  Ruleset          Rules Matched   Findings   Errors   Warnings
  auto             1,847           3          1        2
  owasp-top-ten    186             2          1        1
  custom-rules     12              1          0        1

QUALITY GATE: FAILED
  Blocking findings: 2 Critical/High severity issues
  - [CRITICAL] CWE-89: SQL Injection in src/api/users.py:47
  - [HIGH] CWE-79: Cross-site Scripting in src/components/Search.tsx:123

Action Required: Fix blocking findings before merge is permitted.
```
