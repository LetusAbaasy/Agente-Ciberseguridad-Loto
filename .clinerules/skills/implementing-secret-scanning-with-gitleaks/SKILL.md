---
name: implementando-escaneo-de-secretos-con-gitleaks
description: 'Esta habilidad cubre la implementación de Gitleaks para detectar y prevenir
  secretos codificados en repositorios Git. Aborda la configuración de hooks pre-commit,
  integración en pipelines CI/CD, creación de reglas personalizadas para secretos específicos de la organización,
  gestión de líneas base para repositorios existentes y flujos de remediación para credenciales expuestas.

  '
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- secret-scanning
- gitleaks
- pre-commit
- secure-sdlc
nist_csf:
- PR.PS-01
- GV.SC-07
- ID.IM-04
- PR.PS-04
mitre_attack:
- T1195
- T1554
- T1059.004
- T1003
- T1110
---


# Implementación de escaneo de secretos con Gitleaks

## Cuándo utilizarlo

- Cuando los desarrolladores puedan confirmar accidentalmente claves API, contraseñas, tokens o claves privadas en repositorios
- Al establecer compuertas pre-commit que impidan que los secretos entren en el historial de Git
- Al escanear el historial existente del repositorio en busca de secretos previamente confirmados que requieran rotación
- Cuando los requisitos de cumplimiento exijan detección de secretos en todos los repositorios de código fuente
- Al migrar de auditorías manuales de secretos a escaneo continuo automatizado

**No utilizar** para detectar secretos en aplicaciones en ejecución o en memoria (usa detección de secretos en tiempo de ejecución), para gestionar secretos tras su detección (usa Vault o AWS Secrets Manager) ni para escanear imágenes de contenedores (usa Trivy o Grype).

## Requisitos previos

- Gitleaks v8.18+ instalado mediante binario, `go install` o Docker
- Framework `pre-commit` instalado para integración de hooks locales
- Repositorio Git con historial para escanear
- Acceso a plataforma CI/CD (GitHub Actions, GitLab CI o equivalente)

## Flujo de trabajo

### Paso 1: Instalar y ejecutar el escaneo inicial del repositorio

Realiza un escaneo de línea base del repositorio para identificar todos los secretos existentes en el historial de Git.

```bash
# Install Gitleaks
brew install gitleaks  # macOS
# or download binary from https://github.com/gitleaks/gitleaks/releases

# Scan entire git history for secrets
gitleaks detect --source . --report-format json --report-path gitleaks-report.json -v

# Scan only staged changes (for pre-commit)
gitleaks protect --staged --report-format json --report-path gitleaks-staged.json

# Scan specific commit range
gitleaks detect --source . --log-opts="HEAD~10..HEAD" --report-format json

# Scan without git history (filesystem only)
gitleaks detect --source . --no-git --report-format json
```

### Paso 2: Configurar el hook pre-commit

Configura Gitleaks como hook de `pre-commit` para evitar que los secretos se confirmen.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks
        name: gitleaks
        description: Detect hardcoded secrets using Gitleaks
        entry: gitleaks protect --staged --verbose --redact
        language: golang
        pass_filenames: false
```

```bash
# Install pre-commit framework
pip install pre-commit

# Install hooks defined in .pre-commit-config.yaml
pre-commit install

# Run against all files (not just staged)
pre-commit run gitleaks --all-files

# Test the hook with a deliberate secret
echo 'AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"' >> test.txt
git add test.txt
git commit -m "test"  # Should be blocked by gitleaks
```

### Paso 3: Integrar en GitHub Actions

```yaml
# .github/workflows/secret-scanning.yml
name: Secret Scanning

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  gitleaks:
    name: Gitleaks Secret Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # Full history for comprehensive scanning

      - name: Run Gitleaks
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GITLEAKS_LICENSE: ${{ secrets.GITLEAKS_LICENSE }}  # Required for gitleaks-action v2

      # Alternative: Run Gitleaks directly
      - name: Install Gitleaks
        run: |
          wget -q https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz
          tar -xzf gitleaks_8.21.2_linux_x64.tar.gz
          chmod +x gitleaks

      - name: Scan for secrets
        run: |
          if [ "${{ github.event_name }}" == "pull_request" ]; then
            ./gitleaks detect \
              --source . \
              --log-opts="${{ github.event.pull_request.base.sha }}..${{ github.event.pull_request.head.sha }}" \
              --report-format sarif \
              --report-path gitleaks.sarif \
              --exit-code 1
          else
            ./gitleaks detect \
              --source . \
              --report-format sarif \
              --report-path gitleaks.sarif \
              --exit-code 1 \
              --baseline-path .gitleaks-baseline.json
          fi

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: gitleaks.sarif
          category: gitleaks
```

### Paso 4: Crear reglas de detección personalizadas

Crea reglas específicas de la organización para patrones internos de secretos.

```toml
# .gitleaks.toml
title = "Organization Gitleaks Configuration"

[extend]
useDefault = true  # Include all default rules

# Custom rule for internal API tokens
[[rules]]
id = "internal-api-token"
description = "Internal API token for service-to-service auth"
regex = '''(?i)x-internal-token["\s:=]+["\']?([a-zA-Z0-9_\-]{40,})["\']?'''
entropy = 3.5
keywords = ["x-internal-token"]
tags = ["internal", "api"]

[[rules]]
id = "database-connection-string"
description = "Database connection string with embedded credentials"
regex = '''(?i)(postgres|mysql|mongodb|redis)://[^:]+:[^@]+@[^/]+/\w+'''
keywords = ["postgres://", "mysql://", "mongodb://", "redis://"]
tags = ["database", "credentials"]

[[rules]]
id = "jwt-secret"
description = "JWT signing secret"
regex = '''(?i)(jwt[_-]?secret|jwt[_-]?key)["\s:=]+["\']?([a-zA-Z0-9/+_\-]{32,})["\']?'''
entropy = 3.0
keywords = ["jwt_secret", "jwt-secret", "jwt_key", "jwt-key"]

# Allowlist for test files and known safe patterns
[allowlist]
description = "Global allowlist"
paths = [
  '''(^|/)test(s)?/''',
  '''(^|/)spec/''',
  '''\.test\.(js|ts|py)$''',
  '''\.spec\.(js|ts|py)$''',
  '''__mocks__/''',
  '''fixtures/''',
  '''(^|/)vendor/''',
  '''node_modules/'''
]
regexes = [
  '''EXAMPLE''',
  '''example\.com''',
  '''test[-_]?(key|secret|token|password)''',
  '''(?i)placeholder''',
  '''000000+'''
]
```

### Paso 5: Gestionar líneas base para repositorios existentes

Crea una línea base de hallazgos conocidos para evitar bloquear el desarrollo mientras se rotan los secretos históricos.

```bash
# Generate baseline from current state
gitleaks detect --source . --report-format json --report-path .gitleaks-baseline.json

# Subsequent scans compare against baseline (only new findings trigger failures)
gitleaks detect --source . --baseline-path .gitleaks-baseline.json --exit-code 1

# Review baseline periodically and remove entries as secrets are rotated
cat .gitleaks-baseline.json | python3 -m json.tool | head -50
```

### Paso 6: Remediar secretos expuestos

Cuando se detecte un secreto, sigue el procedimiento de rotación y limpieza del historial.

```bash
# 1. Immediately rotate the exposed credential
#    - Revoke the old API key/token in the service provider
#    - Generate a new credential
#    - Store the new credential in a secrets manager

# 2. Remove secret from git history using git-filter-repo
pip install git-filter-repo

# Create expressions file for secrets to remove
cat > /tmp/expressions.txt << 'EOF'
regex:AKIA[0-9A-Z]{16}==>REDACTED_AWS_KEY
regex:(?i)password\s*=\s*"[^"]*"==>password="REDACTED"
EOF

git filter-repo --replace-text /tmp/expressions.txt --force

# 3. Force-push the cleaned history (coordinate with team)
# git push --force --all  # WARNING: Requires team coordination

# 4. Add the secret pattern to .gitleaks.toml rules
# 5. Update the baseline file to remove the resolved finding
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **Secreto** | Cualquier credencial, token, clave o cadena sensible que no debería aparecer en el código fuente |
| **Hook pre-commit** | Hook de Git que se ejecuta antes de crear un commit y bloquea los commits que contengan secretos detectados |
| **Entropía** | Medida de aleatoriedad en una cadena; las cadenas de alta entropía tienen mayor probabilidad de ser secretos |
| **Línea base (Baseline)** | Instantánea de hallazgos existentes usada para diferenciar secretos nuevos de los preexistentes |
| **Lista de permitidos (Allowlist)** | Configuración que especifica rutas, patrones o commits excluidos de la detección |
| **SARIF** | Static Analysis Results Interchange Format para cargar hallazgos en paneles de seguridad |
| **git-filter-repo** | Herramienta para reescribir el historial de Git y eliminar datos sensibles de todos los commits |

## Herramientas y sistemas

- **Gitleaks**: Herramienta de detección de secretos de código abierto compatible con hooks pre-commit, CI/CD y escaneo histórico
- **pre-commit**: Marco para gestionar y mantener hooks pre-commit en múltiples lenguajes
- **git-filter-repo**: Herramienta de reescritura de historial para eliminar secretos del historial de Git
- **TruffleHog**: Escáner alternativo de secretos con capacidades de verificación de secretos activos
- **GitHub Secret Scanning**: Funcionalidad nativa de GitHub que detecta secretos coincidentes con patrones de socios

## Escenarios comunes

### Escenario: Incorporar escaneo de secretos en un repositorio heredado

**Contexto**: Un repositorio de 5 años nunca ha sido escaneado. El equipo necesita habilitar el escaneo de secretos sin bloquear todo el desarrollo mientras se rotan los secretos históricos.

**Enfoque**:
1. Ejecuta `gitleaks detect` sobre todo el historial y genera un archivo JSON de línea base
2. Clasifica cada hallazgo como activo (requiere rotación), inactivo (ya rotado) o falso positivo
3. Rota de inmediato todos los secretos activos y actualiza los servicios consumidores
4. Confirma el archivo de línea base (excluyendo los secretos activos ya corregidos)
5. Habilita inmediatamente los hooks pre-commit para nuevo desarrollo
6. Añade escaneo en CI/CD con la línea base para capturar únicamente secretos nuevos
7. Reduce progresivamente la línea base conforme se roten los secretos históricos

**Errores frecuentes**: Generar una línea base sin clasificar hallazgos equivale a aceptar el riesgo sobre secretos sin rotar. Nunca asumas que un secreto histórico está inactivo sin verificarlo con el proveedor del servicio. Ejecutar `git-filter-repo` en un repositorio compartido sin coordinación provocará conflictos de rebase para todo el equipo.

## Formato de salida

```
Gitleaks Secret Scanning Report
=================================
Repository: org/web-application
Scan Type: Full History
Commits Scanned: 4,523
Date: 2026-02-23

FINDINGS:
  Total: 12
  New (not in baseline): 3
  Baseline (pre-existing): 9

NEW FINDINGS (blocking):
  [1] AWS Access Key ID
      Rule: aws-access-key-id
      File: src/config/aws.py:23
      Commit: a1b2c3d (2026-02-22, dev@company.com)
      Secret: AKIA...REDACTED
      Entropy: 3.8

  [2] GitHub Personal Access Token
      Rule: github-pat
      File: scripts/deploy.sh:15
      Commit: d4e5f6g (2026-02-21, ops@company.com)
      Secret: ghp_...REDACTED
      Entropy: 4.2

  [3] Internal API Token
      Rule: internal-api-token
      File: src/services/auth.py:89
      Commit: h7i8j9k (2026-02-20, dev@company.com)

QUALITY GATE: FAILED (3 new findings)
Action: Rotate exposed credentials immediately.
```