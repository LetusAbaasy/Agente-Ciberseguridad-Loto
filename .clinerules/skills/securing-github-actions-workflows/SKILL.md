---
name: aseguramiento-de-flujos-de-github-actions
description: 'Refuerza flujos de trabajo de GitHub Actions contra ataques a la cadena de suministro, robo
  de credenciales y escalada de privilegios: fijación de acciones a digests SHA, minimización de permisos
  de GITHUB_TOKEN, protección de secretos, prevención de inyección de scripts en expresiones de flujo de trabajo
  y exigencia de revisores para cambios en flujos de trabajo. Úsese al reforzar flujos de trabajo de GitHub Actions
  que manejan secretos, despliegan a producción o se ejecutan con permisos elevados.

  '
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- github-actions
- cadena-de-suministro
- seguridad-de-flujos-de-trabajo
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
- T1068
- T1548
---

# Aseguramiento de Flujos de GitHub Actions

## Cuándo Usar

- Cuando GitHub Actions es la plataforma CI/CD y los flujos de trabajo necesitan endurecimiento contra ataques a la cadena de suministro
- Cuando los flujos de trabajo manejan secretos, despliegan a producción o tienen permisos elevados
- Al prevenir inyección de scripts mediante títulos de PR, nombres de ramas o mensajes de commit no confiables
- Al exigir pistas de auditoría y compuertas de aprobación para modificaciones en flujos de trabajo
- Cuando acciones de terceros representan un riesgo para la cadena de suministro mediante etiquetas de versión mutables

**No usar** para asegurar otras plataformas CI/CD (consulte guías específicas de la plataforma), para escaneo de vulnerabilidades en aplicaciones (use SAST/DAST) ni para detección de secretos en código (use Gitleaks).

## Requisitos Previos

- Repositorio de GitHub con GitHub Actions habilitado
- Acceso de administrador de la organización en GitHub para configuraciones a nivel de organización
- Comprensión de la sintaxis y los eventos de los flujos de trabajo de GitHub Actions

## Flujo de Trabajo

### Paso 1: Fijar Acciones a Digests SHA

```yaml
# INSECURE: Mutable tag can be overwritten by attacker
- uses: actions/checkout@v4

# SECURE: Pinned to immutable SHA digest
- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11  # v4.1.1

# Use Dependabot to auto-update pinned SHAs
# .github/dependabot.yml
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    commit-message:
      prefix: "ci"
```

### Paso 2: Minimizar los Permisos de GITHUB_TOKEN

```yaml
# Set restrictive default permissions at workflow level
name: CI Pipeline
permissions: {}  # Start with no permissions

on: [push, pull_request]

jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read  # Only what's needed
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11

  deploy:
    runs-on: ubuntu-latest
    needs: build
    if: github.ref == 'refs/heads/main'
    permissions:
      contents: read
      deployments: write
      id-token: write  # For OIDC-based cloud auth
    steps:
      - name: Deploy
        run: echo "deploying"
```

### Paso 3: Prevenir Inyección de Scripts

```yaml
# VULNERABLE: User-controlled input in run step
- run: echo "PR title is ${{ github.event.pull_request.title }}"

# SECURE: Use environment variable (properly escaped by shell)
- name: Process PR
  env:
    PR_TITLE: ${{ github.event.pull_request.title }}
    PR_BODY: ${{ github.event.pull_request.body }}
  run: |
    echo "PR title is ${PR_TITLE}"
    echo "PR body is ${PR_BODY}"

# SECURE: Use actions/github-script for complex operations
- uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
  with:
    script: |
      const title = context.payload.pull_request.title;
      console.log(`PR title: ${title}`);
```

### Paso 4: Asegurar el Manejo de Pull Requests de Forks

```yaml
# DANGEROUS: pull_request_target runs with base repo permissions
# on: pull_request_target  # AVOID unless absolutely necessary

# SAFE: pull_request runs in fork context with limited permissions
on:
  pull_request:
    branches: [main]

# If pull_request_target is required, never checkout PR code:
on:
  pull_request_target:
    types: [labeled]

jobs:
  safe-job:
    if: contains(github.event.pull_request.labels.*.name, 'safe-to-test')
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      # NEVER do: actions/checkout with ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        # This checks out the BASE branch, not the PR
```

### Paso 5: Proteger Secretos y Variables de Entorno

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production  # Requires approval
    steps:
      - name: Deploy with secret
        env:
          # Secrets are masked in logs automatically
          DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
        run: |
          # Never echo secrets
          # echo "$DEPLOY_KEY"  # BAD
          deploy-tool --key-file <(echo "$DEPLOY_KEY")

      - name: Audit secret access
        run: |
          # Log that secret was used without exposing it
          echo "::notice::Deploy key accessed for production deployment"
```

### Paso 6: Implementar Controles de Cambios en Flujos de Trabajo

```yaml
# Require CODEOWNERS approval for workflow changes
# .github/CODEOWNERS
.github/workflows/ @security-team @platform-team
.github/actions/ @security-team @platform-team

# Organization settings:
# 1. Settings > Actions > General > Fork PR policies
#    - Require approval for first-time contributors
#    - Require approval for all outside collaborators
# 2. Settings > Actions > General > Workflow permissions
#    - Read repository contents and packages permissions
#    - Do NOT allow GitHub Actions to create and approve PRs
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Fijación SHA | Referenciar GitHub Actions mediante su SHA de commit inmutable en lugar de etiquetas de versión mutables |
| Inyección de Scripts | Ataque en el que una entrada no confiable (título de PR, nombre de rama) se interpola en comandos de shell |
| GITHUB_TOKEN | Token generado automáticamente con permisos configurables limitados al repositorio actual |
| `pull_request_target` | Disparador de evento peligroso que se ejecuta en el contexto del repositorio base con permisos completos en PR de forks |
| Protección de Entorno | Función de GitHub que requiere aprobación manual antes de que puedan ejecutarse trabajos que acceden a un entorno |
| CODEOWNERS | Archivo que define los revisores obligatorios para rutas específicas, incluidos los archivos de flujos de trabajo |
| Federación OIDC | Uso del token OIDC de GitHub para autenticarse en proveedores en la nube sin almacenar credenciales de larga duración |

## Herramientas y Sistemas

- **Dependabot**: Actualizador automatizado de dependencias que mantiene actualizados los SHA de acciones fijadas
- **StepSecurity Harden Runner**: GitHub Action que monitorea y restringe las llamadas de red salientes desde los flujos de trabajo
- **actionlint**: Linter para archivos de flujos de trabajo de GitHub Actions que detecta problemas de seguridad
- **allstar**: GitHub App de OpenSSF que aplica políticas de seguridad en los repositorios
- **scorecard**: Herramienta de OpenSSF que evalúa prácticas de seguridad en la cadena de suministro incluyendo CI/CD

## Escenarios Comunes

### Escenario: Prevención de Ataques a la Cadena de Suministro mediante Acción de Terceros Comprometida

**Contexto**: Una GitHub Action ampliamente utilizada se ve comprometida y su etiqueta `v3` se actualiza para incluir código de robo de credenciales. Los repositorios que usan `@v3` descargan automáticamente la versión maliciosa.

**Enfoque**:
1. Fijar todas las acciones a digests SHA de inmediato en todos los repositorios
2. Configurar Dependabot para el ecosistema `github-actions` para gestionar actualizaciones de SHA
3. Restringir los permisos de `GITHUB_TOKEN` para que incluso las acciones comprometidas tengan acceso mínimo
4. Agregar StepSecurity harden-runner para detectar llamadas de red salientes anómalas
5. Revisar todas las acciones de terceros y reemplazar las innecesarias con scripts en línea
6. Exigir aprobación de CODEOWNERS para cualquier cambio en `.github/workflows/`

**Errores Comunes**: Fijar SHA sin Dependabot significa perder actualizaciones de seguridad legítimas de las acciones. Permisos demasiado restrictivos pueden romper flujos de trabajo legítimos. Usar `pull_request_target` para control basado en etiquetas aún expone secretos si el flujo de trabajo realiza checkout del código del PR.

## Formato de Salida

```
GitHub Actions Security Audit
================================
Repository: org/web-application
Date: 2026-02-23

WORKFLOW ANALYSIS:
  Total workflows: 8
  Total action references: 34

SHA PINNING:
  [FAIL] 12/34 actions use mutable tags instead of SHA digests
  - .github/workflows/ci.yml: actions/setup-node@v4
  - .github/workflows/deploy.yml: aws-actions/configure-aws-credentials@v4

PERMISSIONS:
  [FAIL] 3/8 workflows have no explicit permissions (inherit default)
  [WARN] 1/8 workflows request write-all permissions

SCRIPT INJECTION:
  [FAIL] 2 workflow steps interpolate user input directly
  - .github/workflows/pr-check.yml:23: ${{ github.event.pull_request.title }}

SECRETS:
  [PASS] No secrets exposed in workflow logs
  [PASS] All production deployments use environment protection

SCORE: 6/10 (Remediate 5 HIGH findings)
```
