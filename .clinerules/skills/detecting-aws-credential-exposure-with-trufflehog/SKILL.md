---
name: deteccion-de-exposicion-de-credenciales-aws-con-trufflehog
description: 'Escanea repositorios de código fuente, pipelines de CI/CD y archivos de configuración
  en busca de credenciales de AWS expuestas utilizando TruffleHog, git-secrets y detección
  nativa de AWS. Úsala al integrar escaneo de secretos en CI/CD, auditar repositorios (incluido
  el historial de git) en busca de claves de AWS confirmadas históricamente, responder a una alerta
  de GuardDuty sobre uso de credenciales desde una ubicación inesperada o verificar que la rotación
  de credenciales eliminó todas las claves expuestas.

  '
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- seguridad-en-la-nube
- aws
- exposicion-de-credenciales
- trufflehog
- deteccion-de-secretos
- devsecops
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1552.001
- T1552
- T1078.004
- T1589.001
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  techniques:
  - id: T1593
    name: Search Open Websites/Domains
    tactic: reconnaissance
    source: attack
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
  - id: T1550.001
    name: 'Use Alternate Authentication Material: Application Access Token'
    tactic: initial-access
    source: attack
---

# Detección de Exposición de Credenciales AWS con TruffleHog

## Cuándo Usar

- Al integrar la detección de secretos en pipelines de CI/CD para evitar que commits con credenciales lleguen a producción
- Al realizar una auditoría de seguridad de repositorios existentes en busca de credenciales de AWS confirmadas históricamente
- Al responder a una alerta de AWS GuardDuty sobre el uso de credenciales desde una IP o región inesperada
- Al incorporar repositorios de empresas adquiridas o proveedores externos
- Al validar que los procesos de rotación de credenciales han eliminado todas las referencias a claves de acceso antiguas

**No usar** para monitoreo de credenciales en tiempo real (usa AWS GuardDuty o Amazon Macie), para gestión de secretos (usa AWS Secrets Manager o HashiCorp Vault) ni para detectar datos sensibles que no sean credenciales como PII (usa Amazon Macie o herramientas DLP).

## Prerrequisitos

- TruffleHog v3 instalado (`brew install trufflehog` o `pip install trufflehog`)
- git-secrets instalado para integración de hooks de pre-commit (`brew install git-secrets`)
- Acceso a repositorios de código fuente (GitHub, GitLab, Bitbucket o repositorios git locales)
- AWS CLI configurado con permisos para verificar el estado de las claves (`iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`)
- Token de API de GitHub o GitLab para escanear repositorios en toda la organización

## Flujo de Trabajo

### Paso 1: Instalar y Configurar TruffleHog

Instala TruffleHog v3 y verifica que pueda detectar los patrones de credenciales de AWS.

```bash
# Install TruffleHog v3
pip install trufflehog

# Or install from binary release
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin

# Verify installation
trufflehog --version

# Test with a known test repository
trufflehog git https://github.com/trufflesecurity/test_keys --only-verified
```

### Paso 2: Escanear Repositorios Git en Busca de Credenciales Expuestas

Escanea todo el historial de git, incluidas todas las ramas y commits, en busca de claves de acceso, claves secretas y tokens de sesión de AWS.

```bash
# Scan a local git repository (full history)
trufflehog git file:///path/to/repo --only-verified --json > trufflehog-results.json

# Scan a GitHub organization's repositories
trufflehog github --org=your-organization --token=$GITHUB_TOKEN --only-verified

# Scan a specific GitHub repository with all branches
trufflehog git https://github.com/org/repo.git --only-verified --branch=main

# Scan a GitLab group
trufflehog gitlab --group=your-group --token=$GITLAB_TOKEN --only-verified

# Scan filesystem paths for credentials in config files
trufflehog filesystem /path/to/project --only-verified
```

### Paso 3: Analizar y Validar Credenciales Detectadas

Analiza los resultados de TruffleHog para identificar credenciales verificadas (aún activas) frente a claves rotadas o de prueba.

```bash
# Parse TruffleHog JSON output for AWS findings
cat trufflehog-results.json | python3 -c "
import json, sys
for line in sys.stdin:
    finding = json.loads(line)
    if 'AWS' in finding.get('DetectorName', ''):
        print(f\"Detector: {finding['DetectorName']}\")
        print(f\"Verified: {finding.get('Verified', False)}\")
        print(f\"Source: {finding.get('SourceMetadata', {})}\")
        print(f\"Commit: {finding.get('SourceMetadata', {}).get('Data', {}).get('Git', {}).get('commit', 'N/A')}\")
        print(f\"File: {finding.get('SourceMetadata', {}).get('Data', {}).get('Git', {}).get('file', 'N/A')}\")
        print('---')
"

# Check if a detected access key is still active
aws iam get-access-key-last-used --access-key-id AKIAIOSFODNN7EXAMPLE

# List all access keys for a user to find active keys
aws iam list-access-keys --user-name target-user \
  --query 'AccessKeyMetadata[*].[AccessKeyId,Status,CreateDate]' --output table
```

### Paso 4: Configurar Hooks de Pre-Commit con git-secrets

Evita que las credenciales se confirmen en primer lugar usando git-secrets como hook de pre-commit.

```bash
# Install git-secrets
git secrets --install  # In each repository

# Register AWS credential patterns
git secrets --register-aws

# Add custom patterns for internal credential formats
git secrets --add 'AKIA[0-9A-Z]{16}'
git secrets --add 'aws_secret_access_key\s*=\s*.{40}'
git secrets --add 'aws_session_token\s*=\s*.+'

# Scan entire repository history
git secrets --scan-history

# Add to global git template for all new repos
git secrets --install ~/.git-templates/git-secrets
git config --global init.templateDir ~/.git-templates/git-secrets
```

### Paso 5: Integrar TruffleHog en el Pipeline de CI/CD

Agrega el escaneo con TruffleHog como puerta de control en CI/CD para bloquear despliegues que contengan credenciales expuestas.

```yaml
# GitHub Actions workflow (.github/workflows/secrets-scan.yml)
name: Secrets Scan
on: [push, pull_request]

jobs:
  trufflehog:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: TruffleHog Scan
        uses: trufflesecurity/trufflehog@main
        with:
          extra_args: --only-verified --results=verified
```

```yaml
# GitLab CI (.gitlab-ci.yml)
secrets_scan:
  stage: test
  image: trufflesecurity/trufflehog:latest
  script:
    - trufflehog git file://$CI_PROJECT_DIR --since-commit $CI_COMMIT_BEFORE_SHA --only-verified --fail
  allow_failure: false
```

### Paso 6: Responder a la Exposición de Credenciales Detectada

Ejecuta procedimientos de respuesta a incidentes cuando se encuentren credenciales verificadas expuestas.

```bash
# IMMEDIATE: Deactivate the exposed access key
aws iam update-access-key \
  --user-name compromised-user \
  --access-key-id AKIAEXPOSEDKEY123456 \
  --status Inactive

# Generate new credentials
aws iam create-access-key --user-name compromised-user

# Review CloudTrail for unauthorized usage of the exposed key
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAEXPOSEDKEY123456 \
  --start-time 2026-01-01T00:00:00Z \
  --query 'Events[*].[EventTime,EventName,EventSource,SourceIPAddress]' \
  --output table

# Delete the exposed key after rotation is confirmed
aws iam delete-access-key \
  --user-name compromised-user \
  --access-key-id AKIAEXPOSEDKEY123456

# Remove the credential from git history using BFG Repo Cleaner
java -jar bfg.jar --replace-text credentials.txt repo.git
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| TruffleHog | Herramienta de código abierto para detección de secretos que escanea el historial de git, sistemas de archivos y servicios en la nube en busca de credenciales expuestas mediante patrones regex y APIs de verificación |
| Secreto Verificado | Credencial que TruffleHog ha confirmado que sigue activa realizando una llamada de API al servicio de destino (por ejemplo, AWS STS GetCallerIdentity) |
| git-secrets | Herramienta de hook de pre-commit de AWS Labs que evita confirmar cadenas que coincidan con patrones de credenciales de AWS en repositorios git |
| Rotación de Claves de Acceso | Práctica de reemplazar regularmente los pares de claves de acceso de AWS para limitar la ventana de exposición si una clave se ve comprometida |
| BFG Repo Cleaner | Herramienta para eliminar datos sensibles del historial de git sin reescribir todo el repositorio, más rápida que git filter-branch |
| GitHub Secret Scanning | Función nativa de GitHub que escanea repositorios públicos en busca de patrones de credenciales conocidos y notifica al proveedor de credenciales |

## Herramientas y Sistemas

- **TruffleHog v3**: Motor de escaneo principal con soporte para git, sistema de archivos, S3 e integración CI/CD con detección de credenciales verificadas
- **git-secrets**: Hook de pre-commit de AWS Labs para prevenir commits de credenciales en la estación de trabajo del desarrollador
- **BFG Repo Cleaner**: Herramienta rápida para eliminar credenciales del historial de git tras detectar una exposición
- **AWS GuardDuty**: Servicio de detección de amenazas que alerta sobre uso anómalo de credenciales de AWS desde ubicaciones inesperadas
- **GitHub Advanced Security**: Escaneo nativo de secretos para repositorios de GitHub con protección de push

## Escenarios Comunes

### Escenario: Desarrollador Confirma Credenciales de AWS en un Repositorio Público de GitHub

**Contexto**: El escaneo de secretos de GitHub notifica que una clave de acceso de AWS se envió a un repositorio público. La clave pertenece a un desarrollador con acceso de producción a S3 y DynamoDB.

**Enfoque**:
1. Desactiva inmediatamente la clave de acceso usando `aws iam update-access-key --status Inactive`
2. Ejecuta `aws cloudtrail lookup-events` filtrando por el AccessKeyId expuesto para verificar uso no autorizado
3. Escanea el historial completo del repositorio con `trufflehog git` para encontrar otras credenciales expuestas
4. Genera una nueva clave de acceso para el desarrollador y entrégala mediante Secrets Manager
5. Elimina la credencial del historial de git usando BFG Repo Cleaner
6. Instala el hook de pre-commit git-secrets en la estación de trabajo del desarrollador
7. Agrega TruffleHog al pipeline de CI/CD del repositorio para evitar recurrencias

**Errores Comunes**: Simplemente eliminar el commit o hacer force-push no elimina las credenciales de la caché o bifurcaciones (forks) de GitHub. La clave debe desactivarse inmediatamente a nivel de AWS. GitHub secret scanning podría haber notificado ya a AWS, activando la desactivación automática de la clave.

## Formato de Salida

```
AWS Credential Exposure Scan Report
======================================
Scan Target: github.com/acme-corp (42 repositories)
Scan Date: 2026-02-23
Tool: TruffleHog v3.63.0
Mode: Full git history scan with verification

VERIFIED FINDINGS (Active Credentials):
[CRED-001] AWS Access Key - VERIFIED ACTIVE
  Key ID: AKIA...WXYZ
  Repository: acme-corp/backend-api
  File: deploy/config.env
  Commit: a1b2c3d (2025-08-15)
  IAM User: svc-backend-deploy
  Permissions: S3, DynamoDB, SQS (production)
  Status: CRITICAL - Key active and used from 3 IP addresses
  Action Required: Immediate deactivation and rotation

[CRED-002] AWS Secret Key - VERIFIED ACTIVE
  Repository: acme-corp/data-pipeline
  File: scripts/etl_config.py
  Commit: d4e5f6g (2025-11-22)
  Status: HIGH - Key active, last used 2 days ago

UNVERIFIED FINDINGS (Potential Credentials):
  Total pattern matches: 15
  Likely test/example keys: 12
  Requires manual review: 3

SUMMARY:
  Repositories scanned: 42
  Commits analyzed: 125,847
  Verified active credentials: 2
  Unverified credential patterns: 15
  Repositories with pre-commit hooks: 8 / 42
```
