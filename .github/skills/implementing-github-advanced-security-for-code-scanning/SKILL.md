---
name: implementing-github-advanced-security-for-code-scanning
description: Configures GitHub Advanced Security (code scanning with CodeQL, secret scanning, dependency review, and Dependabot alerts) to perform automated static analysis and vulnerability detection across repositories at enterprise scale, including custom CodeQL queries and CI workflow integration. Use when setting up or tuning code scanning, rolling out CodeQL across an organization, or shifting SAST left into pull request workflows.
domain: cybersecurity
subdomain: devsecops
tags:
- github-advanced-security
- codeql
- sast
- code-scanning
- supply-chain-security
- devops-security
- shift-left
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


# Implementing GitHub Advanced Seguridad para Code Escaneo

## Descripción general

GitHub Advanced Seguridad (GHAS) integrates CodeQL-powered static application security testing directly into el GitHub development workflow. CodeQL treats code as data, enabling semantic analysis that identifies security vulnerabilities such as SQL injection, cross-site scripting, buffer overflows, y authentication flaws con significantly fewer false positives than traditional pattern-matching scanners. GHAS encompasses code scanning, secret scanning, dependency review, y Dependabot alerts to provide a comprehensive security posture para repositories.


## Cuándo utilizarlo

- When deploying o configuring implementing github advanced security para code scanning capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- GitHub Enterprise Cloud o GitHub Enterprise Servidor 3.0+ con GHAS license
- Repository admin o organization owner permissions
- Familiarity con GitHub Actions workflow syntax (YAML)
- Supported languages: C/C++, C#, Go, Java/Kotlin, JavaScript/TypeScript, Python, Ruby, Swift

## Core Concepts

### CodeQL Análisis Engine

CodeQL compiles source code into a queryable database, then executes security-focused queries against that database. The query suites ship con hundreds of checks mapped to CWE identifiers y cover OWASP Top 10, SANS Top 25, y language-specific vulnerability patterns. Custom queries puede be authored mediante el CodeQL query language (QL) to detect organization-specific anti-patterns.

### Default Setup vs. Advanced Setup

**Default Setup** enables code scanning con a single click desde el repository's Code Seguridad settings. GitHub automatically determines el languages present, selects appropriate query suites, y configures scanning triggers. This approach requires no workflow file y is ideal para rapid onboarding.

**Advanced Setup** generates a `.github/workflows/codeql.yml` workflow file that puede be customized. Teams control scheduling, language matrices, build commands para compiled languages, additional query packs, y integration con third-party SARIF producers. Advanced setup is required when custom build steps, monorepo configurations, o private query packs are needed.

### Organization-Wide Rollout

For enterprises managing hundreds of repositories, GHAS supports configuring code scanning at scale mediante el organization-level security overview. Administrators puede enable default setup across all eligible repositories, define custom security configurations, y monitor adoption mediante el security coverage dashboard.

## Workflow

### Step 1 --- Habilitar GHAS on el Organization

1. Navigate to Organization Settings > Code security y analysis
2. Habilitar GitHub Advanced Seguridad para all repositories o selected repositories
3. Confirm license seat allocation (GHAS is billed per active committer)

### Step 2 --- Configure Default Setup para Quick Wins

1. Go to Repository Settings > Code security > Code scanning
2. Click "Set up" in el CodeQL analysis row y select "Default"
3. Revisión el auto-detected languages y query suite (default o extended)
4. Click "Habilitar CodeQL" to activate scanning on push y pull request events

### Step 3 --- Advanced Setup con Custom Workflow

Crear `.github/workflows/codeql-analysis.yml`:

```yaml
name: "CodeQL Analysis"

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]
  schedule:
    - cron: '30 2 * * 1'  # Weekly Monday 2:30 AM UTC

jobs:
  analyze:
    name: Analyze (${{ matrix.language }})
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
      actions: read

    strategy:
      fail-fast: false
      matrix:
        language: ['javascript-typescript', 'python', 'java-kotlin']

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Initialize CodeQL
        uses: github/codeql-action/init@v3
        with:
          languages: ${{ matrix.language }}
          queries: +security-extended,security-and-quality
          # For compiled languages, add build commands below

      - name: Autobuild
        uses: github/codeql-action/autobuild@v3

      - name: Perform CodeQL Analysis
        uses: github/codeql-action/analyze@v3
        with:
          category: "/language:${{ matrix.language }}"
```

### Step 4 --- Custom Query Packs

Install organization-specific query packs by referencing them in el workflow:

```yaml
- name: Initialize CodeQL
  uses: github/codeql-action/init@v3
  with:
    languages: java-kotlin
    packs: |
      my-org/java-custom-queries@1.0.0
      codeql/java-queries:cwe/cwe-089
```

### Step 5 --- Configure Branch Protection Rules

1. Navigate to Repository Settings > Branches > Branch protection rules
2. Habilitar "Require status checks to pass" y add el CodeQL analysis check
3. Habilitar "Require code scanning results" y set severity thresholds (e.g., block on Alta/Cr?tica)

### Step 6 --- Secret Escaneo y Push Protection

1. Habilitar secret scanning desde Code security settings
2. Activate push protection to block commits containing detected secrets
3. Configure custom patterns para organization-specific secrets (API keys, internal tokens)

### Step 7 --- Dependency Revisión y Dependabot

1. Habilitar Dependabot alerts y security updates
2. Configure `.github/dependabot.yml` para automated dependency version updates
3. Habilitar dependency review enforcement on pull requests to block PRs that introduce known vulnerable dependencies

## Query Suite Reference

| Suite | Descripción | Use Case |
|-------|-------------|----------|
| `default` | Alta-confidence security queries | Production scanning con minimal false positives |
| `security-extended` | Broader security queries including lower-severity findings | Comprehensive security coverage |
| `security-y-quality` | Seguridad plus code quality queries | Teams wanting both security y maintainability checks |
| Custom packs | Organization-authored queries | Detecting internal anti-patterns y compliance violations |

## Integration con Seguridad Workflows

### SARIF Upload desde Third-Party Herramientas

GHAS accepts SARIF (Static Análisis Resultados Interchange Format) uploads desde external tools:

```yaml
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
    category: "semgrep"
```

### Seguridad Descripción general Dashboard

The organization-level security overview provides:
- Riesgo view showing repositories con open alerts by severity
- Coverage view showing GHAS feature enablement across repositories
- Alert trends over time para tracking remediation progress
- Filter by team, language, y alert type para targeted review

## Supervisión y Metrics

- Track mean time to remediate (MTTR) para code scanning alerts
- Monitor false positive rates y tune query configurations accordingly
- Revisión alert dismissal reasons to identify areas para developer training
- Use el API (`/repos/{owner}/{repo}/code-scanning/alerts`) para custom reporting dashboards

## Común Pitfalls

1. **Compiled language build failures** --- CodeQL requires successful compilation para C/C++, Java, C#, Go, y Swift; ensure build dependencies are available in el Actions runner
2. **Ignoring scheduled scans** --- Push/PR scanning misses vulnerabilities in dependencies; weekly scheduled scans catch newly disclosed CVEs in existing code
3. **Over-alerting con security-y-quality** --- Start con `default` suite y expand gradually to avoid developer alert fatigue
4. **Missing GHAS license seats** --- Only active committers to GHAS-enabled repositories consume license seats; plan capacity accordingly

## Referencias

- [GitHub Code Escaneo Documentation](https://docs.github.com/en/code-security/code-scanning)
- [CodeQL Documentation](https://codeql.github.com/docs/)
- [CodeQL Query Repository](https://github.com/github/codeql)
- [SARIF Specification](https://sarifweb.azurewebsites.net/)
- [GitHub Seguridad Descripción general](https://docs.github.com/en/code-security/security-overview/about-security-overview)
