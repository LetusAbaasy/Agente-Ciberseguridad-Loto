---
name: integracion-de-dast-con-owasp-zap-en-pipeline
description: Integra OWASP ZAP (Zed Attack Proxy) en pipelines de GitHub Actions y GitLab CI, cubriendo configuración de escaneos base, completos y de API contra aplicaciones en ejecución, interpretación de hallazgos de ZAP, ajuste de políticas de escaneo y puertas de calidad DAST. Úsese al probar aplicaciones web en ejecución o APIs REST/GraphQL en busca de XSS, SQLi, CSRF y fallos de autenticación/autorización, o cuando SAST por sí solo sea insuficiente y se requiera DAST en tiempo de ejecución para cumplimiento o control de lanzamientos.
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- dast
- owasp-zap
- pruebas-dinamicas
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


# Integración de DAST con OWASP ZAP en Pipeline

## Cuándo utilizarlo

- Al probar aplicaciones web en ejecución en busca de vulnerabilidades como XSS, SQLi, CSRF y malas configuraciones
- Cuando SAST por sí solo es insuficiente y se requieren pruebas de comportamiento en tiempo de ejecución
- Cuando el cumplimiento exige pruebas dinámicas de seguridad de aplicaciones web antes de producción
- Al probar APIs (REST/GraphQL) en busca de fallos de autenticación, autorización e inyección
- Al establecer escaneos DAST continuos en entornos de staging antes del despliegue a producción

**No utilizar** para escanear código fuente (usa SAST), para escanear dependencias (usa SCA) ni para escanear configuración de infraestructura (usa herramientas de escaneo IaC).

## Requisitos previos

- Imagen Docker de OWASP ZAP o instalación local (`zaproxy/zap-stable` o `zaproxy/action-*`)
- Aplicación objetivo en ejecución accesible desde el runner de CI/CD (URL de staging o servicio Docker)
- Configuración de reglas de escaneo de ZAP (opcional, para ajuste fino)
- Especificación OpenAPI/Swagger para escaneo de APIs (opcional)

## Flujo de trabajo

### Paso 1: Configurar el Escaneo Base (Baseline) de ZAP en GitHub Actions

```yaml
# .github/workflows/dast-scan.yml
name: DAST Security Scan

on:
  deployment_status:
  workflow_dispatch:
    inputs:
      target_url:
        description: 'Target URL to scan'
        required: true

jobs:
  zap-baseline:
    name: ZAP Baseline Scan
    runs-on: ubuntu-latest
    services:
      webapp:
        image: ${{ github.repository }}:${{ github.sha }}
        ports:
          - 8080:8080
        options: --health-cmd="curl -f http://localhost:8080/health" --health-interval=10s --health-timeout=5s --health-retries=5

    steps:
      - uses: actions/checkout@v4

      - name: ZAP Baseline Scan
        uses: zaproxy/action-baseline@v0.12.0
        with:
          target: 'http://webapp:8080'
          rules_file_name: '.zap/rules.tsv'
          cmd_options: '-a -j'
          allow_issue_writing: false

      - name: Upload ZAP Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: zap-baseline-report
          path: report_html.html
```

### Paso 2: Configurar el Escaneo Completo (Full Scan) de ZAP para Pruebas Exhaustivas

```yaml
  zap-full-scan:
    name: ZAP Full Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: ZAP Full Scan
        uses: zaproxy/action-full-scan@v0.12.0
        with:
          target: ${{ github.event.inputs.target_url || 'https://staging.example.com' }}
          rules_file_name: '.zap/rules.tsv'
          cmd_options: '-a -j -T 60'

      - name: Upload Reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: zap-full-report
          path: |
            report_html.html
            report_json.json
```

### Paso 3: Configurar Escaneo de API con Especificación OpenAPI

```yaml
  zap-api-scan:
    name: ZAP API Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: ZAP API Scan
        uses: zaproxy/action-api-scan@v0.12.0
        with:
          target: 'https://staging.example.com/api/openapi.json'
          format: openapi
          rules_file_name: '.zap/api-rules.tsv'
          cmd_options: '-a -j'
```

### Paso 4: Configurar las Reglas de Escaneo de ZAP

```tsv
# .zap/rules.tsv
# Rule ID	Action (IGNORE/WARN/FAIL)	Description
10003	IGNORE	# Vulnerable JS Library (handled by SCA)
10015	WARN	# Incomplete or No Cache-control Header
10021	FAIL	# X-Content-Type-Options Missing
10035	FAIL	# Strict-Transport-Security Missing
10038	FAIL	# Content Security Policy Missing
10098	IGNORE	# Cross-Domain Misconfiguration (CDN)
40012	FAIL	# Cross Site Scripting (Reflected)
40014	FAIL	# Cross Site Scripting (Persistent)
40018	FAIL	# SQL Injection
40019	FAIL	# SQL Injection (MySQL)
40032	FAIL	# .htaccess Information Leak
90033	FAIL	# Loosely Scoped Cookie
```

### Paso 5: Ejecutar ZAP con Docker Compose para Pruebas Locales

```yaml
# docker-compose.zap.yml
services:
  webapp:
    build: .
    ports:
      - "8080:8080"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
      interval: 10s
      retries: 5

  zap:
    image: zaproxy/zap-stable:latest
    depends_on:
      webapp:
        condition: service_healthy
    command: >
      zap-baseline.py
        -t http://webapp:8080
        -r /zap/wrk/report.html
        -J /zap/wrk/report.json
        -c /zap/wrk/rules.tsv
        -I
    volumes:
      - ./zap-reports:/zap/wrk
      - ./.zap/rules.tsv:/zap/wrk/rules.tsv
```

## Conceptos clave

| Término | Definición |
|------|------------|
| DAST | Pruebas dinámicas de seguridad de aplicaciones — evalúa aplicaciones en ejecución enviando solicitudes y analizando respuestas |
| Escaneo Base (Baseline) | Escaneo pasivo rápido que rastrea la aplicación sin ataques activos, adecuado para CI/CD |
| Escaneo Completo (Full) | Escaneo activo que incluye cargas útiles de ataque para XSS, SQLi y otras vulnerabilidades de inyección |
| Escaneo de API | Escaneo dirigido que utiliza especificaciones OpenAPI/Swagger para probar todos los endpoints documentados |
| Spider | Rastreador de ZAP que descubre páginas y endpoints de la aplicación siguiendo enlaces |
| Escaneo Activo | Fase en la que ZAP envía cargas útiles de ataque a los endpoints descubiertos para hallar vulnerabilidades explotables |
| Escaneo Pasivo | Análisis de respuestas HTTP en busca de encabezados de seguridad, cookies y divulgación de información sin enviar ataques |
| Política de Escaneo | Configuración que define qué tipos de ataque habilitar y sus niveles de intensidad |

## Herramientas y Sistemas

- **OWASP ZAP**: Escáner de seguridad de código abierto para aplicaciones web y pruebas DAST
- **zaproxy/action-baseline**: Acción de GitHub para escaneo base pasivo de ZAP
- **zaproxy/action-full-scan**: Acción de GitHub para escaneo completo activo de ZAP
- **zaproxy/action-api-scan**: Acción de GitHub para escaneo centrado en APIs con soporte OpenAPI
- **Nuclei**: Escáner alternativo de vulnerabilidades basado en plantillas para integración en CI/CD

## Escenarios comunes

### Escenario: Integración de DAST en un Pipeline de Despliegue a Staging

**Contexto**: Un equipo despliega en staging antes de producción y necesita escaneo DAST automatizado entre etapas para detectar vulnerabilidades en tiempo de ejecución.

**Enfoque**:
1. Añade un trabajo DAST en el pipeline que se active tras un despliegue exitoso en staging
2. Ejecuta primero un escaneo base de ZAP para obtener retroalimentación pasiva rápida (2–5 minutos)
3. Continúa con un escaneo de API dirigido usando la especificación OpenAPI de la aplicación
4. Configura `rules.tsv` para fallar (`FAIL`) ante hallazgos críticos (XSS, SQLi) y advertir (`WARN`) en encabezados/cookies
5. Carga los informes de ZAP como artefactos del pipeline para su revisión
6. Bloquea el despliegue a producción si se detecta algún hallazgo de nivel `FAIL`
7. Programa escaneos completos semanales contra staging para lograr una cobertura más profunda

**Errores comunes**: Los escaneos completos de ZAP pueden tardar más de 30 minutos y saturar los servidores de staging con tráfico de ataque. Usa escaneos base en CI y escaneos completos de forma programada. Ejecutar DAST contra producción sin coordinación puede activar bloqueos WAF y alertas de incidentes.

## Formato de salida

```
ZAP DAST Scan Report
======================
Target: https://staging.example.com
Scan Type: Baseline + API
Date: 2026-02-23
Duration: 4m 32s

FINDINGS:
  FAIL: 3
  WARN: 7
  INFO: 12
  PASS: 45

FAILING ALERTS:
  [HIGH] 40012 - Cross Site Scripting (Reflected)
    URL: https://staging.example.com/search?q=<script>
    Method: GET
    Evidence: <script>alert(1)</script>

  [MEDIUM] 10021 - X-Content-Type-Options Missing
    URL: https://staging.example.com/api/v1/*
    Evidence: Response header missing

  [MEDIUM] 10035 - Strict-Transport-Security Missing
    URL: https://staging.example.com/
    Evidence: HSTS header not present

QUALITY GATE: FAILED (1 HIGH, 2 MEDIUM findings)
```
