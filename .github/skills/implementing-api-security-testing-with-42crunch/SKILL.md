---
name: implementing-api-security-testing-with-42crunch
description: Implementa pruebas de seguridad de API en la plataforma 42Crunch, combinando
  API Audit para análisis estático de definiciones OpenAPI, API Conformance Scan para
  pruebas dinámicas de vulnerabilidades y API Protect para prevención de amenazas en tiempo
  de ejecución, integrado en tuberías CI/CD e IDEs. Úsalo para pruebas shift-left de APIs
  frente a vulnerabilidades de OWASP API Security Top 10 o para configurar auditorías y
  escaneos de conformidad con 42Crunch.
domain: cybersecurity
subdomain: api-security
tags:
- api-security
- 42crunch
- openapi
- api-audit
- api-scan
- conformance-testing
- shift-left
- ci-cd-security
- owasp-api-top-10
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1552.001
---

# Implementación de Pruebas de Seguridad de API con 42Crunch

## Descripción General

42Crunch es una plataforma de seguridad de API que combina pruebas de seguridad Shift-Left con protección en tiempo de ejecución Shield-Right. Ofrece API Audit para análisis estático de seguridad de definiciones OpenAPI, API Conformance Scan para detección dinámica de vulnerabilidades y API Protect para prevención de amenazas en tiempo real. La plataforma se integra en tuberías CI/CD e IDEs para identificar vulnerabilidades del OWASP API Security Top 10 antes y después del despliegue.


## Cuándo Usar

- Al desplegar o configurar capacidades de pruebas de seguridad de API con 42Crunch en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Prerrequisitos

- Cuenta en la plataforma 42Crunch (nivel gratuito disponible para evaluación)
- Definiciones OpenAPI Specification (OAS) v2.0, v3.0 o v3.1 para las APIs objetivo
- IDE con extensión de 42Crunch (VS Code, IntelliJ o Eclipse)
- Tubería CI/CD (Jenkins, GitHub Actions, Azure DevOps o GitLab CI)
- Instancia de API en ejecución para escaneo dinámico (conformance scan)
- Entorno Node.js o Python para herramientas CLI

## Conceptos Clave

### API Audit (Análisis Estático)

API Audit realiza análisis estático de seguridad de definiciones OpenAPI sin requerir una API en ejecución. Evalúa la especificación frente a más de 300 comprobaciones de seguridad organizadas en categorías:

**Categorías del Puntaje de Seguridad:**
- **Validación de Datos**: Definiciones de esquema, restricciones de parámetros, validación de respuestas
- **Autenticación**: Definiciones de esquemas de seguridad, requisitos de alcance (scope)
- **Seguridad de Transporte**: Esquemas de URL del servidor, requisitos TLS
- **Manejo de Errores**: Definiciones de respuestas de error, prevención de fuga de información

**Ejecución de API Audit mediante la Extensión de VS Code:**

1. Instala la extensión de 42Crunch desde el marketplace de VS Code
2. Abre un archivo de especificación OpenAPI (YAML o JSON)
3. Haz clic en el icono de auditoría de seguridad en la barra de herramientas del editor
4. Revisa el puntaje de seguridad (0-100) y los hallazgos individuales
5. Corrige los problemas usando la guía de remediación en línea

**Ejemplo de Definición OpenAPI con Controles de Seguridad:**

```yaml
openapi: 3.0.3
info:
  title: Secure User API
servers:
  - url: https://api.example.com/v1
    description: Production server (HTTPS only)
security:
  - BearerAuth: []
paths:
  /users/{userId}:
    get:
      operationId: getUserById
      summary: Retrieve user by ID
      parameters:
        - name: userId
          in: path
          required: true
          schema:
            type: string
            format: uuid
            pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            maxLength: 36
      responses:
        '200':
          description: User details
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/User'
        '400':
          description: Invalid request
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Error'
        '401':
          description: Unauthorized
        '404':
          description: User not found
components:
  securitySchemes:
    BearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
  schemas:
    User:
      type: object
      required:
        - id
        - email
      properties:
        id:
          type: string
          format: uuid
          readOnly: true
        email:
          type: string
          format: email
          maxLength: 254
        name:
          type: string
          maxLength: 100
          pattern: '^[a-zA-Z\s\-]+$'
      additionalProperties: false
    Error:
      type: object
      required:
        - code
        - message
      properties:
        code:
          type: integer
          format: int32
        message:
          type: string
          maxLength: 256
      additionalProperties: false
```

### API Conformance Scan (Pruebas Dinámicas)

El escaneo de conformidad prueba dinámicamente una API en ejecución frente a su contrato OpenAPI para detectar vulnerabilidades en tiempo de ejecución, incluidos problemas del OWASP API Security Top 10:

**Configuración de Scan v2:**

```yaml
# 42c-conf.yaml
scan:
  target:
    url: https://api.example.com/v1
  authentication:
    - type: bearer
      token: "${API_TOKEN}"
      in: header
      name: Authorization
  settings:
    maxScanTime: 3600
    requestsPerSecond: 10
    followRedirects: false
  tests:
    owasp:
      - bola
      - bfla
      - injection
      - ssrf
      - massAssignment
      - excessiveDataExposure
```

**Ejecución de Conformance Scan mediante CLI:**

```bash
# Install the 42Crunch CLI
npm install -g @42crunch/cicd-cli

# Run conformance scan
42crunch-cli scan \
  --api-definition ./openapi.yaml \
  --target-url https://api.example.com/v1 \
  --token $CRUNCH_TOKEN \
  --min-score 70 \
  --report-format sarif \
  --output scan-report.sarif
```

### Integración con Tubería CI/CD

**Integración con GitHub Actions:**

```yaml
name: API Security Testing
on:
  push:
    paths:
      - 'api/**'
      - 'openapi/**'
jobs:
  api-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: 42Crunch API Audit
        uses: 42Crunch/api-security-audit-action@v3
        with:
          api-token: ${{ secrets.CRUNCH_API_TOKEN }}
          collection-name: "my-api-collection"
          min-score: 75
          upload-to-code-scanning: true

      - name: 42Crunch Conformance Scan
        if: github.ref == 'refs/heads/main'
        uses: 42Crunch/api-conformance-scan@v1
        with:
          api-token: ${{ secrets.CRUNCH_API_TOKEN }}
          target-url: ${{ secrets.STAGING_API_URL }}
          scan-config: ./42c-conf.yaml
```

**Integración con Jenkins Pipeline:**

```groovy
pipeline {
    agent any
    stages {
        stage('API Security Audit') {
            steps {
                script {
                    def auditResult = sh(
                        script: '''
                            42crunch-cli audit \
                              --api-definition openapi.yaml \
                              --token ${CRUNCH_TOKEN} \
                              --min-score 75 \
                              --report-format json \
                              --output audit-report.json
                        ''',
                        returnStatus: true
                    )
                    if (auditResult != 0) {
                        error("API Security Audit failed - score below threshold")
                    }
                }
            }
        }
        stage('Conformance Scan') {
            when { branch 'main' }
            steps {
                sh '''
                    42crunch-cli scan \
                      --api-definition openapi.yaml \
                      --target-url ${STAGING_URL} \
                      --token ${CRUNCH_TOKEN} \
                      --scan-config 42c-conf.yaml
                '''
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: '*-report.*'
            publishHTML([
                reportDir: '.',
                reportFiles: 'audit-report.html',
                reportName: 'API Security Report'
            ])
        }
    }
}
```

### API Protect (Protección en Tiempo de Ejecución)

API Protect se despliega como un micro-gateway delante de los endpoints de API para hacer cumplir el contrato OpenAPI en tiempo de ejecución:

```yaml
# api-protect-config.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: api-protect-config
data:
  protection-config.json: |
    {
      "apiDefinition": "/config/openapi.yaml",
      "enforcement": {
        "validateRequests": true,
        "validateResponses": true,
        "blockOnFailure": true,
        "logLevel": "warn"
      },
      "rateLimit": {
        "enabled": true,
        "requestsPerMinute": 100,
        "burstSize": 20
      },
      "allowlist": {
        "contentTypes": ["application/json"],
        "methods": ["GET", "POST", "PUT", "DELETE"]
      }
    }
```

## Flujo de Trabajo de Remediación

Cuando 42Crunch identifica problemas, sigue este proceso de remediación:

1. **Triaje**: Revisa los hallazgos ordenados por severidad (Critical, High, Medium, Low)
2. **Análisis**: Comprende el control de seguridad específico que falta en la definición OpenAPI
3. **Corrección**: Aplica los cambios recomendados a la especificación
4. **Validación**: Vuelve a ejecutar la auditoría para confirmar la mejora en el puntaje
5. **Despliegue**: Envía la especificación actualizada a través de la tubería CI/CD

**Hallazgos Comunes de Auditoría y Correcciones:**

| Hallazgo | Severidad | Corrección |
|----------|-----------|------------|
| Sin autenticación definida | Critical | Agregar securitySchemes y requisitos de seguridad |
| Falta validación de entrada | High | Agregar restricciones type, format, pattern y maxLength |
| La URL del servidor usa HTTP | High | Cambiar las URLs del servidor a HTTPS |
| Sin respuestas de error definidas | Medium | Agregar definiciones de respuesta 4xx y 5xx |
| additionalProperties no restringido | Medium | Establecer additionalProperties: false en esquemas de objeto |
| Falta limitación de tasa | Medium | Agregar extensión x-rateLimit o usar API Protect |

## Comprobaciones de Seguridad Clave

42Crunch evalúa las APIs frente a estas áreas críticas de seguridad:

- **Prevención de BOLA**: Valida que estén definidos patrones de autorización a nivel de objeto
- **Prevención de BFLA**: Verifica definiciones de control de acceso a nivel de función
- **Prevención de Inyección**: Asegura que los parámetros de entrada tengan restricciones adecuadas de tipo/formato/patrón
- **Exposición de Datos**: Verifica que los esquemas de respuesta limiten las propiedades devueltas
- **Configuración Incorrecta de Seguridad**: Comprueba esquemas de autenticación, seguridad de transporte y ajustes CORS
- **Asignación Masiva**: Valida que los cuerpos de solicitud usen listas explícitas de propiedades permitidas

## Referencias

- Plataforma de Seguridad de API 42Crunch: https://42crunch.com/api-security-platform/
- Documentación de 42Crunch: https://docs.42crunch.com/
- Integración de 42Crunch con Microsoft Defender for Cloud: https://learn.microsoft.com/en-us/azure/defender-for-cloud/onboarding-guide-42crunch
- OWASP API Security Top 10 2023: https://owasp.org/API-Security/editions/2023/en/0x00-header/
- Plugin de Jenkins para 42Crunch: https://plugins.jenkins.io/42crunch-security-audit/
