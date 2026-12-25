---
name: building-devsecops-pipeline-with-gitlab-ci
description: Configura una canalización GitLab CI/CD que integra SAST (Semgrep, SpotBugs, Gosec, Bandit, NodeJsScan), DAST, escaneo de contenedores, escaneo de dependencias y detección de secretos mediante las plantillas de gestión de seguridad de GitLab. Úsala cuando estés construyendo un canal de DevSecOps shift-left en GitLab, añadiendo etapas automatizadas de escaneo de vulnerabilidades a .gitlab-ci.yml, o triaging hallazgos de scanners con la IA de GitLab Duo antes del despliegue.
domain: cybersecurity
subdomain: devsecops
tags:
- gitlab-ci
- devsecops
- sast
- dast
- contenerer-scanning
- dependencia-scanning
- secret-detection
- cicd-security
nist_csf:
- PR.PS-01
- GV.SC-07
- ID.IM-04
- PR.PS-04
mitre_attack:
- T1195.001
- T1195.002
- T1552.001
- T1190
- T1610
---
# Construcción de canalización de DevSecOps con GitLab CI

## Descripción general

GitLab proporciona una plataforma integrada de DevSecOps que incorpora pruebas de seguridad directamente en la pipeline CI/CD. Al aprovechar los escaneadores de seguridad integrados de GitLab—SAST, DAST, escaneo de contenedores, escaneo de dependencias, detección de secretos y cumplimiento de licencias—los equipos pueden desplazar la seguridad hacia la izquierda, detectando vulnerabilidades durante el desarrollo en lugar de post-despliegue. GitLab Duo AI asiste con la detección de falsos positivos para vulnerabilidades SAST, ayudando a los equipos de seguridad a enfocarse en problemas genuinos.

## Cuándo usarlo

- cuando estés desplegando o configurando capacidades de canalización de DevSecOps con GitLab CI en tu entorno
- cuando estés estableciendo controles de seguridad alineados con requisitos de cumplimiento
- cuando estés construyendo o mejorando la arquitectura de seguridad para este dominio
- cuando estés realizando evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Licencia GitLab Ultimate (requerida para el conjunto completo de escaneadores de seguridad)
- GitLab ejecutador configurado (compartido o autoalojado)
- Familiaridad con la configuración de pipelines `.gitlab-ci.yml`
- Docker-in-Docker (DinD) o Kaniko para builds de contenedores
- Aplicación desplegada en un entorno de staging para escaneo DAST

## Etapas principales de escaneo de seguridad

### Pruebas estáticas de aplicación de seguridad (SAST)

SAST analiza el código fuente para vulnerabilidades antes de la compilación. GitLab admite 14+ lenguajes usando analizadores como Semgrep, SpotBugs, Gosec, Bandit y NodeJsScan. La inclusión más simple utiliza las plantillas de gestión de seguridad de GitLab.

### Pruebas dinámicas de aplicación de seguridad (DAST)

DAST prueba aplicaciones ejecutando cargas útiles que simulan ataques contra puntos finales HTTP. Detecta XSS, SQLi, CSRF y otras vulnerabilidades en tiempo de ejecución que el análisis estático no puede encontrar. DAST requiere una aplicación desplegada y accesible mediante URL.

### Escaneo de contenedores

Utiliza Trivy para escanear imágenes Docker por CVEs conocidos en paquetes del sistema operativo y dependencias de la aplicación. Se ejecuta después de la etapa de construcción de Docker para bloquear imágenes antes de que lleguen a un registro.

### Escaneo de dependencias

Inspecciona manifiestos de dependencias (package.json, requisitos.txt, pom.xml, Gemfile.lock) por versiones vulnerables conocidas. Opera en el nivel del código fuente, complementando el escaneo de contenedores.

### Detección de secretos

Escanea commits para credenciales accidentales, claves API, tokens y claves privadas usando coincidencias de patrones y análisis de entropía. Se ejecuta en cada commit para prevenir que los secretos lleguen al repositorio.

## Implementación

### Configuración completa de la pipeline

```yaml
# .gitlab-ci.yml

stages:
  - build
  - test
  - security
  - deploy-staging
  - dast
  - deploy-production

variables:
  DOCKER_IMAGE: $CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA
  SECURE_LOG_LEVEL: "info"

# Include GitLab managed security templates
include:
  - template: Security/SAST.gitlab-ci.yml
  - template: Security/Secret-Detection.gitlab-ci.yml
  - template: Security/Dependency-Scanning.gitlab-ci.yml
  - template: Security/Container-Scanning.gitlab-ci.yml
  - template: DAST.gitlab-ci.yml
  - template: Security/License-Scanning.gitlab-ci.yml

build:
  stage: build
  image: docker:24.0
  services:
    - docker:24.0-dind
  variables:
    DOCKER_TLS_CERTDIR: "/certs"
  script:
    - docker login -u $CI_REGISTRY_USER -p $CI_REGISTRY_PASSWORD $CI_REGISTRY
    - docker build -t $DOCKER_IMAGE .
    - docker push $DOCKER_IMAGE
  rules:
    - if: $CI_COMMIT_BRANCH

unit-tests:
  stage: test
  image: $DOCKER_IMAGE
  script:
    - npm ci
    - npm run test:coverage
  coverage: '/Lines\s*:\s*(\d+\.?\d*)%/'
  artifacts:
    reports:
      junit: junit-report.xml
      coverage_report:
        coverage_format: cobertura
        path: coverage/cobertura-coverage.xml

# Override SAST to run in security stage
sast:
  stage: security
  variables:
    SAST_EXCLUDED_PATHS: "spec,test,tests,tmp,node_modules"
    SEARCH_MAX_DEPTH: 10

# Override container scanning
container_scanning:
  stage: security
  variables:
    CS_IMAGE: $DOCKER_IMAGE
    CS_SEVERITY_THRESHOLD: "HIGH"

# Override dependency scanning
dependency_scanning:
  stage: security

# Override secret detection
secret_detection:
  stage: security

# License compliance scanning
license_scanning:
  stage: security

deploy-staging:
  stage: deploy-staging
  image: bitnami/kubectl:latest
  script:
    - kubectl set image deployment/app app=$DOCKER_IMAGE -n staging
    - kubectl rollout status deployment/app -n staging --timeout=300s
  environment:
    name: staging
    url: https://staging.example.com
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

# DAST runs against deployed staging
dast:
  stage: dast
  variables:
    DAST_WEBSITE: https://staging.example.com
    DAST_FULL_SCAN_ENABLED: "true"
    DAST_BROWSER_SCAN: "true"
  needs:
    - deploy-staging
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

deploy-production:
  stage: deploy-production
  image: bitnami/kubectl:latest
  script:
    - kubectl set image deployment/app app=$DOCKER_IMAGE -n production
    - kubectl rollout status deployment/app -n production --timeout=300s
  environment:
    name: production
    url: https://app.example.com
  when: manual
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

### Políticas de aprobación de seguridad

Configura políticas de ejecución de escaneo para imponer escaneos obligatorios:

1. Navega a Seguridad y Cumplimiento > Políticas
2. Crea una "Política de Ejecución de Escaneo" que exija SAST y detección de secretos en todos los branches
3. Crea una "Política de Aprobación de Requisito de Fusión" que exija aprobación del equipo de seguridad cuando se detecten vulnerabilidades críticas

### Configuración personalizada de reglas SAST

Crea `.gitlab/sast-ruleset.toml` para personalizar el comportamiento del analizador:

```toml
[semgrep]
  [[semgrep.ruleset]]
    dirs = ["src"]

  [[semgrep.passthrough]]
    type = "url"
    target = "/sgrep-rules/custom-rules.yml"
    value = "https://semgrep.dev/p/owasp-top-ten"

  [[semgrep.passthrough]]
    type = "url"
    target = "/sgrep-rules/java-rules.yml"
    value = "https://semgrep.dev/p/java"
```

## Panel de seguridad y gestión de vulnerabilidades

### Informe de vulnerabilidades

GitLab consolida todos los hallazgos de escaneadores en un único informe de vulnerabilidades accesible en Seguridad y Cumplimiento > Informe de Vulnerabilidades. Cada vulnerabilidad incluye:
- Calificación de gravedad (Crítica, Alta, Media, Baja, Info)
- Fuente del escáner (SAST, DAST, contenedor, dependencia, Secreto)
- Ubicación en el código fuente o capa de imagen
- Orientación y sugerencias de corrección de mitigación
- Estado de seguimiento (Detectado, Confirmado, Descartado, Resuelto)

### Widget de seguridad en solicitudes de fusión

Cada solicitud de fusión muestra un widget de escaneo de seguridad que incluye:
- Nuevas vulnerabilidades introducidas por la MR
- Vulnerabilidades resueltas por la MR
- Comparación contra la base del branch objetivo

## Optimización de la pipeline

- **Ejecución paralela**: Escáneres de seguridad se ejecutan concurrentemente en la etapa de seguridad
- **Caché**: Usa el caché CI para descargas de dependencias para acelerar los escaneos
- **Escaneo incremental**: SAST puede escanear solo archivos modificados usando `SAST_INCREMENTAL: "true"`
- **Condiciones de fallo**: Establece `allow_failure: false` en escáneres críticos para imponer puertas de calidad

## Supervisión y métricas

| Métrica | Descripción | Objetivo |
|--------|-------------|--------|
| Cobertura de seguridad de la pipeline | Porcentaje de proyectos con todos los escaneadores habilitados | > 95% |
| MTTR de vulnerabilidades críticas | Tiempo desde la detección hasta la resolución para hallazgos críticos | < 48 horas |
| Tasa de falsos positivos | Porcentaje de hallazgos descartados como falsos positivos | < 15% |
| Tasa de bloqueo de secretos | Porcentaje de commits con secretos bloqueados por reglas de push | > 99% |

## Referencias

- [Documentación de escaneo de seguridad de GitLab](https://docs.gitlab.com/ee/user/application_security/)
- [Analizadores SAST de GitLab](https://docs.gitlab.com/ee/user/application_security/sast/)
- [Configuración de DAST de GitLab](https://docs.gitlab.com/ee/user/application_security/dast/)
- [Políticas de seguridad de GitLab](https://docs.gitlab.com/ee/user/application_security/policies/)
- [Gestión de vulnerabilidades de GitLab](https://docs.gitlab.com/ee/user/application_security/vulnerability_report/)