---
name: performing-container-security-scanning-with-trivy
description: >-
  Ejecuta Trivy en todos los tipos de objetivos compatibles: imágenes de contenedor, sistemas de archivos,
  repositorios Git y clústeres de Kubernetes, para detectar vulnerabilidades del sistema operativo y de dependencias,
  errores de configuración de IaC, secretos expuestos y licencias, y genera SBOM en formato CycloneDX o SPDX. Utilícelo
  al integrar Trivy en CI/CD, implementar el operador de Trivy para Kubernetes, analizar objetivos que no sean imágenes
  o clasificar resultados a escala. Palabras clave: Trivy, trivy k8s, operator, SBOM, CycloneDX, SPDX, misconfig,
  secret scanning. No lo utilice para analizar una sola imagen de Docker; use scanning-docker-images-with-trivy.
domain: cybersecurity
subdomain: container-security
tags:
- trivy
- container-security
- vulnerability-scanning
- sbom
- docker
- kubernetes
- devsecops
- supply-chain
nist_csf:
- PR.PS-01
- PR.IR-01
- ID.AM-08
- DE.CM-01
mitre_attack:
- T1610
- T1611
- T1609
- T1525
- T1195
---

# Análisis de seguridad de contenedores con Trivy

## Descripción general

Trivy es un escáner de seguridad de código abierto de Aqua Security que detecta vulnerabilidades en paquetes del sistema operativo y dependencias específicas de lenguajes, errores de configuración de infraestructura como código, secretos expuestos y problemas de licencias de software en imágenes de contenedor, sistemas de archivos, repositorios Git y clústeres de Kubernetes. Trivy genera inventarios de materiales de software (SBOM) en formatos CycloneDX y SPDX para aportar transparencia a la cadena de suministro. Esta habilidad abarca el análisis integral de imágenes de contenedor, la integración en canalizaciones CI/CD, la implementación del operador de Kubernetes y la clasificación de resultados de análisis para operaciones de seguridad.


## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que impliquen analizar la seguridad de contenedores con Trivy
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar actividades programadas de pruebas o auditoría de seguridad
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Trivy v0.50+ instalado (binario, Docker o Homebrew)
- Acceso al demonio de Docker para analizar imágenes localmente
- Credenciales del registro de contenedores para analizar imágenes remotas
- Plataforma CI/CD (GitHub Actions, GitLab CI, Jenkins) para la integración en canalizaciones
- Clúster de Kubernetes para implementar Trivy Operator (opcional)

## Pasos

### Paso 1: Analizar imágenes de contenedor

Ejecute análisis de vulnerabilidades y secretos en imágenes de contenedor procedentes de compilaciones locales o registros remotos. Configure los umbrales de gravedad e ignore las vulnerabilidades sin corrección disponible.

### Paso 2: Generar SBOM

Produzca documentos SBOM CycloneDX o SPDX a partir de las imágenes analizadas para cumplir los requisitos de la cadena de suministro y realizar el seguimiento de vulnerabilidades durante todo el ciclo de vida del software.

### Paso 3: Analizar IaC y manifiestos de Kubernetes

Detecte errores de configuración en Dockerfiles, YAML de Kubernetes, Terraform y charts de Helm mediante comprobaciones de políticas integradas alineadas con los benchmarks de CIS.

### Paso 4: Integrar en CI/CD

Añada el análisis de Trivy como una barrera de la canalización que bloquee las compilaciones con vulnerabilidades críticas o altas, genere informes SARIF para GitHub Advanced Security y produzca XML de JUnit para paneles de pruebas.

## Salida esperada

Informe JSON o tabular que enumere CVE con gravedad, puntuaciones CVSS, versiones corregidas, paquetes afectados, hallazgos de errores de configuración y secretos expuestos con sus ubicaciones de archivo.
