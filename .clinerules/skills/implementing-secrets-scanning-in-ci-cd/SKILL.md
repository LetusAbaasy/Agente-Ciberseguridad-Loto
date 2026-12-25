---
name: implementando-escaneo-de-secretos-en-ci-cd
description: Integra gitleaks y trufflehog en pipelines CI/CD para detectar secretos filtrados
  antes del despliegue
domain: cybersecurity
subdomain: devsecops
tags:
- secrets-scanning
- gitleaks
- trufflehog
- ci-cd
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



# Implementación de escaneo de secretos en CI/CD

## Descripción general

Esta habilidad cubre la implementación del escaneo automatizado de secretos en pipelines CI/CD mediante `gitleaks` y `trufflehog`. Permite a los equipos de seguridad detectar claves de API, tokens, contraseñas y otras credenciales que hayan sido confirmadas accidentalmente en repositorios de código fuente, proporcionando una compuerta de CI que bloquea despliegues con hallazgos de alta severidad.

Gitleaks escanea repositorios Git y directorios en busca de secretos codificados mediante expresiones regulares y análisis de entropía. TruffleHog realiza escaneos del sistema de archivos y del historial de Git con verificación opcional de secretos frente a servicios en vivo. En conjunto ofrecen una cobertura integral para la detección de secretos.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de escaneo de secretos en CI/CD en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Python 3.9 o posterior
- `gitleaks` v8.x instalado y disponible en el `PATH`
- `trufflehog` v3.x instalado y disponible en el `PATH`
- Un repositorio Git o directorio para escanear
- Acceso a una plataforma CI/CD (GitHub Actions, GitLab CI o Jenkins)

## Pasos

1. **Instalar herramientas de escaneo**: Instala `gitleaks` mediante gestor de paquetes o descarga binaria. Instala `trufflehog` con `brew install trufflehog` o descárgalo desde los lanzamientos en GitHub.

2. **Configurar gitleaks**: Crea un archivo de configuración `.gitleaks.toml` en la raíz del repositorio para definir reglas personalizadas, listas de permitidos y exclusiones de rutas. Usa la opción `--config` para apuntar a configuraciones personalizadas.

3. **Ejecutar escaneo de directorio con gitleaks**: Ejecuta `gitleaks dir --source . --report-format json --report-path gitleaks-report.json` para escanear el directorio de trabajo y generar un informe JSON.

4. **Ejecutar escaneo de sistema de archivos con trufflehog**: Ejecuta `trufflehog filesystem /path/to/repo --json > trufflehog-report.json` para escanear archivos y guardar los hallazgos JSON en un archivo de informe.

5. **Analizar y filtrar hallazgos**: Usa el script del agente para analizar ambos informes JSON, filtrar los hallazgos por severidad (`critical`, `high`, `medium`, `low`) y determinar si el pipeline de CI debe aprobar o fallar.

6. **Integrar en el pipeline de CI**: Añade el paso de escaneo a tu flujo de GitHub Actions, configuración de GitLab CI o pipeline de Jenkins como compuerta previa al despliegue. Usa `--exit-code` en gitleaks para controlar el comportamiento del pipeline.

7. **Configurar hooks pre-commit**: Configura `gitleaks` como hook de pre-commit mediante `gitleaks protect --staged` para interceptar secretos antes de que sean confirmados.

8. **Revisar y clasificar hallazgos**: Examina la salida JSON en busca de falsos positivos, agrega entradas legítimas en `.gitleaksignore` y rota de inmediato cualquier credencial filtrada confirmada.

## Salida esperada

El script del agente genera un informe JSON que contiene:
- Recuento total de hallazgos de cada escáner
- Hallazgos agrupados por nivel de severidad
- Detalles individuales de cada hallazgo incluyendo ruta del archivo, número de línea, ID de regla y secreto redactado
- Un veredicto de compuerta CI (`pass`/`fail`) basado en el umbral de severidad configurado
- Metadatos de ejecución incluyendo duración del escaneo y versiones de herramientas

```json
{
  "scan_summary": {
    "tool": "both",
    "total_findings": 3,
    "critical": 1,
    "high": 1,
    "medium": 1,
    "low": 0,
    "ci_gate": "FAIL",
    "fail_reason": "Found 1 critical and 1 high severity findings"
  },
  "findings": [...]
}
```