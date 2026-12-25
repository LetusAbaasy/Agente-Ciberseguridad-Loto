---
name: deteccion-de-ataques-en-cadena-de-suministro-en-ci-cd
description: 'Escanea flujos de trabajo de GitHub Actions y configuraciones de pipelines CI/CD en busca de vectores de ataque a la cadena de suministro incluyendo acciones no fijadas, inyección de scripts mediante expresiones, confusión de dependencias y exposición de secretos. Utiliza PyGithub y análisis YAML para auditoría automatizada. Úsalo al endurecer pipelines CI/CD o investigar sistemas de compilación comprometidos.

  '
domain: ciberseguridad
subdomain: operaciones-de-seguridad
tags:
- seguridad-cadena-de-suministro
- seguridad-ci-cd
- github-actions
- seguridad-de-pipelines
- fijacion-de-dependencias
- devsecops
atlas_techniques:
- AML.T0010
nist_ai_rmf:
- GOVERN-5.2
- MAP-1.6
- MANAGE-2.2
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1195.002
- T1195.001
- T1199
- T1554
---

# Detección de Ataques en la Cadena de Suministro en CI/CD


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar ataques a la cadena de suministro en CI/CD
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Escanea archivos de flujo de trabajo CI/CD en busca de riesgos de cadena de suministro analizando el YAML de GitHub Actions, verificando dependencias no fijadas, vectores de inyección de scripts y exposición de secretos.

```python
import yaml
from pathlib import Path

for wf in Path(".github/workflows").glob("*.yml"):
    with open(wf) as f:
        workflow = yaml.safe_load(f)
    for job_name, job in workflow.get("jobs", {}).items():
        for step in job.get("steps", []):
            uses = step.get("uses", "")
            if uses and "@" in uses and not uses.split("@")[1].startswith("sha"):
                print(f"Unpinned action: {uses} in {wf.name}")
```

Riesgos clave en la cadena de suministro:
1. Acciones de GitHub no fijadas (usar `@main` en lugar de SHA)
2. Inyección de scripts mediante expresiones `${{ github.event }}`
3. Permisos excesivamente permisivos de `GITHUB_TOKEN`
4. Acciones de terceros con acceso de escritura al repositorio
5. Confusión de dependencias por colisión de nombres de paquetes públicos/privados

## Ejemplos

```python
# Check for script injection in run steps
for step in job.get("steps", []):
    run_cmd = step.get("run", "")
    if "${{" in run_cmd and "github.event" in run_cmd:
        print(f"Script injection risk: {run_cmd[:80]}")
```
