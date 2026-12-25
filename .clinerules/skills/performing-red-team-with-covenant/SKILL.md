---
name: operaciones-red-team-con-covenant
description: Realiza operaciones de red team utilizando el marco C2 Covenant para simulación autorizada de adversarios, cubriendo la configuración de listeners, despliegue de grunts, ejecución de tareas y seguimiento de movimiento lateral. Úsese al levantar u operar un servidor de comando y control Covenant para un ejercicio autorizado de red team.
domain: cybersecurity
subdomain: red-team
tags:
- red-team
- c2
- covenant
- simulacion-de-adversarios
- pruebas-de-penetracion
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1021
---
# Operaciones de Red Team con Covenant C2

## Descripción General

Covenant es un marco C2 colaborativo en .NET para equipos de red team que proporciona una API REST documentada con Swagger para gestionar listeners, launchers, grunts (agentes) y tareas. Esta habilidad cubre la automatización de operaciones de Covenant mediante su API para ejercicios autorizados de red team: creación de listeners HTTP/HTTPS, generación de launchers binarios y de PowerShell, despliegue de grunts, ejecución de tareas en hosts comprometidos y seguimiento del movimiento lateral.


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren operaciones de red team con Covenant
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Servidor Covenant C2 desplegado (Docker o .NET 6)
- Python 3.9+ con la librería `requests`
- Token de API de Covenant (obtenido mediante `/api/users/login`)
- Autorización por escrito para el ejercicio de red team
- Laboratorio aislado o entorno objetivo autorizado

## Pasos

### Paso 1: Autenticarse ante la API de Covenant
Obtenga un token JWT enviando credenciales al endpoint `/api/users/login`.

### Paso 2: Crear Listener
Configure un listener HTTP o HTTPS con URLs de callback y dirección de enlace.

### Paso 3: Generar Launcher
Cree un launcher binario, PowerShell o MSBuild vinculado al listener para el despliegue del grunt.

### Paso 4: Desplegar y Gestionar Grunts
Monitoree los callbacks de los grunts, ejecute tareas y recopile la salida de los hosts comprometidos.

### Paso 5: Documentar las Operaciones
Genere un informe de operaciones documentando todas las acciones, marcas de tiempo y hallazgos.

## Salida Esperada

Informe JSON con la configuración del listener, grunts activos, tareas ejecutadas y salida de las tareas para la documentación del ejercicio.
