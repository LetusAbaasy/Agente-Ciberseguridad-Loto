---
name: hunting-for-unusual-service-installations
description: Detecta instalaciones sospechosas de servicios de Windows (MITRE ATT&CK T1543.003) analizando el Event ID 7045 del registro de eventos System, examinando las rutas de binarios de servicios y marcando indicadores de mecanismos de persistencia mediante telemetría de Sysmon/EDR. Úsese al buscar persistencia mediante nuevos servicios tras un presunto compromiso, cuando se active el Event ID 7045 para un servicio desconocido o durante la respuesta a incidentes para enumerar la persistencia basada en servicios en hosts Windows.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- T1543.003
- service-installation
- persistence
- Event-7045
- Sysmon
- Windows-services
d3fend_techniques:
- Platform Hardening
- System Configuration Permissions
- Restore Object
- Restore Database
- Asset Inventory
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1547
---

# Caza de Instalaciones Inusuales de Servicios

## Descripción General

Los atacantes instalan con frecuencia servicios maliciosos de Windows para persistencia y escalación de privilegios (MITRE ATT&CK T1543.003 — Create or Modify System Process: Windows Service). El Event ID 7045 en el registro de eventos System registra cada nueva instalación de servicio. Esta habilidad analiza archivos de registro `.evtx` para extraer eventos de instalación de servicios, marcar rutas de binarios sospechosas (directorios temporales, PowerShell, `cmd.exe`, comandos codificados) y correlacionar con patrones de ataque conocidos.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran buscar instalaciones inusuales de servicios
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Python 3.9+ con `python-evtx`, `lxml`
- Archivos del registro de eventos System de Windows (`.evtx`)
- Acceso al registro de eventos System en vivo (opcional, para monitoreo en tiempo real)
- Registros de Sysmon para seguimiento mejorado de procesos (opcional)

## Pasos

1. Analizar `System.evtx` en busca del Event ID 7045 (nuevo servicio instalado)
2. Extraer nombre del servicio, ruta del binario, tipo de servicio y cuenta
3. Marcar servicios con rutas de binarios sospechosas (directorios temporales, comandos codificados)
4. Detectar patrones de creación de servicios basados en PowerShell
5. Identificar servicios ejecutándose como `LocalSystem` con rutas inusuales
6. Contrastar con líneas base conocidas de servicios legítimos
7. Generar informe de caza de amenazas con mapeo a MITRE ATT&CK T1543.003

## Salida Esperada

- Informe JSON que enumere todas las instalaciones de nuevos servicios con puntuaciones de riesgo, indicadores sospechosos y recomendaciones de remediación
- Línea de tiempo de eventos de instalación de servicios con análisis de rutas de binarios
