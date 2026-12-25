---
name: implementando-reglas-de-correlacion-siem-para-apt
description: Escribe reglas de correlación multievento en formato Splunk SPL y Sigma que
  detectan movimiento lateral de APT encadenando eventos de autenticación de Windows (4624, 4648),
  ejecución de procesos (4688, Sysmon Evento 1) y conexiones de red (Sysmon Evento 3)
  entre hosts dentro de ventanas de tiempo deslizantes. Úsalo al crear búsquedas de correlación SIEM
  para evidenciar secuencias de ataque de múltiples etapas que las detecciones de un solo evento pasan por alto,
  como pass-the-hash o cadenas de movimiento lateral.
domain: cybersecurity
subdomain: security-operations
tags:
- siem
- correlation-rules
- apt-detection
- lateral-movement
- windows-event-logs
- security-operations
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1021
- T1550
---



# Implementación de reglas de correlación SIEM para APT


## Cuándo utilizarlo

- Al desplegar o configurar reglas de correlación SIEM para APT en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

1. Instala las dependencias: `pip install requests pyyaml sigma-cli`
2. Conéctate a la API REST de Splunk y define búsquedas de correlación que encadenen múltiples tipos de eventos entre hosts.
3. Crea reglas Sigma en YAML que expresen lógica de detección de varios pasos para patrones de movimiento lateral:
   - Inicio de sesión RDP (`4624 LogonType=10`) seguido de instalación de servicio (`7045`) en el mismo destino dentro de 15 minutos
   - Pass-the-Hash: inicio de sesión NTLM (`4624 LogonType=3`) seguido de creación de procesos (`4688`) de herramientas administrativas
   - Estilo PsExec: creación de canalización con nombre (Sysmon 17/18) correlacionada con creación remota de servicios (`7045`)
4. Convierte las reglas Sigma a Splunk SPL mediante `sigma-cli convert`.
5. Despliega las búsquedas de correlación en Splunk ES mediante la API REST.
6. Ejecuta el agente para generar e instalar las reglas de correlación y luego audita las reglas existentes en busca de brechas de cobertura.

```bash
python scripts/agent.py --splunk-url https://localhost:8089 --username admin --password changeme --output correlation_report.json
```

## Ejemplos

### Detectar cadena de movimiento lateral por RDP
```
index=wineventlog (EventCode=4624 Logon_Type=10) OR (EventCode=7045)
| transaction Computer maxspan=15m startswith=(EventCode=4624) endswith=(EventCode=7045)
| where eventcount >= 2
| table _time Computer Account_Name ServiceName
```

### Regla Sigma para movimiento lateral con PsExec
```yaml
title: PsExec Lateral Movement Detection
logsource:
  product: windows
  service: sysmon
detection:
  pipe_created:
    EventID: 17
    PipeName|startswith: '\PSEXESVC'
  service_installed:
    EventID: 7045
    ServiceFileName|contains: 'PSEXESVC'
  timeframe: 5m
  condition: pipe_created | near service_installed
level: high
```