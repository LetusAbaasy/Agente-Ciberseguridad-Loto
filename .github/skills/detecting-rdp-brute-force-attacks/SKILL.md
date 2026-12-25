---
name: deteccion-de-ataques-de-fuerza-bruta-rdp
description: Detecta ataques de fuerza bruta RDP analizando los registros de eventos
  de seguridad de Windows (archivos EVTX, mediante python-evtx) en busca de patrones
  de inicio de sesión fallidos (Event ID 4625, Logon Type 10/3), correlacionándolos
  con inicios de sesión exitosos (Event ID 4624) y analizando fallos de NLA y la frecuencia
  de direcciones IP de origen. Úsalo al investigar endpoints RDP expuestos, crear reglas
  de detección SIEM para adivinación de credenciales o confirmar si una cuenta comprometida
  siguió un patrón de fuerza bruta.
domain: ciberseguridad
subdomain: deteccion-de-amenazas
tags:
- deteccion-de-amenazas
- rdp
- fuerza-bruta
- registros-de-eventos-de-windows
- blue-team
- siem
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-06
- ID.RA-05
mitre_attack:
- T1021.001
- T1110.001
- T1110.003
- T1078
---
# Detección de ataques de fuerza bruta RDP

## Descripción general

Los ataques de fuerza bruta RDP apuntan a los servicios de Protocolo de escritorio remoto de Windows intentando adivinar credenciales rápidamente contra endpoints RDP expuestos. La detección se basa en analizar los registros de eventos de seguridad de Windows en busca del Event ID 4625 (inicio de sesión fallido con Logon Type 10 o 3) y correlacionarlo con el Event ID 4624 (inicio de sesión exitoso) para identificar cuentas comprometidas. Esta habilidad cubre el análisis de archivos EVTX con python-evtx, la identificación de patrones de ataque mediante el análisis de frecuencia de IP de origen, la detección de intentos de evasión de NLA y la generación de informes de detección accionables.

## Cuándo usar

- Al investigar incidentes de seguridad que requieran detectar ataques de fuerza bruta RDP
- Al crear reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos

- Python 3.9+ con las bibliotecas `python-evtx`, `lxml`
- Archivos de registro EVTX de seguridad de Windows (exportados desde el Visor de eventos o recopilados mediante WEF)
- Comprensión de los Event ID de autenticación de Windows (4624, 4625, 4776)
- Familiaridad con los tipos de inicio de sesión RDP (Type 3 para NLA, Type 10 para RemoteInteractive)

## Pasos

### Paso 1: Exportar los registros de eventos de seguridad
Exportar los registros de seguridad de Windows al formato EVTX usando el Visor de eventos o wevtutil:
```
wevtutil epl Security C:\logs\security.evtx
```

### Paso 2: Analizar eventos de inicio de sesión fallidos
Utilizar python-evtx para analizar las entradas del Event ID 4625, extrayendo la IP de origen, el nombre de usuario objetivo, el motivo del fallo (Sub Status) y los campos de Logon Type.

### Paso 3: Analizar patrones de ataque
Identificar patrones de fuerza bruta mediante:
- Conteo de inicios de sesión fallidos por IP de origen dentro de ventanas de tiempo
- Detección de ataques de rociado de nombres de usuario (muchos nombres de usuario desde una misma IP)
- Correlación de fallos 4625 con éxitos 4624 posteriores desde la misma IP

### Paso 4: Generar informe de detección
Producir un informe JSON con las principales IP atacantes, las cuentas objetivo, el análisis basado en el tiempo y los indicadores de compromiso.

## Salida esperada

Informe JSON que contenga:
- Total de eventos de inicio de sesión fallidos e IP de origen únicas
- Principales IP atacantes clasificadas por cantidad de fallos
- Nombres de usuario objetivo y códigos de subestado de fallo
- Inicios de sesión exitosos posteriores a intentos de fuerza bruta (posibles compromisos)
- Análisis de serie temporal de la intensidad del ataque