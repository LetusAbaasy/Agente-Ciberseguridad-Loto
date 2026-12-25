---
name: analizando-mecanismos-de-persistencia-en-linux
description: Escanear sistemas Linux para mecanismos de persistencia incluyendo entradas crontab, unidades systemd, inyección LD_PRELOAD, modificaciones de perfiles shell (.bashrc, .profile), y backdoors en SSH authorized_keys, luego correlacionar hallazgos con registros auditd en una cronología de instalación. Utilizar durante respuesta a incidentes o caza de amenazas para detectar o confirmar cómo un adversario mantuvo acceso a un host Linux comprometido.
domain: cybersecurity
subdomain: threat-hunting
tags:
- linux-persistence
- crontab
- systemd
- ld-preload
- auditd
- threat-hunting
- incident-response
mitre_attack:
- T1053.003
- T1543.002
- T1574.006
- T1546.004
- T1098.004
d3fend_techniques:
- Executable Denylisting
- ejecución Isolation
- archivo Metadata Consistency validación
- proceso Termination
- Content Format Conversion
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
---
# Análisis de mecanismos de persistencia en Linux

## Descripción general

Los adversarios establecen persistencia en sistemas Linux mediante trabajos crontab, unidades systemd (servicio/timer), inyección de bibliotecas LD_PRELOAD, modificaciones de perfiles shell (.bashrc, .profile), backdoors en SSH authorized_keys y manipulación de scripts init. Esta habilidad escanea todos los vectores conocidos de persistencia, verifica timestamps y integridad de archivos, y correlaciona hallazgos con registros auditd para construir una cronología de la instalación de persistencia.

## Cuándo usarlo

- Cuando se investigan incidentes de seguridad que requieren análisis de mecanismos de persistencia en Linux
- Cuando se crean reglas de detección o consultas de caza de amenazas para este dominio
- Cuando analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Acceso root o sudo en el sistema Linux objetivo (o imagen forense)
- auditd configurado con reglas de vigilancia de archivos en rutas de persistencia
- Python 3.8+ con biblioteca estándar (os, subprocess, json)
- opcional: agente OSSEC/Wazuh para alertas de supervisión de integridad de archivos

## Pasos

1. **Escanear entradas crontab** — enumerar todos los crontabs de usuarios, /etc/cron.d/, /etc/cron.daily/ y trabajos anacron para comandos sospechosos
2. **Auditar unidades systemd** — verificar /etc/systemd/system/ y ~/.config/systemd/user/ para servicios y temporizadores no gestionados por paquetes
3. **Detectar inyección LD_PRELOAD** — revisar /etc/ld.so.preload y la variable de entorno LD_PRELOAD para bibliotecas compartidas inyectadas
4. **Inspeccionar perfiles shell** — escanear .bashrc, .bash_profile, .profile, /etc/profile.d/ para comandos inyectados o shells inversas
5. **Verificar SSH authorized_keys** — auditar todos los archivos authorized_keys en busca de claves públicas no autorizadas con restricciones de comando
6. **Correlacionar registros auditd** — buscar eventos de modificación de archivos en rutas de persistencia en registros auditd para construir una cronología de instalación
7. **Generar informe de persistencia** — producir un informe puntuado por riesgo de todos los mecanismos de persistencia detectados

## Salida esperada

- Informe JSON con todos los mecanismos de persistencia encontrados y puntajes de riesgo
- Cronología de instalación de persistencia basada en correlación auditd
- Mapeo de técnicas MITRE ATT&CK (T1053, T1543, T1574, T1546)
- Comandos de remediación para cada mecanismo de persistencia detectado