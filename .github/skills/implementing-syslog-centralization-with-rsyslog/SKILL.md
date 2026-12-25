---
name: implementacion-de-centralizacion-de-syslog-con-rsyslog
description: Configura rsyslog para la recopilación centralizada de registros con cifrado TLS, plantillas personalizadas y rotación de logs, generando archivos de configuración de servidor y cliente con controladores de flujo GnuTLS, autenticación por certificados X.509, segregación de registros por host y colas confiables. Úsese al construir un pipeline centralizado y cifrado de syslog, endurecer configuraciones cliente/servidor de rsyslog para alta disponibilidad o diagnosticar el reenvío syslog sobre TLS.
domain: cybersecurity
subdomain: security-operations
tags:
- syslog
- rsyslog
- centralizacion-de-registros
- cifrado-tls
- gestion-de-registros
- operaciones-de-seguridad
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1078
- T1190
- T1059
- T1573
- T1486
---



# Implementación de Centralización de Syslog con Rsyslog


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de centralización de syslog con rsyslog en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

1. Instala las dependencias: `pip install jinja2 paramiko`
2. Genera certificados TLS para el servidor y los clientes rsyslog mediante OpenSSL.
3. Ejecuta el agente para generar las configuraciones de servidor y cliente rsyslog:
   - Servidor: listener TLS en el puerto 6514, salida de directorios por host, plantillas en formato JSON
   - Cliente: reenvío TLS con colas asistidas en disco para mayor confiabilidad
4. Despliega las configuraciones a los servidores por SSH (`paramiko`).
5. Valida la conectividad TLS y la entrega de registros.

```bash
python scripts/agent.py --server-ip 10.0.0.1 --clients 10.0.0.10,10.0.0.11 --ca-cert ca.pem --output syslog_report.json
```

## Ejemplos

### Configuración del Servidor (TLS)
```
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1"
       StreamDriver.Authmode="x509/name")
input(type="imtcp" port="6514")
template(name="PerHostLog" type="string" string="/var/log/remote/%HOSTNAME%/%PROGRAMNAME%.log")
*.* ?PerHostLog
```

### Configuración del Cliente (Reenvío Confiable)
```
action(type="omfwd" target="10.0.0.1" port="6514" protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1"
       StreamDriverAuthMode="x509/name"
       queue.type="LinkedList" queue.filename="fwdRule1"
       queue.maxdiskspace="1g" queue.saveonshutdown="on"
       action.resumeRetryCount="-1")
```
