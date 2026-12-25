---
name: implementando-autoproteccion-de-aplicaciones-en-tiempo-de-ejecucion
description: Despliega agentes de autoprotección de aplicaciones en tiempo de ejecución (RASP) para detectar y
  bloquear ataques desde dentro del entorno de ejecución de la aplicación, cubriendo la integración con OpenRASP,
  detección de patrones de ataque y configuración de políticas de seguridad para aplicaciones web en Java y Python.
domain: cybersecurity
subdomain: application-security
tags:
- rasp
- application-security
- openrasp
- runtime-protection
- sqli
- xss
- rce
- devsecops
nist_ai_rmf:
- GOVERN-1.1
- MEASURE-2.7
- MANAGE-3.1
nist_csf:
- PR.PS-01
- PR.PS-04
- ID.RA-01
- PR.DS-10
mitre_attack:
- T1078
- T1190
- T1059
- T1059.007
---


# Implementación de autoprotección de aplicaciones en tiempo de ejecución (RASP)

## Descripción general

La autoprotección de aplicaciones en tiempo de ejecución (RASP) instrumenta el código de la aplicación durante su ejecución para detectar y bloquear ataques examinando el contexto real de ejecución, en lugar de depender únicamente de patrones de tráfico de red. A diferencia de los WAF que inspeccionan solicitudes HTTP externamente, los agentes RASP interceptan operaciones peligrosas (consultas SQL, operaciones de archivos, ejecución de comandos y deserialización) a nivel de función dentro de la aplicación, logrando tasas de falsos positivos cercanas a cero. Esta habilidad cubre el despliegue de OpenRASP para aplicaciones Java, la configuración de políticas de detección para ataques OWASP Top 10, el ajuste de umbrales de alerta y la integración de la telemetría RASP con plataformas SIEM.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de autoprotección de aplicaciones en tiempo de ejecución en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Servidor de aplicaciones Java 8+ (Tomcat, Spring Boot o JBoss) o aplicación Python Flask/Django
- Paquete de agente OpenRASP (`rasp-java` o equivalente)
- Consola de gestión de OpenRASP para administración centralizada de políticas
- Endpoint de integración SIEM (Splunk HEC, Elasticsearch o syslog)
- Entorno de pruebas (staging) de la aplicación para validar RASP antes de producción

## Pasos

### Paso 1: Desplegar el agente RASP

Instala el agente RASP en el entorno de ejecución del servidor de aplicaciones mediante acoplamiento de agente JVM para Java o hooks de middleware para Python.

### Paso 2: Configurar políticas de detección

Define reglas de detección para inyección SQL, inyección de comandos, SSRF, path traversal, XXE y ataques de deserialización con acciones de bloqueo o monitoreo.

### Paso 3: Ajustar y establecer línea base

Ejecuta el agente en modo de monitoreo durante operaciones normales para establecer el comportamiento base y ajustar políticas para reducir falsos positivos antes de cambiar al modo de bloqueo.

### Paso 4: Integrar con SIEM

Envía las alertas de RASP al SIEM para correlacionarlas con eventos de WAF, IDS y autenticación y construir líneas de tiempo de ataque integrales.

## Salida esperada

Informe JSON con los resultados de auditoría de políticas RASP, intentos de ataque detectados con trazas de pila, resumen de solicitudes bloqueadas y evaluación de cobertura frente a OWASP Top 10.