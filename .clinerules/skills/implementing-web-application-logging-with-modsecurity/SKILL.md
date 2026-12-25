---
name: implementacion-de-registro-de-aplicaciones-web-con-modsecurity
description: Configura el WAF ModSecurity con el conjunto de reglas OWASP Core Rule Set (CRS) para el registro de auditoría de aplicaciones web, ajustando SecRuleEngine, SecAuditEngine y los niveles de paranoia de CRS para reducir falsos positivos, y escribiendo SecRules personalizadas para amenazas específicas de la aplicación. Úsese al desplegar o ajustar un WAF ModSecurity, analizar registros de auditoría para detección de ataques o reducir falsos positivos de CRS.
domain: cybersecurity
subdomain: web-application-security
tags:
- modsecurity
- waf
- crs
- owasp
- seguridad-web
- registro-de-auditoria
- ajuste-de-reglas
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1505.003
- T1083
---

# Implementación de Registro de Aplicaciones Web con ModSecurity

## Descripción general

ModSecurity es un motor WAF de código abierto compatible con Apache, Nginx e IIS. El conjunto de reglas OWASP Core Rule Set (CRS) ofrece reglas genéricas de detección de ataques que cubren inyección SQL, XSS, RCE, LFI y otros ataques del OWASP Top 10. ModSecurity guarda los datos completos de solicitud/respuesta en registros de auditoría para análisis forense y genera alertas que alimentan plataformas SIEM.


## Cuándo utilizarlo

- Al desplegar o configurar el registro de aplicaciones web con ModSecurity en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Servidor web (Apache 2.4+ o Nginx) con el módulo ModSecurity v3
- OWASP CRS v4.x instalado
- Infraestructura de agregación de registros (ELK, Splunk o Wazuh)

## Pasos

1. Instala ModSecurity y configura `SecRuleEngine` en modo `DetectionOnly`
2. Despliega OWASP CRS v4 y define el nivel de paranoia (PL1–PL4)
3. Configura `SecAuditEngine` para registrar únicamente transacciones relevantes
4. Ajusta falsos positivos con `SecRuleRemoveById` y exclusiones de reglas
5. Cambia a modo de bloqueo (`SecRuleEngine On`) tras el período de ajuste
6. Reenvía los registros de auditoría al SIEM para correlación y alertas

## Salida esperada

```
ModSecurity: Warning. Pattern match "(?:union\s+select)" [file "/etc/modsecurity/crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "45"] [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [severity "CRITICAL"]
```
