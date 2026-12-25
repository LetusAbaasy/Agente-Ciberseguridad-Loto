---
name: deteccion-de-inyeccion-sql-mediante-registros-waf
description: Analiza registros de WAF (ModSecurity/AWS WAF/Cloudflare) para detectar campañas de ataques de inyección SQL. Procesa registros de auditoría de ModSecurity y registros de eventos WAF en JSON para identificar patrones SQLi (UNION SELECT, OR 1=1, SLEEP(), BENCHMARK()), rastrear fuentes de ataque, correlacionar intentos de inyección en múltiples etapas y generar informes de incidentes con clasificación OWASP.
domain: ciberseguridad
subdomain: operaciones-de-seguridad
tags:
- analisis-registros-waf
- deteccion-inyeccion-sql
- modsecurity
- aws-waf
- cloudflare-waf
- seguridad-aplicaciones-web
nist_csf:
- DE.CM-01
- RS.MA-01
- GV.OV-01
- DE.AE-02
mitre_attack:
- T1190
- T1505.003
- T1059.007
---


# Detección de Inyección SQL mediante Registros WAF


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar inyección SQL mediante registros de WAF
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de operaciones de seguridad
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

1. Instalar dependencias: `pip install requests`
2. Recopilar registros de WAF (registro de auditoría de ModSecurity, registros JSON de AWS WAF o eventos de firewall de Cloudflare).
3. Ejecutar el agente para analizar:
   - Detectar payloads SQLi mediante 15+ patrones regex
   - Clasificar ataques por tipo de inyección OWASP (clásica, ciega, basada en tiempo, basada en UNION)
   - Identificar atacantes persistentes por agrupamiento de IP
   - Correlacionar campañas de inyección de múltiples solicitudes
   - Calcular la probabilidad de éxito del ataque según los códigos de respuesta

```bash
python scripts/agent.py --log-file /var/log/modsec_audit.log --format modsecurity --output sqli_report.json
```

## Ejemplos

### Detección de SQLi en ModSecurity
```
Rule 942100 triggered: SQL Injection Attack Detected via libinjection
URI: /api/users?id=1' UNION SELECT username,password FROM users--
Source IP: 203.0.113.42 (47 requests in 5 minutes)
Classification: UNION-based SQLi campaign
```
