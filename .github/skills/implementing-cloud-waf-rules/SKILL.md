---
name: implementing-cloud-waf-rules
description: 'Despliega y ajusta reglas de Web Application Firewall en AWS WAF, Azure
  WAF y Cloudflare, cubriendo conjuntos de reglas administradas, reglas personalizadas
  de lógica de negocio, limitación de tasa (rate limiting), gestión de bots y reducción
  de falsos positivos. Usar al desplegar nuevas aplicaciones detrás de un WAF en la
  nube, cuando los pentests revelen fallos de inyección/XSS, ante tráfico de bots
  o credential stuffing, o cuando el cumplimiento (p. ej., PCI-DSS) exija un WAF.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-waf
- aws-waf
- azure-waf
- cloudflare-waf
- owasp-protection
- rate-limiting
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
- T0816
---

# Implementar Reglas de WAF en la Nube

## Cuándo Usar

- Al desplegar nuevas aplicaciones web o APIs detrás de balanceadores de carga en la nube que requieran protección OWASP
- Cuando las pruebas de penetración de aplicaciones revelen inyección SQL, XSS u otras vulnerabilidades de inyección
- Al experimentar ataques de fuerza bruta, credential stuffing o bots contra endpoints de autenticación
- Cuando los requisitos de cumplimiento exijan un WAF para PCI-DSS o estándares similares
- Al ajustar reglas de WAF para reducir falsos positivos que bloqueen tráfico legítimo de la aplicación

**No usar** para protección DDoS a nivel de red (usar AWS Shield o Azure DDoS Protection), para diseño de autenticación de APIs (ver managing-cloud-identity-with-okta), ni para correcciones de seguridad a nivel de código de la aplicación (el WAF es un control compensatorio, no un reemplazo del código seguro).

## Requisitos Previos

- AWS ALB/CloudFront, Azure Application Gateway o Cloudflare configurado como punto de entrada de la aplicación
- Registros de tráfico de la aplicación para análisis base antes del despliegue del WAF
- Entorno de pruebas para validar las reglas del WAF antes de aplicarlas en producción
- Comprensión de los patrones de solicitud de la aplicación para minimizar falsos positivos

## Flujo de Trabajo

### Paso 1: Desplegar Conjuntos de Reglas Administradas

Habilitar los conjuntos de reglas administradas del proveedor de nube que cubran las vulnerabilidades OWASP Top 10. Comenzar en modo Count (detección) antes de cambiar a modo Block (prevención).

```bash
# AWS WAF: Create Web ACL with AWS Managed Rules
aws wafv2 create-web-acl \
  --name production-waf \
  --scope REGIONAL \
  --default-action '{"Allow": {}}' \
  --visibility-config '{
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "production-waf"
  }' \
  --rules '[
    {
      "Name": "AWSManagedRulesCommonRuleSet",
      "Priority": 1,
      "Statement": {
        "ManagedRuleGroupStatement": {
          "VendorName": "AWS",
          "Name": "AWSManagedRulesCommonRuleSet"
        }
      },
      "OverrideAction": {"Count": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "CommonRuleSet"
      }
    },
    {
      "Name": "AWSManagedRulesSQLiRuleSet",
      "Priority": 2,
      "Statement": {
        "ManagedRuleGroupStatement": {
          "VendorName": "AWS",
          "Name": "AWSManagedRulesSQLiRuleSet"
        }
      },
      "OverrideAction": {"Count": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "SQLiRuleSet"
      }
    },
    {
      "Name": "AWSManagedRulesKnownBadInputsRuleSet",
      "Priority": 3,
      "Statement": {
        "ManagedRuleGroupStatement": {
          "VendorName": "AWS",
          "Name": "AWSManagedRulesKnownBadInputsRuleSet"
        }
      },
      "OverrideAction": {"Count": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "KnownBadInputs"
      }
    }
  ]'
```

### Paso 2: Crear Reglas Personalizadas de Limitación de Tasa

Desplegar reglas basadas en tasa para proteger los endpoints de inicio de sesión contra ataques de fuerza bruta y credential stuffing.

```bash
# Rate limiting rule for login endpoint (100 requests per 5 minutes per IP)
aws wafv2 update-web-acl \
  --name production-waf \
  --scope REGIONAL \
  --id <web-acl-id> \
  --lock-token <lock-token> \
  --default-action '{"Allow": {}}' \
  --rules '[
    {
      "Name": "RateLimitLogin",
      "Priority": 0,
      "Statement": {
        "RateBasedStatement": {
          "Limit": 100,
          "AggregateKeyType": "IP",
          "ScopeDownStatement": {
            "ByteMatchStatement": {
              "FieldToMatch": {"UriPath": {}},
              "PositionalConstraint": "STARTS_WITH",
              "SearchString": "/api/auth/login",
              "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}]
            }
          }
        }
      },
      "Action": {"Block": {"CustomResponse": {"ResponseCode": 429}}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "RateLimitLogin"
      }
    }
  ]'
```

### Paso 3: Configurar Bloqueo Geográfico y Reputación de IP

Bloquear el tráfico de países donde la aplicación no tiene usuarios legítimos y aprovechar listas de reputación de IP para bloquear fuentes maliciosas conocidas.

```bash
# AWS WAF: Geo-blocking rule
# Block countries not in the allowed list
aws wafv2 create-ip-set \
  --name blocked-ips \
  --scope REGIONAL \
  --ip-address-version IPV4 \
  --addresses "198.51.100.0/24" "203.0.113.0/24"

# Add Amazon IP Reputation rule
# AWSManagedRulesAmazonIpReputationList blocks IPs flagged by AWS threat intelligence
```

### Paso 4: Ajustar Reglas para Reducir Falsos Positivos

Analizar los registros del WAF en modo Count para identificar solicitudes legítimas marcadas por error. Crear excepciones de reglas para rutas URI o patrones de solicitud específicos.

```bash
# Enable WAF logging to S3
aws wafv2 put-logging-configuration \
  --logging-configuration '{
    "ResourceArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/production-waf/id",
    "LogDestinationConfigs": ["arn:aws:s3:::waf-logs-bucket"],
    "RedactedFields": [{"SingleHeader": {"Name": "authorization"}}]
  }'

# Query WAF logs with Athena to find false positives
# Find rules triggered most frequently for legitimate traffic
cat << 'EOF' > waf-analysis.sql
SELECT
  terminatingRuleId,
  httpRequest.uri,
  httpRequest.httpMethod,
  COUNT(*) as block_count
FROM waf_logs
WHERE action = 'BLOCK'
  AND timestamp > date_add('day', -7, now())
GROUP BY terminatingRuleId, httpRequest.uri, httpRequest.httpMethod
ORDER BY block_count DESC
LIMIT 20
EOF
```

```bash
# Exclude specific rule from managed rule set that causes false positives
# Example: Exclude SizeRestrictions_BODY for file upload endpoint
aws wafv2 update-web-acl \
  --name production-waf \
  --scope REGIONAL \
  --id <web-acl-id> \
  --lock-token <lock-token> \
  --rules '[{
    "Name": "AWSManagedRulesCommonRuleSet",
    "Priority": 1,
    "Statement": {
      "ManagedRuleGroupStatement": {
        "VendorName": "AWS",
        "Name": "AWSManagedRulesCommonRuleSet",
        "ExcludedRules": [{"Name": "SizeRestrictions_BODY"}]
      }
    },
    "OverrideAction": {"None": {}},
    "VisibilityConfig": {
      "SampledRequestsEnabled": true,
      "CloudWatchMetricsEnabled": true,
      "MetricName": "CommonRuleSet"
    }
  }]'
```

### Paso 5: Cambiar a Modo Block Después de la Validación

Después de 7 a 14 días en modo Count con tasas aceptables de falsos positivos, cambiar las reglas administradas a modo Block para protección activa.

```bash
# Change OverrideAction from Count to None (use rule group's default Block action)
# Update each managed rule group from {"Count": {}} to {"None": {}}
# Monitor CloudWatch metrics for sudden changes in blocked request volume
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Web ACL | Lista de control de acceso web que define el conjunto de reglas evaluadas frente a cada solicitud HTTP hacia un recurso protegido |
| Grupo de Reglas Administradas | Conjunto de reglas preconfiguradas mantenido por el proveedor de nube o terceros que cubre patrones de ataque comunes |
| Regla Basada en Tasa | Regla de WAF que rastrea las tasas de solicitud por dirección IP y bloquea las IPs que superan el umbral en una ventana de tiempo |
| Modo Count | Acción del WAF que registra solicitudes coincidentes sin bloquearlas, usada para validar reglas antes de aplicarlas |
| Prioridad de Regla | Orden numérico que determina qué reglas se evalúan primero; los números más bajos tienen mayor prioridad |
| Respuesta Personalizada | Capacidad del WAF de devolver códigos de estado HTTP y encabezados específicos al bloquear solicitudes |
| Declaración Scope-Down | Condición que limita una regla basada en tasa a rutas URI, métodos o encabezados específicos |
| Falso Positivo | Solicitud legítima bloqueada incorrectamente por una regla de WAF, que requiere ajuste o exclusión de la regla |

## Herramientas y Sistemas

- **AWS WAF**: WAF nativo en la nube integrado con ALB, CloudFront, API Gateway y AppSync
- **Azure WAF**: Firewall de aplicaciones web en Application Gateway o Front Door con conjuntos de reglas OWASP CRS
- **AWS Firewall Manager**: Gestión centralizada de políticas WAF entre múltiples cuentas de AWS en una organización
- **WAF Security Automations**: Solución de AWS que despliega actualizaciones automatizadas de reglas WAF basadas en Lambda a partir del análisis de registros
- **CloudWatch Metrics**: Panel de monitoreo para rastrear tasas de coincidencia de reglas WAF, conteos de bloqueo y solicitudes permitidas

## Escenarios Comunes

### Escenario: Ataque de Credential Stuffing Contra API de Autenticación

**Contexto**: Una aplicación de comercio electrónico experimenta 50,000 intentos de inicio de sesión por hora desde una botnet que usa listas de credenciales robadas. El atacante rota las IPs de origen cada pocos minutos para evadir el bloqueo simple basado en IP.

**Enfoque**:
1. Desplegar reglas basadas en tasa que limiten las solicitudes al endpoint de inicio de sesión a 10 cada 5 minutos por IP
2. Habilitar el grupo de reglas administradas AWS WAF Bot Control para detectar patrones de solicitud automatizados más allá de la rotación de IP
3. Agregar una regla personalizada que requiera tokens CAPTCHA válidos para solicitudes de inicio de sesión que superen 5 fallos
4. Implementar bloqueo por reputación de IP usando AWSManagedRulesAmazonIpReputationList
5. Crear una regla personalizada que coincida con patrones de User-Agent comunes en herramientas de credential stuffing
6. Monitorear métricas de solicitudes bloqueadas y ajustar los umbrales según los patrones de tráfico legítimo

**Errores Comunes**: Establecer límites de tasa demasiado agresivos bloquea a usuarios legítimos detrás de IPs NAT compartidas. Bloquear solo por User-Agent se elude fácilmente rotando las cadenas del agente.

## Formato de Salida

```text
Cloud WAF Configuration Report
================================
Web ACL: production-waf
Scope: Regional (us-east-1)
Protected Resources: ALB (arn:aws:elasticloadbalancing:...)
Report Date: 2025-02-23

RULE CONFIGURATION:
  [P0] RateLimitLogin          - BLOCK (100 req/5min/IP)
  [P1] AWSManagedRulesCommon   - BLOCK (1 exclusion: SizeRestrictions_BODY)
  [P2] AWSManagedRulesSQLi     - BLOCK
  [P3] AWSManagedRulesKnownBad - BLOCK
  [P4] AWSManagedRulesBotControl - COUNT (evaluation phase)
  [P5] GeoBlockRule            - BLOCK (12 countries blocked)

TRAFFIC ANALYSIS (Last 7 Days):
  Total Requests:    2,847,293
  Allowed:           2,791,456 (98.0%)
  Blocked:              51,234 (1.8%)
  Counted:               4,603 (0.2%)

TOP BLOCKED RULES:
  RateLimitLogin:              23,456 blocks (45.8%)
  SQLi Detection:               8,234 blocks (16.1%)
  CommonRuleSet (XSS):          7,891 blocks (15.4%)
  GeoBlockRule:                 6,543 blocks (12.8%)
  KnownBadInputs:              5,110 blocks (10.0%)

FALSE POSITIVE ANALYSIS:
  Reported False Positives: 3
  Confirmed False Positives: 1 (SizeRestrictions_BODY for /api/upload)
  Action Taken: Rule exclusion applied
```
