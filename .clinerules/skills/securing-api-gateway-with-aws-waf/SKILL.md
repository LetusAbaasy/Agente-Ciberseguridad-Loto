---
name: aseguramiento-de-api-gateway-con-aws-waf
description: 'Asegura endpoints de AWS API Gateway con AWS WAF configurando grupos de reglas
  administradas para protección OWASP Top 10, reglas personalizadas de limitación de tasa, control de bots,
  filtrado por reputación de IP y monitoreo de métricas WAF. Úsese al desplegar endpoints de API Gateway
  que requieran protección contra ataques web comunes o al implementar
  limitación de tasa y estrangulamiento para prevenir abuso de API y DDoS.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- seguridad-en-la-nube
- aws
- waf
- api-gateway
- limitacion-de-tasa
- proteccion-contra-bots
- owasp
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

# Aseguramiento de API Gateway con AWS WAF

## Cuándo Usar

- Al desplegar endpoints de API Gateway que requieren protección contra ataques web comunes
- Al implementar limitación de tasa y estrangulamiento para prevenir abuso de API y ataques DDoS
- Al construir detección y mitigación de bots para endpoints de API expuestos a internet
- Cuando el cumplimiento exige protección WAF para todos los endpoints de API públicos
- Al personalizar controles de acceso según reputación de IP, geolocalización o patrones de solicitud

**No usar** para protección DDoS a nivel de red (use AWS Shield), para vulnerabilidades de lógica de aplicación (use herramientas SAST/DAST) ni para seguridad interna de API entre microservicios (use autenticación y autorización de service mesh).

## Requisitos Previos

- AWS API Gateway (REST o HTTP API) desplegado con endpoints públicos
- Permisos de IAM para operaciones `wafv2:*` y `apigateway:*`
- CloudWatch y S3 o Kinesis Firehose configurados para registro de WAF
- Comprensión de los patrones de tráfico esperados de la API para la configuración de limitación de tasa
- Listas de reputación de IP o fuentes de inteligencia de amenazas para bloqueo personalizado de IP

## Flujo de Trabajo

### Paso 1: Crear una Web ACL de WAF con Grupos de Reglas Administradas

Cree una Web ACL con AWS Managed Rules para protección base contra ataques OWASP Top 10.

```bash
# Create a WAF Web ACL with managed rule groups
aws wafv2 create-web-acl \
  --name api-gateway-waf \
  --scope REGIONAL \
  --default-action '{"Allow":{}}' \
  --visibility-config '{
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "api-gateway-waf"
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
      "OverrideAction": {"None": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "CommonRuleSet"
      }
    },
    {
      "Name": "AWSManagedRulesKnownBadInputsRuleSet",
      "Priority": 2,
      "Statement": {
        "ManagedRuleGroupStatement": {
          "VendorName": "AWS",
          "Name": "AWSManagedRulesKnownBadInputsRuleSet"
        }
      },
      "OverrideAction": {"None": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "KnownBadInputs"
      }
    },
    {
      "Name": "AWSManagedRulesSQLiRuleSet",
      "Priority": 3,
      "Statement": {
        "ManagedRuleGroupStatement": {
          "VendorName": "AWS",
          "Name": "AWSManagedRulesSQLiRuleSet"
        }
      },
      "OverrideAction": {"None": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "SQLiRuleSet"
      }
    },
    {
      "Name": "AWSManagedRulesAmazonIpReputationList",
      "Priority": 4,
      "Statement": {
        "ManagedRuleGroupStatement": {
          "VendorName": "AWS",
          "Name": "AWSManagedRulesAmazonIpReputationList"
        }
      },
      "OverrideAction": {"None": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "IPReputationList"
      }
    }
  ]'
```

### Paso 2: Agregar Reglas de Limitación de Tasa

Configure reglas basadas en tasa para estrangular solicitudes excesivas de API por dirección IP.

```bash
# Get the Web ACL ARN and lock token
WEB_ACL_ARN=$(aws wafv2 list-web-acls --scope REGIONAL \
  --query "WebACLs[?Name=='api-gateway-waf'].ARN" --output text)

# Update Web ACL to add rate limiting rule
aws wafv2 update-web-acl \
  --name api-gateway-waf \
  --scope REGIONAL \
  --id $(aws wafv2 list-web-acls --scope REGIONAL --query "WebACLs[?Name=='api-gateway-waf'].Id" --output text) \
  --lock-token $(aws wafv2 get-web-acl --name api-gateway-waf --scope REGIONAL --id WEB_ACL_ID --query 'LockToken' --output text) \
  --default-action '{"Allow":{}}' \
  --visibility-config '{
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "api-gateway-waf"
  }' \
  --rules '[
    {
      "Name": "RateLimitPerIP",
      "Priority": 0,
      "Statement": {
        "RateBasedStatement": {
          "Limit": 2000,
          "AggregateKeyType": "IP"
        }
      },
      "Action": {"Block": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "RateLimitPerIP"
      }
    },
    {
      "Name": "RateLimitLoginEndpoint",
      "Priority": 5,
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
      "Action": {"Block": {}},
      "VisibilityConfig": {
        "SampledRequestsEnabled": true,
        "CloudWatchMetricsEnabled": true,
        "MetricName": "RateLimitLogin"
      }
    }
  ]'
```

### Paso 3: Implementar Control de Bots

Agregue AWS WAF Bot Control para detectar y gestionar tráfico automatizado.

```bash
# Add Bot Control managed rule group
# (Add to the rules array when updating the Web ACL)
{
  "Name": "AWSManagedRulesBotControlRuleSet",
  "Priority": 6,
  "Statement": {
    "ManagedRuleGroupStatement": {
      "VendorName": "AWS",
      "Name": "AWSManagedRulesBotControlRuleSet",
      "ManagedRuleGroupConfigs": [{
        "AWSManagedRulesBotControlRuleSet": {
          "InspectionLevel": "COMMON"
        }
      }],
      "ExcludedRules": [
        {"Name": "CategoryHttpLibrary"},
        {"Name": "SignalNonBrowserUserAgent"}
      ]
    }
  },
  "OverrideAction": {"None": {}},
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "BotControl"
  }
}
```

### Paso 4: Crear Reglas Personalizadas para Protección Específica de API

Construya reglas WAF personalizadas para requisitos de seguridad específicos de la API.

```bash
# Block requests without required API key header
{
  "Name": "RequireAPIKey",
  "Priority": 7,
  "Statement": {
    "NotStatement": {
      "Statement": {
        "ByteMatchStatement": {
          "FieldToMatch": {
            "SingleHeader": {"Name": "x-api-key"}
          },
          "PositionalConstraint": "EXACTLY",
          "SearchString": "",
          "TextTransformations": [{"Priority": 0, "Type": "NONE"}]
        }
      }
    }
  },
  "Action": {"Block": {"CustomResponse": {"ResponseCode": 403}}},
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "RequireAPIKey"
  }
}

# Geo-restrict to allowed countries
{
  "Name": "GeoRestriction",
  "Priority": 8,
  "Statement": {
    "NotStatement": {
      "Statement": {
        "GeoMatchStatement": {
          "CountryCodes": ["US", "CA", "GB", "DE", "FR", "AU"]
        }
      }
    }
  },
  "Action": {"Block": {}},
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "GeoRestriction"
  }
}

# Block oversized request bodies (prevent payload attacks)
{
  "Name": "MaxBodySize",
  "Priority": 9,
  "Statement": {
    "SizeConstraintStatement": {
      "FieldToMatch": {"Body": {"OversizeHandling": "MATCH"}},
      "ComparisonOperator": "GT",
      "Size": 10240,
      "TextTransformations": [{"Priority": 0, "Type": "NONE"}]
    }
  },
  "Action": {"Block": {}},
  "VisibilityConfig": {
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "MaxBodySize"
  }
}
```

### Paso 5: Asociar WAF con API Gateway y Habilitar el Registro

Adjunte la Web ACL a la etapa de API Gateway y configure un registro exhaustivo.

```bash
# Associate Web ACL with API Gateway
aws wafv2 associate-web-acl \
  --web-acl-arn $WEB_ACL_ARN \
  --resource-arn arn:aws:apigateway:us-east-1::/restapis/API_ID/stages/prod

# Enable WAF logging to S3 via Kinesis Firehose
aws wafv2 put-logging-configuration \
  --logging-configuration '{
    "ResourceArn": "'$WEB_ACL_ARN'",
    "LogDestinationConfigs": [
      "arn:aws:firehose:us-east-1:ACCOUNT:deliverystream/aws-waf-logs-api-gateway"
    ],
    "RedactedFields": [
      {"SingleHeader": {"Name": "authorization"}},
      {"SingleHeader": {"Name": "cookie"}}
    ]
  }'

# Verify association
aws wafv2 get-web-acl-for-resource \
  --resource-arn arn:aws:apigateway:us-east-1::/restapis/API_ID/stages/prod
```

### Paso 6: Monitorear Métricas de WAF y Ajustar Reglas

Monitoree la eficacia de WAF y ajuste las reglas para reducir falsos positivos.

```bash
# Get WAF metrics from CloudWatch
aws cloudwatch get-metric-statistics \
  --namespace AWS/WAFV2 \
  --metric-name BlockedRequests \
  --dimensions Name=WebACL,Value=api-gateway-waf Name=Rule,Value=ALL \
  --start-time 2026-02-22T00:00:00Z \
  --end-time 2026-02-23T00:00:00Z \
  --period 3600 \
  --statistics Sum

# Get sampled requests for a specific rule
aws wafv2 get-sampled-requests \
  --web-acl-arn $WEB_ACL_ARN \
  --rule-metric-name RateLimitPerIP \
  --scope REGIONAL \
  --time-window '{"StartTime":"2026-02-22T00:00:00Z","EndTime":"2026-02-23T00:00:00Z"}' \
  --max-items 50

# Check rate-limited IPs
aws wafv2 get-rate-based-statement-managed-keys \
  --web-acl-name api-gateway-waf \
  --scope REGIONAL \
  --web-acl-id WEB_ACL_ID \
  --rule-name RateLimitPerIP

# Create CloudWatch alarm for high block rate
aws cloudwatch put-metric-alarm \
  --alarm-name waf-high-block-rate \
  --namespace AWS/WAFV2 \
  --metric-name BlockedRequests \
  --dimensions Name=WebACL,Value=api-gateway-waf Name=Rule,Value=ALL \
  --statistic Sum --period 300 --threshold 1000 \
  --comparison-operator GreaterThanThreshold \
  --evaluation-periods 2 \
  --alarm-actions arn:aws:sns:us-east-1:ACCOUNT:security-alerts
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Web ACL | Lista de control de acceso de AWS WAF que define la colección de reglas y sus acciones (`allow`, `block`, `count`) aplicadas a recursos asociados |
| Grupo de Reglas Administradas | Conjunto preconfigurado de reglas WAF mantenido por AWS o proveedores externos para patrones de ataque comunes como OWASP Top 10 |
| Regla Basada en Tasa | Regla WAF que rastrea las tasas de solicitud por dirección IP y bloquea el tráfico que excede un umbral definido dentro de una ventana de 5 minutos |
| Control de Bots | Grupo de reglas administradas de AWS WAF que identifica y gestiona tráfico automatizado, incluidos scrapers, rastreadores y bots de ataque |
| Lista de Reputación de IP | Lista mantenida por AWS de direcciones IP asociadas con actividad maliciosa, incluidas botnets, escáneres y atacantes conocidos |
| Respuesta Personalizada | Capacidad de WAF para devolver códigos de estado HTTP específicos y cuerpos de respuesta personalizados al bloquear solicitudes |

## Herramientas y Sistemas

- **AWS WAF**: Servicio de firewall de aplicaciones web para proteger endpoints de API Gateway, ALB, CloudFront y AppSync
- **AWS Managed Rules**: Grupos de reglas preconstruidos para patrones de ataque comunes mantenidos por el equipo de seguridad de AWS
- **AWS Firewall Manager**: Gestión centralizada de políticas WAF entre múltiples cuentas en AWS Organizations
- **Kinesis Firehose**: Servicio de entrega en streaming para registros de WAF hacia S3, Elasticsearch o análisis de terceros
- **CloudWatch**: Servicio de monitoreo para métricas de WAF, incluidas solicitudes permitidas, bloqueadas y contadas

## Escenarios Comunes

### Escenario: Protección de una API Pública contra Relleno de Credenciales y Ataques de Bots

**Contexto**: Una API REST pública experimenta miles de intentos de autenticación por hora por parte de bots automatizados que intentan relleno de credenciales contra el endpoint `/api/auth/login`.

**Enfoque**:
1. Crear una Web ACL con `AWS Managed Rules Common Rule Set` para protección base
2. Agregar una regla basada en tasa que limite el endpoint de inicio de sesión a 100 solicitudes por IP cada 5 minutos
3. Habilitar reglas administradas de Bot Control para detectar y bloquear tráfico automatizado
4. Agregar la Lista de Reputación de IP para bloquear proactivamente IP maliciosas conocidas
5. Crear una regla personalizada que bloquee solicitudes sin encabezados `User-Agent` adecuados
6. Habilitar el registro de WAF y crear alarmas de CloudWatch para tasas altas de bloqueo
7. Revisar semanalmente muestras de solicitudes bloqueadas para ajustar las reglas y reducir falsos positivos

**Errores Comunes**: La limitación de tasa por IP puede bloquear a usuarios legítimos detrás de puertas de enlace NAT compartidas o proxies corporativos. Considere usar limitación de tasa basada en clave de API o sesión autenticada para un control más granular. Las reglas de Bot Control en nivel de inspección `COMMON` pueden bloquear clientes de API legítimos; comience en modo `Count` y revise antes de cambiar a `Block`.

## Formato de Salida

```
AWS WAF API Gateway Security Report
======================================
Web ACL: api-gateway-waf
Associated Resource: API Gateway - production-api (prod stage)
Report Period: 2026-02-16 to 2026-02-23

TRAFFIC SUMMARY:
  Total requests:              2,450,000
  Allowed requests:            2,380,000 (97.1%)
  Blocked requests:               70,000 (2.9%)

BLOCKS BY RULE:
  RateLimitPerIP:              28,000 (40%)
  AWSManagedRulesCommonRuleSet: 18,000 (25.7%)
  BotControl:                  12,000 (17.1%)
  SQLiRuleSet:                  5,000 (7.1%)
  IPReputationList:             4,000 (5.7%)
  RateLimitLogin:               2,000 (2.9%)
  GeoRestriction:               1,000 (1.4%)

TOP BLOCKED IPs:
  185.x.x.x:     8,400 requests (rate limited)
  45.x.x.x:      5,200 requests (bot detected)
  198.x.x.x:     3,100 requests (SQLi attempts)

ATTACK TYPES BLOCKED:
  Credential stuffing (login endpoint):  2,000
  SQL injection attempts:                5,000
  Cross-site scripting:                  3,200
  Known bad bot traffic:                12,000
  Rate limit violations:               28,000

WAF RULE HEALTH:
  Rules in Block mode:    8 / 10
  Rules in Count mode:    2 / 10 (under evaluation)
  False positive rate:    < 0.1%
```
