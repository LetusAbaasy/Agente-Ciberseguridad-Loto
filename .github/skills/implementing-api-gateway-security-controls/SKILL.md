---
name: implementing-api-gateway-security-controls
description: 'Configura API gateways como Kong, AWS API Gateway, Azure APIM o Apigee como
  punto centralizado de aplicación de seguridad, cubriendo autenticación, limitación de tasa
  y throttling, validación de solicitudes, listas de permitidos IP, terminación TLS y protección
  contra amenazas. Úsalo al asegurar tráfico de API en la capa de gateway, configurar autenticación
  y gestión de cuotas a nivel de gateway, o centralizar la protección de APIs antes de que las
  solicitudes lleguen a los servicios backend.'
domain: cybersecurity
subdomain: api-security
tags:
- api-security
- api-gateway
- kong
- aws-api-gateway
- rate-limiting
- waf
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
mitre_attack:
- T1190
- T1059.007
- T1552.001
- T1078.004
- T1530
---
# Implementación de Controles de Seguridad en API Gateway

## Cuándo Usar

- Despliegue de una capa centralizada de autenticación y autorización para APIs de microservicios
- Implementación de limitación de tasa, throttling y gestión de cuotas en todos los endpoints de API
- Configuración de validación de solicitudes/respuestas frente a especificaciones OpenAPI a nivel de gateway
- Configuración de terminación TLS, TLS mutuo y gestión de certificados para tráfico de API
- Integración de reglas WAF con el API gateway para bloquear inyección, XSS y patrones de ataque conocidos

**No usar** como única capa de seguridad. Los API gateways aportan defensa en profundidad, pero los servicios backend también deben validar autorización y entradas.

## Prerrequisitos

- Plataforma de API gateway seleccionada y desplegada (Kong, AWS API Gateway, Azure APIM o Apigee)
- Especificaciones OpenAPI/Swagger para todas las APIs backend
- Certificados TLS para el dominio del gateway
- Proveedor de identidad (IdP) configurado para OAuth2/OIDC (Okta, Auth0, Azure AD)
- Infraestructura de monitoreo y registros (CloudWatch, Datadog, ELK)
- Endpoints de servicios backend registrados y accesibles desde el gateway

## Flujo de Trabajo

### Paso 1: Configuración de Seguridad de Kong Gateway

```yaml
# kong.yml - Declarative Kong configuration with security plugins
_format_version: "3.0"

services:
  - name: user-service
    url: http://user-service:8080
    routes:
      - name: user-api
        paths:
          - /api/v1/users
        methods:
          - GET
          - POST
          - PUT
          - PATCH
          - DELETE
        strip_path: false

plugins:
  # 1. Authentication: JWT validation
  - name: jwt
    config:
      uri_param_names:
        - jwt
      header_names:
        - Authorization
      claims_to_verify:
        - exp
      maximum_expiration: 3600  # Max 1 hour token TTL

  # 2. Rate Limiting
  - name: rate-limiting
    config:
      minute: 60
      hour: 1000
      policy: redis
      redis_host: redis
      redis_port: 6379
      fault_tolerant: true
      hide_client_headers: false
      limit_by: credential  # Per-user, not per-IP

  # 3. Request Size Limiting
  - name: request-size-limiting
    config:
      allowed_payload_size: 1  # 1 MB max
      size_unit: megabytes

  # 4. IP Restriction (admin endpoints)
  - name: ip-restriction
    service: admin-service
    config:
      allow:
        - 10.0.0.0/8
        - 172.16.0.0/12

  # 5. Bot Detection
  - name: bot-detection
    config:
      deny:
        - "sqlmap"
        - "nikto"
        - "nmap"
        - "masscan"

  # 6. CORS Configuration
  - name: cors
    config:
      origins:
        - "https://app.example.com"
      methods:
        - GET
        - POST
        - PUT
        - PATCH
        - DELETE
      headers:
        - Authorization
        - Content-Type
      credentials: true
      max_age: 3600

  # 7. Response Transformer - Remove sensitive headers
  - name: response-transformer
    config:
      remove:
        headers:
          - X-Powered-By
          - Server
      add:
        headers:
          - "X-Content-Type-Options: nosniff"
          - "X-Frame-Options: DENY"
          - "Strict-Transport-Security: max-age=31536000; includeSubDomains"
          - "Content-Security-Policy: default-src 'none'"
```

### Paso 2: Configuración de Seguridad de AWS API Gateway

```python
import boto3
import json

apigw = boto3.client('apigatewayv2')

# Create API with mutual TLS
api_response = apigw.create_api(
    Name='secure-api',
    ProtocolType='HTTP',
    DisableExecuteApiEndpoint=True,  # Force custom domain
)
api_id = api_response['ApiId']

# Configure authorizer (JWT with Cognito)
authorizer = apigw.create_authorizer(
    ApiId=api_id,
    AuthorizerType='JWT',
    IdentitySource='$request.header.Authorization',
    Name='cognito-jwt-authorizer',
    JwtConfiguration={
        'Audience': ['your-app-client-id'],
        'Issuer': 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_xxxxx'
    }
)

# Create route with authorizer
apigw.create_route(
    ApiId=api_id,
    RouteKey='GET /api/v1/users',
    AuthorizerId=authorizer['AuthorizerId'],
    AuthorizationType='JWT',
)

# Configure throttling
apigw.create_stage(
    ApiId=api_id,
    StageName='prod',
    DefaultRouteSettings={
        'ThrottlingBurstLimit': 100,
        'ThrottlingRateLimit': 50.0,  # 50 requests per second
    },
    AccessLogSettings={
        'DestinationArn': 'arn:aws:logs:us-east-1:123456789:log-group:api-access-logs',
        'Format': json.dumps({
            'requestId': '$context.requestId',
            'ip': '$context.identity.sourceIp',
            'caller': '$context.identity.caller',
            'user': '$context.identity.user',
            'requestTime': '$context.requestTime',
            'httpMethod': '$context.httpMethod',
            'resourcePath': '$context.resourcePath',
            'status': '$context.status',
            'protocol': '$context.protocol',
            'responseLength': '$context.responseLength'
        })
    }
)

# WAF association
waf = boto3.client('wafv2')
web_acl = waf.create_web_acl(
    Name='api-security-acl',
    Scope='REGIONAL',
    DefaultAction={'Allow': {}},
    Rules=[
        {
            'Name': 'AWS-AWSManagedRulesSQLiRuleSet',
            'Priority': 1,
            'Statement': {
                'ManagedRuleGroupStatement': {
                    'VendorName': 'AWS',
                    'Name': 'AWSManagedRulesSQLiRuleSet'
                }
            },
            'OverrideAction': {'None': {}},
            'VisibilityConfig': {
                'SampledRequestsEnabled': True,
                'CloudWatchMetricsEnabled': True,
                'MetricName': 'SQLiRuleSet'
            }
        },
        {
            'Name': 'RateLimit',
            'Priority': 2,
            'Statement': {
                'RateBasedStatement': {
                    'Limit': 2000,
                    'AggregateKeyType': 'IP'
                }
            },
            'Action': {'Block': {}},
            'VisibilityConfig': {
                'SampledRequestsEnabled': True,
                'CloudWatchMetricsEnabled': True,
                'MetricName': 'RateLimitRule'
            }
        },
    ],
    VisibilityConfig={
        'SampledRequestsEnabled': True,
        'CloudWatchMetricsEnabled': True,
        'MetricName': 'ApiSecurityACL'
    }
)
```

### Paso 3: Validación de Solicitudes con Esquema OpenAPI

```yaml
# Kong OAS Validation Plugin configuration
plugins:
  - name: oas-validation
    config:
      api_spec: |
        openapi: "3.0.3"
        info:
          title: Secure API
        paths:
          /api/v1/users:
            post:
              requestBody:
                required: true
                content:
                  application/json:
                    schema:
                      type: object
                      required: [name, email]
                      properties:
                        name:
                          type: string
                          maxLength: 100
                          pattern: "^[a-zA-Z ]+$"
                        email:
                          type: string
                          format: email
                          maxLength: 255
                      additionalProperties: false  # Block mass assignment
              responses:
                '201':
                  description: User created
      validate_request_body: true
      validate_request_header_params: true
      validate_request_query_params: true
      validate_request_uri_params: true
      verbose_response: false  # Do not expose schema details in errors
```

### Paso 4: Configuración de TLS Mutuo (mTLS)

```bash
# Generate CA and client certificates for mTLS
# 1. Create CA
openssl genrsa -out ca.key 4096
openssl req -new -x509 -key ca.key -out ca.crt -days 365 \
    -subj "/CN=API Gateway CA/O=Example Corp"

# 2. Create client certificate
openssl genrsa -out client.key 2048
openssl req -new -key client.key -out client.csr \
    -subj "/CN=api-client/O=Example Corp"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out client.crt -days 365

# Kong mTLS configuration
# Upload CA certificate to Kong
curl -X POST http://kong-admin:8001/ca_certificates \
    -F "cert=@ca.crt"

# Enable mTLS plugin
curl -X POST http://kong-admin:8001/services/user-service/plugins \
    --data "name=mtls-auth" \
    --data "config.ca_certificates[]=$(cat ca_cert_id)" \
    --data "config.revocation_check_mode=SKIP" \
    --data "config.authenticated_group_by=CN"
```

### Paso 5: Configuración de Registros y Monitoreo

```python
# CloudWatch monitoring for API security events
import boto3

cloudwatch = boto3.client('cloudwatch')
logs = boto3.client('logs')

# Create metric filters for security events
security_filters = [
    {
        'name': 'UnauthorizedAccess',
        'pattern': '{ $.status = 401 || $.status = 403 }',
        'metric': 'UnauthorizedAccessCount'
    },
    {
        'name': 'RateLimitHits',
        'pattern': '{ $.status = 429 }',
        'metric': 'RateLimitHitCount'
    },
    {
        'name': 'ServerErrors',
        'pattern': '{ $.status >= 500 }',
        'metric': 'ServerErrorCount'
    },
    {
        'name': 'LargeResponses',
        'pattern': '{ $.responseLength > 1000000 }',
        'metric': 'LargeResponseCount'
    },
]

for sf in security_filters:
    logs.put_metric_filter(
        logGroupName='api-access-logs',
        filterName=sf['name'],
        filterPattern=sf['pattern'],
        metricTransformations=[{
            'metricName': sf['metric'],
            'metricNamespace': 'APISecurityMetrics',
            'metricValue': '1',
            'defaultValue': 0
        }]
    )

# Create alarm for unusual 401/403 spike
cloudwatch.put_metric_alarm(
    AlarmName='API-UnauthorizedAccessSpike',
    MetricName='UnauthorizedAccessCount',
    Namespace='APISecurityMetrics',
    Statistic='Sum',
    Period=300,  # 5 minutes
    EvaluationPeriods=1,
    Threshold=100,
    ComparisonOperator='GreaterThanThreshold',
    AlarmActions=['arn:aws:sns:us-east-1:123456789:security-alerts'],
    AlarmDescription='More than 100 unauthorized access attempts in 5 minutes'
)
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **API Gateway** | Punto de entrada centralizado para todo el tráfico de API que aplica autenticación, autorización, limitación de tasa y validación de solicitudes antes de enrutar a los servicios backend |
| **Rate Limiting** | Control del número de solicitudes API por cliente dentro de una ventana de tiempo para prevenir abusos y garantizar una asignación justa de recursos |
| **Request Validation** | Verificación de que las solicitudes API entrantes se ajusten al esquema esperado (tipos de datos, campos obligatorios, rangos de valores) antes de reenviarlas al backend |
| **Mutual TLS (mTLS)** | Autenticación TLS bidireccional donde tanto el cliente como el servidor presentan certificados, proporcionando verificación de identidad sólida para comunicación API a API |
| **WAF Integration** | Reglas de Web Application Firewall aplicadas en el API gateway para bloquear patrones de ataque comunes (SQLi, XSS, path traversal) |
| **OAuth2/OIDC** | Protocolos de autenticación basados en tokens donde el gateway valida tokens JWT contra un proveedor de identidad antes de permitir el acceso |

## Herramientas y Sistemas

- **Kong Gateway**: API gateway de código abierto con un amplio ecosistema de complementos para seguridad, limitación de tasa y autenticación
- **AWS API Gateway**: Servicio administrado de API gateway con throttling integrado, integración WAF y autorizadores Lambda
- **Azure API Management**: API gateway empresarial con seguridad basada en políticas, portal para desarrolladores e integración con Azure AD
- **Apigee (Google Cloud)**: Plataforma de gestión de APIs con protección contra amenazas, gestión de cuotas y analítica de APIs
- **Envoy Proxy**: Proxy de alto rendimiento usado como API gateway en arquitecturas de malla de servicios con extensa cadena de filtros

## Escenarios Comunes

### Escenario: Asegurar una API de Microservicios con Kong Gateway

**Contexto**: Una empresa migra de una API monolítica a microservicios. Cada microservicio tiene su propia API REST. El equipo de seguridad necesita implementar autenticación, limitación de tasa y validación de solicitudes centralizadas sin modificar cada servicio.

**Enfoque**:
1. Despliega Kong Gateway como único punto de entrada, enrutando el tráfico a 8 microservicios backend
2. Configura el complemento de validación JWT para verificar tokens contra el IdP Keycloak de la empresa
3. Aplica limitación de tasa: 60 solicitudes/minuto para usuarios regulares, 300/minuto para usuarios premium, identificados por claims JWT
4. Habilita el complemento de validación OAS para rechazar solicitudes que no coincidan con la especificación OpenAPI (bloquea asignación masiva e inyección)
5. Configura mTLS para comunicación entre servicios detrás del gateway
6. Configura response transformer para eliminar los encabezados Server y X-Powered-By y agregar encabezados de seguridad
7. Integra con AWS WAF para reglas de protección contra inyección SQL y XSS
8. Configura el registro de acceso en CloudWatch con filtros de métricas de seguridad y alertas

**Errores comunes**:
- Confiar únicamente en el gateway para la autorización cuando los servicios backend también necesitan verificar permisos
- No configurar limitación de tasa por usuario autenticado (solo por IP permite omitirla rotando IPs)
- Usar respuestas de error detalladas del gateway que revelen la arquitectura interna del servicio
- No probar la configuración del gateway con herramientas de seguridad tras el despliegue
- Omitir TLS mutuo entre el gateway y los servicios backend, permitiendo acceso directo al backend

## Formato de Salida

```
## API Gateway Security Configuration Report

**Gateway**: Kong 3.5 (Kubernetes deployment)
**Backend Services**: 8 microservices
**Date**: 2024-12-15

### Security Controls Implemented

| Control | Plugin/Feature | Configuration |
|---------|---------------|---------------|
| Authentication | JWT Plugin | Cognito IdP, 1-hour max TTL |
| Rate Limiting | Rate Limiting Plugin | 60 req/min (user), Redis-backed |
| Request Validation | OAS Validation | Strict mode, no additional properties |
| TLS | Kong TLS | TLS 1.3 only, HSTS enabled |
| mTLS | mTLS Auth Plugin | Client cert required for admin APIs |
| WAF | AWS WAF | SQLi, XSS, rate-based rules |
| Headers | Response Transformer | Server header removed, security headers added |
| Logging | HTTP Log Plugin | CloudWatch, security metric filters |

### Verification Results

- JWT validation: Expired/invalid tokens correctly rejected (tested 50 payloads)
- Rate limiting: Enforced at 60 req/min, 429 returned with Retry-After header
- Request validation: Malformed requests rejected with 400 (tested 30 invalid payloads)
- mTLS: Requests without client certificate rejected with 401
- WAF: SQL injection payloads blocked (tested top 100 SQLi patterns)
```
