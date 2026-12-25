---
name: deteccion-de-credenciales-en-la-nube-comprometidas
description: 'Detecta credenciales en la nube comprometidas en AWS, Azure y GCP analizando
  actividad anómala de API, patrones de viaje imposible e indicadores de credential stuffing
  mediante GuardDuty, Microsoft Defender for Identity y Google SCC Event Threat Detection.
  Úsese al investigar alertas sobre actividad de API en la nube desde ubicaciones desconocidas,
  responder a una notificación de credenciales expuestas o determinar el alcance de un compromiso
  de credenciales.'
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- seguridad-en-la-nube
- compromiso-de-credenciales
- deteccion-de-amenazas
- guardduty
- respuesta-a-incidentes
- deteccion-de-anomalias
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
- T1003
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - defense-impairment
  techniques:
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: T1110.004
    name: 'Brute Force:  Credential Stuffing'
    tactic: initial-access
    source: attack
  - id: T1586.003
    name: 'Compromise Accounts: Cloud Accounts'
    tactic: resource-development
    source: attack
  - id: F1005
    name: Account Manipulation
    tactic: defense-impairment
    source: f3
---

# Detección de credenciales en la nube comprometidas

## Cuándo usarlo

- Al investigar alertas sobre actividad inusual de API en la nube desde ubicaciones desconocidas
- Al crear reglas de detección para robo y abuso de credenciales en entornos en la nube
- Al responder a notificaciones de proveedores de nube sobre credenciales expuestas
- Al monitorear ataques de credential stuffing o fuerza bruta contra identidades en la nube
- Al evaluar el alcance de un compromiso de credenciales después de la detección inicial

**No usar** para prevenir el compromiso de credenciales (utilice MFA, rotación de credenciales y gestión de secretos), detectar robo de credenciales a nivel de aplicación (use monitoreo de seguridad de aplicaciones) o detectar recolección de credenciales en endpoints (use herramientas EDR).

## Requisitos previos

- AWS GuardDuty habilitado en todas las cuentas y regiones
- Azure Defender for Identity y Entra ID Protection configurados
- GCP Security Command Center con Event Threat Detection habilitado
- CloudTrail, Azure Activity Log y GCP Audit Log centralizados para análisis
- Integración con SIEM para correlación multinube de indicadores de abuso de credenciales
- Fuentes de inteligencia de amenazas para rangos de IP maliciosas conocidas

## Flujo de trabajo

### Paso 1: Detectar indicadores de compromiso de credenciales en AWS

Monitoree los hallazgos de GuardDuty y las anomalías de CloudTrail que indiquen abuso de credenciales.

```bash
# List GuardDuty credential-related findings
aws guardduty list-findings \
  --detector-id $(aws guardduty list-detectors --query 'DetectorIds[0]' --output text) \
  --finding-criteria '{
    "Criterion": {
      "type": {
        "Eq": [
          "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
          "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
          "UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom",
          "UnauthorizedAccess:IAMUser/TorIPCaller",
          "UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B",
          "Recon:IAMUser/MaliciousIPCaller",
          "Recon:IAMUser/MaliciousIPCaller.Custom",
          "InitialAccess:IAMUser/AnomalousBehavior",
          "CredentialAccess:IAMUser/AnomalousBehavior",
          "Persistence:IAMUser/AnomalousBehavior"
        ]
      },
      "service.archived": {"Eq": ["false"]}
    }
  }' --output json

# Check for console logins from new locations
aws logs start-query \
  --log-group-name cloudtrail-logs \
  --start-time $(date -d "7 days ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, userIdentity.userName, sourceIPAddress, responseElements.ConsoleLogin
    | filter eventName = "ConsoleLogin"
    | filter responseElements.ConsoleLogin = "Success"
    | stats count() by userIdentity.userName, sourceIPAddress
    | sort count desc
  '

# Detect impossible travel (same user from geographically distant IPs within short time)
aws logs start-query \
  --log-group-name cloudtrail-logs \
  --start-time $(date -d "24 hours ago" +%s) \
  --end-time $(date +%s) \
  --query-string '
    fields @timestamp, userIdentity.arn, sourceIPAddress, eventName
    | filter userIdentity.type = "IAMUser"
    | stats earliest(@timestamp) as first_seen, latest(@timestamp) as last_seen,
            count_distinct(sourceIPAddress) as unique_ips by userIdentity.arn
    | filter unique_ips > 3
  '
```

### Paso 2: Detectar abuso de credenciales en Azure

Monitoree los registros de inicio de sesión de Entra ID y las alertas de Defender for Identity en busca de credenciales comprometidas.

```bash
# Check for risky sign-ins
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=riskLevelDuringSignIn ne 'none' and createdDateTime ge 2026-02-16T00:00:00Z&\$top=50" \
  --query "value[*].{User:userPrincipalName,Risk:riskLevelDuringSignIn,IP:ipAddress,Location:location.city,App:appDisplayName,Status:status.errorCode}" \
  -o table

# Check for sign-ins from anonymous or Tor IPs
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=riskEventTypes_v2/any(r:r eq 'anonymizedIPAddress') and createdDateTime ge 2026-02-22T00:00:00Z" \
  --query "value[*].{User:userPrincipalName,IP:ipAddress,Location:location.city}" \
  -o table

# List users flagged as compromised by Identity Protection
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/identityProtection/riskyUsers?\$filter=riskLevel eq 'high'" \
  --query "value[*].{User:userPrincipalName,RiskLevel:riskLevel,RiskState:riskState,LastDetected:riskLastUpdatedDateTime}" \
  -o table

# Check for suspicious application consent grants
az rest --method GET \
  --url "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?\$filter=activityDisplayName eq 'Consent to application' and activityDateTime ge 2026-02-16T00:00:00Z" \
  --query "value[*].{Activity:activityDisplayName,User:initiatedBy.user.userPrincipalName,App:targetResources[0].displayName}" \
  -o table
```

### Paso 3: Detectar abuso de credenciales en GCP

Consulte los registros de auditoría de GCP y los hallazgos de SCC para identificar indicadores de compromiso de credenciales.

```bash
# Check SCC Event Threat Detection findings
gcloud scc findings list ORG_ID \
  --filter="state=\"ACTIVE\" AND (category=\"ANOMALOUS_CALLER_LOCATION\" OR category=\"SUSPICIOUS_LOGIN\" OR category=\"CREDENTIAL_ACCESS\")" \
  --format="table(finding.category, finding.severity, finding.resourceName, finding.eventTime)"

# Query audit logs for service account key usage from unusual IPs
gcloud logging read '
  protoPayload.authenticationInfo.principalEmail:*@*.iam.gserviceaccount.com
  AND protoPayload.requestMetadata.callerIp!=("10." OR "172." OR "192.168.")
  AND timestamp>="2026-02-22T00:00:00Z"
' --limit=100 --format="table(timestamp, protoPayload.authenticationInfo.principalEmail, protoPayload.requestMetadata.callerIp, protoPayload.methodName)"

# Detect API calls from Tor exit nodes
gcloud logging read '
  protoPayload.requestMetadata.callerIp:("185." OR "198." OR "45.")
  AND protoPayload.authenticationInfo.principalEmail:*@company.com
  AND timestamp>="2026-02-22T00:00:00Z"
' --limit=50 --format=json

# Check for new service account keys created (persistence indicator)
gcloud logging read '
  protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"
  AND timestamp>="2026-02-16T00:00:00Z"
' --format="table(timestamp, protoPayload.authenticationInfo.principalEmail, protoPayload.request.name)"
```

### Paso 4: Construir reglas de correlación multinube

Cree reglas de SIEM que correlacionen indicadores de abuso de credenciales entre proveedores de nube.

```python
# siem_correlation.py - Cross-cloud credential abuse detection
import json
from datetime import datetime, timedelta

def detect_impossible_travel(events):
    """Detect same identity used from distant locations in short timeframe."""
    user_events = {}
    for event in events:
        user = event.get('principal', '')
        ip = event.get('source_ip', '')
        ts = event.get('timestamp', '')
        cloud = event.get('cloud_provider', '')

        key = f"{user}_{cloud}"
        if key not in user_events:
            user_events[key] = []
        user_events[key].append({'ip': ip, 'timestamp': ts, 'cloud': cloud})

    alerts = []
    for user_key, accesses in user_events.items():
        accesses.sort(key=lambda x: x['timestamp'])
        for i in range(1, len(accesses)):
            time_diff = (datetime.fromisoformat(accesses[i]['timestamp']) -
                        datetime.fromisoformat(accesses[i-1]['timestamp']))
            if time_diff < timedelta(hours=1) and accesses[i]['ip'] != accesses[i-1]['ip']:
                alerts.append({
                    'type': 'IMPOSSIBLE_TRAVEL',
                    'user': user_key,
                    'ip_1': accesses[i-1]['ip'],
                    'ip_2': accesses[i]['ip'],
                    'time_gap_minutes': time_diff.total_seconds() / 60,
                    'severity': 'HIGH'
                })
    return alerts

def detect_credential_stuffing(events, threshold=10):
    """Detect multiple failed logins followed by success."""
    user_attempts = {}
    for event in events:
        user = event.get('principal', '')
        success = event.get('success', False)
        key = user
        if key not in user_attempts:
            user_attempts[key] = {'failures': 0, 'success_after_failures': False}
        if not success:
            user_attempts[key]['failures'] += 1
        elif user_attempts[key]['failures'] >= threshold:
            user_attempts[key]['success_after_failures'] = True

    return [{'user': u, 'failures': d['failures'], 'severity': 'CRITICAL'}
            for u, d in user_attempts.items() if d['success_after_failures']]
```

### Paso 5: Responder ante un compromiso de credenciales confirmado

Ejecute acciones de contención cuando se confirme el compromiso de credenciales.

```bash
# AWS: Deactivate access key immediately
aws iam update-access-key --user-name COMPROMISED_USER \
  --access-key-id AKIA_COMPROMISED --status Inactive

# AWS: Invalidate temporary role credentials by updating role trust policy
aws iam update-assume-role-policy --role-name COMPROMISED_ROLE \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}'

# AWS: Revoke all sessions for an IAM user
aws iam put-user-policy --user-name COMPROMISED_USER \
  --policy-name RevokeOldSessions \
  --policy-document '{
    "Version":"2012-10-17",
    "Statement":[{
      "Effect":"Deny",
      "Action":"*",
      "Resource":"*",
      "Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-02-23T10:00:00Z"}}
    }]
  }'

# Azure: Revoke all sign-in sessions
az rest --method POST \
  --url "https://graph.microsoft.com/v1.0/users/COMPROMISED_USER_ID/revokeSignInSessions"

# Azure: Force password reset
az ad user update --id COMPROMISED_USER_ID --force-change-password-next-sign-in true

# GCP: Disable service account
gcloud iam service-accounts disable COMPROMISED_SA_EMAIL

# GCP: Delete service account keys
gcloud iam service-accounts keys delete KEY_ID --iam-account=COMPROMISED_SA_EMAIL
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Viaje imposible (Impossible Travel) | Detección de la misma credencial utilizada desde ubicaciones geográficamente distantes en un período que hace físicamente imposible el traslado |
| Credential Stuffing | Ataque que utiliza combinaciones robadas de usuario/contraseña de filtraciones de datos para intentar iniciar sesión en múltiples servicios en la nube |
| Exfiltración de credenciales de instancia | Hallazgo de GuardDuty que indica que las credenciales del rol de instancia EC2 se están utilizando fuera de la red esperada de AWS |
| Comportamiento anómalo | Detección basada en aprendizaje automático de patrones de llamadas a API que se desvían significativamente de la línea base establecida para una entidad principal |
| Revocación de sesión | Invalidación de todas las sesiones de autenticación activas para una entidad comprometida a fin de forzar la reautenticación con nuevas credenciales |
| Indicador de persistencia | Acciones del atacante diseñadas para mantener el acceso tras el compromiso inicial, como crear nuevas claves de acceso o claves de cuenta de servicio |

## Herramientas y sistemas

- **AWS GuardDuty**: Detección de amenazas basada en ML con tipos de hallazgos específicos para compromiso de credenciales y acceso no autorizado
- **Microsoft Entra ID Protection**: Detección de riesgos de identidad para anomalías de inicio de sesión, credenciales comprometidas y comportamiento de usuario riesgoso
- **GCP Event Threat Detection**: Componente de SCC que detecta uso anómalo de API y abuso de credenciales en entornos GCP
- **CloudTrail / Activity Log / Audit Log**: Registros de auditoría de API que proporcionan los datos sin procesar para la investigación de compromiso de credenciales
- **SIEM (Splunk, Elastic, Sentinel)**: Plataforma centralizada para correlación multinube de indicadores de abuso de credenciales

## Escenarios comunes

### Escenario: Detección de una clave de acceso comprometida mediante phishing

**Contexto**: Un desarrollador recibe un correo de phishing que captura sus credenciales de consola de AWS. El atacante inicia sesión desde una IP extranjera, crea una nueva clave de acceso y comienza a enumerar la cuenta.

**Enfoque**:
1. GuardDuty activa `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` por inicio de sesión desde un país inusual
2. El SOC revisa el hallazgo y lo correlaciona con reportes de phishing del equipo de seguridad de correo
3. Consultar CloudTrail para todas las acciones realizadas por el usuario comprometido desde la IP del atacante
4. Descubrir que el atacante creó nuevas claves de acceso y ejecutó comandos de enumeración de IAM
5. Desactivar inmediatamente todas las claves de acceso del usuario y revocar las sesiones activas
6. Forzar el restablecimiento de contraseña y volver a registrar MFA
7. Verificar persistencia: nuevos usuarios de IAM, roles, funciones Lambda o instancias EC2 creadas
8. Eliminar cualquier artefacto de persistencia y documentar la línea de tiempo del incidente

**Errores comunes**: Simplemente cambiar la contraseña no invalida las claves de acceso existentes ni las sesiones activas. Todas las claves de acceso deben rotarse y las credenciales temporales revocarse añadiendo una política de denegación total para tokens emitidos antes de detectar el compromiso. Los atacantes pueden crear nuevos usuarios o roles de IAM para persistencia antes de que se revoque la credencial inicial.

## Formato de salida

```
Cloud Credential Compromise Detection Report
===============================================
Detection Date: 2026-02-23
Scope: Multi-cloud (AWS, Azure, GCP)
Period: 2026-02-16 to 2026-02-23

ACTIVE COMPROMISE INDICATORS:
[CRED-001] AWS Console Login from Unusual Location
  User: developer@company.com
  Source IP: 185.x.x.x (Russia)
  Normal Location: US-East
  GuardDuty Finding: UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B
  Severity: HIGH
  Status: Credential deactivated

[CRED-002] Azure Impossible Travel Detection
  User: admin@company.onmicrosoft.com
  Location 1: New York, US (09:00 UTC)
  Location 2: Beijing, CN (09:15 UTC)
  Risk Level: HIGH
  Status: Sessions revoked, under investigation

DETECTION METRICS (Last 7 Days):
  Impossible travel detections:        5
  Anomalous API activity alerts:      12
  Failed login attempts > threshold:   3
  New credentials from unusual IPs:    2
  Total compromises confirmed:         2

CONTAINMENT ACTIONS TAKEN:
  AWS access keys deactivated:    3
  Azure sessions revoked:         2
  GCP service accounts disabled:  1
  Passwords force-reset:          4
  MFA re-enrolled:                4
```
