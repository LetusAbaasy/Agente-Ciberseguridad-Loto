---
name: deteccion-de-amenazas-en-la-nube-con-guardduty
description: 'Despliega y opera Amazon GuardDuty, cubriendo planes de protección para S3, EKS,
  monitoreo en tiempo de ejecución de EC2 y Lambda, interpretación de la gravedad de hallazgos y
  construcción de respuesta automatizada con EventBridge y Lambda. Úsese al establecer detección
  de amenazas para cuentas de AWS, investigar hallazgos en instancias comprometidas o abuso de
  credenciales, o crear playbooks automatizados de respuesta a incidentes.'
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- amazon-guardduty
- deteccion-de-amenazas
- seguridad-aws
- monitoreo-en-tiempo-de-ejecucion
- cloud-soc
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
- T1071
---

# Detección de amenazas en la nube con GuardDuty

## Cuándo usarlo

- Al establecer detección continua de amenazas para cuentas de AWS nuevas o existentes
- Al investigar hallazgos de GuardDuty relacionados con instancias comprometidas, abuso de credenciales o exfiltración de datos
- Al construir playbooks automatizados de respuesta a incidentes activados por hallazgos de GuardDuty
- Al extender la cobertura de amenazas a cargas de trabajo de contenedores ejecutándose en EKS, ECS o Fargate
- Al habilitar el escaneo de malware para volúmenes EBS adjuntos a instancias EC2 sospechosas

**No usar** para detección de amenazas en Azure o GCP (véase `securing-azure-with-microsoft-defender` o `auditing-gcp-security-posture`), para análisis estático de código ni para monitoreo de postura de cumplimiento (véase `implementing-aws-security-hub`).

## Requisitos previos

- Cuenta de AWS con permisos administrativos de GuardDuty (`guardduty:*`)
- AWS CloudTrail, VPC Flow Logs y registros de consultas DNS habilitados (GuardDuty los consume automáticamente)
- AWS Organizations configurado si se despliega GuardDuty en un entorno multicuenta
- EventBridge y Lambda configurados para flujos de trabajo de respuesta automatizada

## Flujo de trabajo

### Paso 1: Habilitar GuardDuty y los planes de protección

Active GuardDuty a nivel de organización utilizando una cuenta de administrador delegado. Habilite todos los planes de protección, incluyendo S3 Protection, EKS Audit Log Monitoring, Runtime Monitoring, Malware Protection, RDS Login Activity y Lambda Network Activity Monitoring.

```bash
# Enable GuardDuty as organization delegated administrator
aws guardduty create-detector \
  --enable \
  --finding-publishing-frequency FIFTEEN_MINUTES \
  --data-sources '{
    "S3Logs": {"Enable": true},
    "Kubernetes": {"AuditLogs": {"Enable": true}},
    "MalwareProtection": {"ScanEc2InstanceWithFindings": {"EbsVolumes": true}}
  }'

# Enable Runtime Monitoring for EC2 and ECS
aws guardduty update-detector \
  --detector-id <detector-id> \
  --features '[
    {"Name": "RUNTIME_MONITORING", "Status": "ENABLED",
     "AdditionalConfiguration": [
       {"Name": "ECS_FARGATE_AGENT_MANAGEMENT", "Status": "ENABLED"},
       {"Name": "EC2_AGENT_MANAGEMENT", "Status": "ENABLED"}
     ]}
  ]'

# Designate delegated admin for multi-account
aws guardduty enable-organization-admin-account \
  --admin-account-id 111122223333
```

### Paso 2: Configurar la agregación multicuenta

Inscriba automáticamente a todas las cuentas miembro de la organización y configure la exportación de hallazgos a un bucket S3 centralizado para retención e ingestión en el SIEM.

```bash
# Auto-enable GuardDuty for all org members
aws guardduty update-organization-configuration \
  --detector-id <detector-id> \
  --auto-enable-organization-members ALL \
  --features '[
    {"Name": "S3_DATA_EVENTS", "AutoEnable": "ALL"},
    {"Name": "EKS_AUDIT_LOGS", "AutoEnable": "ALL"},
    {"Name": "RUNTIME_MONITORING", "AutoEnable": "ALL"}
  ]'

# Configure finding export to S3
aws guardduty create-publishing-destination \
  --detector-id <detector-id> \
  --destination-type S3 \
  --destination-properties '{
    "DestinationArn": "arn:aws:s3:::guardduty-findings-centralized",
    "KmsKeyArn": "arn:aws:kms:us-east-1:123456789012:key/key-id"
  }'
```

### Paso 3: Interpretar tipos de hallazgos y niveles de gravedad

GuardDuty clasifica los hallazgos en cuatro niveles de gravedad: Critical, High, Medium y Low. Cada tipo de hallazgo sigue el formato `ThreatPurpose:ResourceType/ThreatName`. Extended Threat Detection genera hallazgos de secuencia de ataque que correlacionan múltiples eventos a lo largo del tiempo.

Categorías clave de hallazgos:
- **Recon**: Escaneo de puertos, enumeración de API (p. ej., `Recon:EC2/PortProbeUnprotectedPort`)
- **UnauthorizedAccess**: Abuso de credenciales, inicios de sesión en consola desde ubicaciones inusuales
- **CryptoCurrency**: Actividad de minería detectada en instancias (p. ej., `CryptoCurrency:EC2/BitcoinTool.B`)
- **Impact**: Secuestro de recursos, intentos de destrucción de datos
- **AttackSequence**: Ataques de múltiples etapas que correlacionan el acceso inicial, el movimiento lateral y el impacto (gravedad Critical)

### Paso 4: Construir respuesta automatizada con EventBridge

Cree reglas de EventBridge que enruten los hallazgos de GuardDuty hacia funciones Lambda para acciones de contención automatizadas como aislar instancias EC2 comprometidas, revocar credenciales de IAM o bloquear direcciones IP maliciosas.

```bash
# EventBridge rule for high/critical GuardDuty findings
aws events put-rule \
  --name GuardDutyHighSeverity \
  --event-pattern '{
    "source": ["aws.guardduty"],
    "detail-type": ["GuardDuty Finding"],
    "detail": {
      "severity": [{"numeric": [">=", 7]}]
    }
  }'

# Target Lambda function for auto-remediation
aws events put-targets \
  --rule GuardDutyHighSeverity \
  --targets '[{
    "Id": "AutoRemediateTarget",
    "Arn": "arn:aws:lambda:us-east-1:123456789012:function/guardduty-auto-remediate"
  }]'
```

Ejemplo de Lambda de autoremediación para aislar una instancia EC2 comprometida:

```python
import boto3

def lambda_handler(event, context):
    finding = event['detail']
    finding_type = finding['type']
    severity = finding['severity']

    if finding_type.startswith('UnauthorizedAccess:EC2') and severity >= 7:
        instance_id = finding['resource']['instanceDetails']['instanceId']
        ec2 = boto3.client('ec2')

        # Create isolation security group (no inbound/outbound rules)
        vpc_id = finding['resource']['instanceDetails']['networkInterfaces'][0]['vpcId']
        isolation_sg = ec2.create_security_group(
            GroupName=f'isolation-{instance_id}',
            Description='GuardDuty auto-isolation',
            VpcId=vpc_id
        )

        # Replace all security groups with isolation group
        ec2.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[isolation_sg['GroupId']]
        )

        # Tag instance for investigation
        ec2.create_tags(
            Resources=[instance_id],
            Tags=[{'Key': 'SecurityStatus', 'Value': 'ISOLATED'},
                  {'Key': 'GuardDutyFinding', 'Value': finding_type}]
        )

        return {'status': 'isolated', 'instance': instance_id}
```

### Paso 5: Investigar secuencias de ataque de Extended Threat Detection

Revise los hallazgos de secuencia de ataque de gravedad Critical que correlacionan múltiples señales en EC2, ECS y EKS. Estos hallazgos representan ataques de varias etapas, como el acceso inicial mediante credenciales comprometidas seguido de persistencia, movimiento lateral y criptominería.

```bash
# List critical attack sequence findings
aws guardduty list-findings \
  --detector-id <detector-id> \
  --finding-criteria '{
    "Criterion": {
      "severity": {"Gte": 9},
      "type": {"Eq": ["AttackSequence:EC2/CompromisedInstanceGroup",
                       "AttackSequence:ECS/CompromisedCluster",
                       "AttackSequence:EKS/CompromisedCluster"]}
    }
  }'

# Get full finding details with attack sequence timeline
aws guardduty get-findings \
  --detector-id <detector-id> \
  --finding-ids <finding-id>
```

### Paso 6: Integrar con Security Hub y SIEM

Reenvíe los hallazgos de GuardDuty a AWS Security Hub para agregación centralizada y a plataformas SIEM externas mediante exportación a S3 o Amazon Security Lake para retención a largo plazo y correlación entre fuentes.

```bash
# Verify GuardDuty integration with Security Hub
aws securityhub get-enabled-standards

# Enable Amazon Security Lake with GuardDuty as a source
aws securitylake create-data-lake \
  --configurations '[{
    "region": "us-east-1",
    "lifecycleConfiguration": {
      "expiration": {"days": 365}
    }
  }]'
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Extended Threat Detection | Capacidad de GuardDuty que correlaciona múltiples señales a lo largo del tiempo para detectar ataques multietapa, generando hallazgos de secuencia de ataque de gravedad Critical |
| Runtime Monitoring | Plan de protección que despliega un agente de seguridad en instancias EC2, tareas ECS y pods EKS para detectar amenazas en tiempo de ejecución a nivel de SO |
| Gravedad de hallazgo | Clasificación de cuatro niveles (Low, Medium, High, Critical) donde Critical indica ataques multietapa confirmados que requieren respuesta inmediata |
| Malware Protection | Escaneo automático y bajo demanda de volúmenes EBS activado por comportamiento sospechoso en EC2 para detectar malware sin instalación de agente |
| Administrador delegado | Cuenta miembro de la organización designada para administrar GuardDuty en todas las cuentas de una organización de AWS |
| Regla de supresión | Filtro que archiva automáticamente hallazgos que coinciden con criterios específicos para reducir el ruido de actividad benigna conocida |
| Inteligencia de amenazas | Listas de reputación IP y feeds de amenazas de dominio utilizados por GuardDuty para identificar comunicación con infraestructura maliciosa conocida |

## Herramientas y sistemas

- **Amazon GuardDuty**: Servicio central de detección de amenazas que analiza CloudTrail, VPC Flow Logs, registros DNS y telemetría en tiempo de ejecución
- **Amazon EventBridge**: Bus de eventos sin servidor para enrutar hallazgos de GuardDuty hacia destinos de respuesta automatizada
- **AWS Security Hub**: Agregación centralizada de hallazgos de seguridad con soporte para flujos de trabajo de remediación automatizada
- **Amazon Security Lake**: Lago de datos normalizado en OCSF para retención a largo plazo de registros de seguridad y correlación entre servicios
- **Amazon Detective**: Servicio de investigación basado en grafos que visualiza relaciones entre hallazgos de GuardDuty, recursos y actividad de API

## Escenarios comunes

### Escenario: Minería de criptomonedas detectada en un clúster ECS

**Contexto**: GuardDuty genera un hallazgo `CryptoCurrency:Runtime/BitcoinTool.B` de gravedad High dirigido a una tarea de ECS Fargate. Runtime Monitoring detectó la ejecución de un binario de minería dentro de un contenedor.

**Enfoque**:
1. Revisar los detalles del hallazgo para identificar el clúster ECS, la definición de tarea y la imagen del contenedor
2. Detener inmediatamente la tarea ECS afectada y poner en cuarentena la imagen del contenedor en ECR
3. Revisar CloudTrail para las llamadas `ecs:RegisterTaskDefinition` y `ecs:RunTask` a fin de identificar quién desplegó la imagen maliciosa
4. Escanear la imagen Docker con escaneo mejorado de ECR para identificar el binario de minería incrustado
5. Revisar las credenciales de IAM utilizadas para enviar la imagen y revocar el acceso comprometido
6. Actualizar las políticas de escaneo de imágenes de ECR para bloquear imágenes con firmas de minería conocidas

**Errores comunes**: Detener la tarea sin preservar la imagen del contenedor pierde la evidencia forense. No rastrear la llamada a la API `RegisterTaskDefinition` pasa por alto el vector de compromiso inicial.

## Formato de salida

```
GuardDuty Threat Detection Summary
====================================
Account: 123456789012 (production)
Region: us-east-1
Period: 2025-02-01 to 2025-02-23

CRITICAL FINDINGS (Immediate Action Required):
[CRIT-001] AttackSequence:EC2/CompromisedInstanceGroup
  - Instances: i-0abc123def, i-0def456abc
  - Attack Chain: Credential theft -> Persistence -> Crypto mining
  - First Signal: 2025-02-15T08:23:00Z
  - Duration: 4 hours across 3 stages
  - Status: Auto-isolated via Lambda

HIGH FINDINGS:
[HIGH-001] UnauthorizedAccess:IAMUser/MaliciousIPCaller
  - Principal: arn:aws:iam::123456789012:user/ci-deploy
  - Source IP: 198.51.100.42 (Tor exit node)
  - API Calls: 47 calls to ec2:RunInstances
  - Status: Access key deactivated

[HIGH-002] CryptoCurrency:Runtime/BitcoinTool.B
  - Resource: ECS Task arn:aws:ecs:us-east-1:123456789012:task/cluster/task-id
  - Image: 123456789012.dkr.ecr.us-east-1.amazonaws.com/app:v2.1
  - Process: /tmp/.hidden/xmrig --pool stratum+tcp://pool.example.com:3333
  - Status: Task stopped, image quarantined

STATISTICS:
  Total Findings: 23
  Critical: 1 | High: 3 | Medium: 8 | Low: 11
  Auto-Remediated: 4
  Pending Investigation: 2
```
