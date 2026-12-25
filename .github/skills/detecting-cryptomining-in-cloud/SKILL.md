---
name: deteccion-de-criptomineria-en-la-nube
description: 'Esta habilidad enseña a los equipos de seguridad cómo detectar y responder a operaciones no autorizadas de minería de criptomonedas en entornos en la nube. Cubre la identificación de indicadores de criptominería mediante anomalías en el uso de cómputo, patrones de tráfico de red hacia pools de minería, hallazgos CryptoCurrency de GuardDuty y monitoreo de procesos en tiempo de ejecución en cargas de trabajo de EC2, ECS, EKS y Azure Automation.'
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- deteccion-de-criptomineria
- abuso-de-la-nube
- secuestro-de-recursos
- guardduty-crypto
- anomalia-de-costos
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
mitre_f3:
  tactics:
  - initial-access
  - resource-development
  - monetization
  techniques:
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: T1586.003
    name: 'Compromise Accounts: Cloud Accounts'
    tactic: resource-development
    source: attack
  - id: T1583.003
    name: 'Acquire Infrastructure: Virtual Private Network or Server'
    tactic: resource-development
    source: attack
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
---

# Detección de criptominería en la nube

## Cuándo usarlo

- Cuando las alertas de facturación en la nube indiquen picos inesperados en los costos de cómputo
- Cuando GuardDuty genere tipos de hallazgos `CryptoCurrency` o `Impact`
- Al investigar credenciales de IAM comprometidas que podrían usarse para lanzar instancias de minería
- Al monitorear cargas de trabajo de contenedores en busca de ejecución de procesos no autorizados
- Al establecer controles de detección proactivos contra ataques de secuestro de recursos

**No usar** para operaciones legítimas de minería de criptomonedas, detección de minería fuera de la nube en hardware físico ni análisis general de malware no relacionado con la minería.

## Requisitos previos

- Amazon GuardDuty habilitado con Runtime Monitoring para EC2, ECS y EKS
- CloudWatch o Azure Monitor configurado para alertas de utilización de cómputo
- VPC Flow Logs habilitados para análisis de tráfico de red hacia IPs de pools de minería
- AWS Cost Anomaly Detection o alertas de Azure Cost Management configuradas

## Flujo de trabajo

### Paso 1: Establecer detección a través de múltiples señales

Implemente la detección en cuatro categorías de señales: anomalías de costos, utilización de cómputo, tráfico de red y procesos en tiempo de ejecución.

```bash
# AWS Cost Anomaly Detection
aws ce create-anomaly-monitor \
  --anomaly-monitor '{
    "MonitorName": "EC2CostSpike",
    "MonitorType": "DIMENSIONAL",
    "MonitorDimension": "SERVICE"
  }'

aws ce create-anomaly-subscription \
  --anomaly-subscription '{
    "SubscriptionName": "CryptoMiningAlert",
    "MonitorArnList": ["arn:aws:ce::123456789012:anomalymonitor/monitor-id"],
    "Subscribers": [{"Address": "security@company.com", "Type": "EMAIL"}],
    "Threshold": 50.0,
    "Frequency": "IMMEDIATE"
  }'

# CloudWatch alarm for CPU utilization spike
aws cloudwatch put-metric-alarm \
  --alarm-name HighCPUUtilization \
  --namespace AWS/EC2 \
  --metric-name CPUUtilization \
  --statistic Average \
  --period 300 \
  --threshold 90 \
  --comparison-operator GreaterThanThreshold \
  --evaluation-periods 3 \
  --alarm-actions "arn:aws:sns:us-east-1:123456789012:security-alerts"
```

### Paso 2: Monitorear hallazgos CryptoCurrency de GuardDuty

Configure alertas para los hallazgos de GuardDuty específicos de la actividad de minería de criptomonedas en cargas de trabajo EC2, ECS y EKS.

Tipos de hallazgos clave de GuardDuty para criptominería:
- `CryptoCurrency:EC2/BitcoinTool.B` - Conexiones de red a dominios relacionados con criptomonedas
- `CryptoCurrency:Runtime/BitcoinTool.B` - Detección en tiempo de ejecución de procesos de minería
- `Impact:EC2/BitcoinTool.B` - Instancia EC2 comunicándose con pools de minería de Bitcoin conocidos
- `Impact:Runtime/CryptoMinerExecuted` - Ejecución de binario de criptominería detectada por el agente en tiempo de ejecución

```bash
# EventBridge rule for cryptocurrency findings
aws events put-rule \
  --name CryptoMiningDetection \
  --event-pattern '{
    "source": ["aws.guardduty"],
    "detail-type": ["GuardDuty Finding"],
    "detail": {
      "type": [
        {"prefix": "CryptoCurrency:"},
        {"prefix": "Impact:EC2/BitcoinTool"},
        {"prefix": "Impact:Runtime/CryptoMiner"}
      ]
    }
  }'

# Auto-remediation Lambda for crypto findings
aws events put-targets \
  --rule CryptoMiningDetection \
  --targets '[{
    "Id": "CryptoAutoRemediate",
    "Arn": "arn:aws:lambda:us-east-1:123456789012:function/crypto-remediate"
  }]'
```

### Paso 3: Analizar tráfico de red para conexiones a pools de minería

Monitoree VPC Flow Logs y consultas DNS para detectar conexiones a pools de minería de criptomonedas conocidos que operan en puertos comunes (3333, 4444, 5555, 8333, 9999, 14444).

```kql
// Sentinel KQL query for mining pool connections
AzureNetworkAnalytics_CL
| where TimeGenerated > ago(24h)
| where DestPort_d in (3333, 4444, 5555, 8333, 9999, 14444, 14433, 45700)
| summarize ConnectionCount = count(), BytesSent = sum(BytesSent_d)
            by SrcIP_s, DestIP_s, DestPort_d, bin(TimeGenerated, 1h)
| where ConnectionCount > 10
| project TimeGenerated, SrcIP_s, DestIP_s, DestPort_d, ConnectionCount, BytesSent
```

```bash
# AWS Athena query for VPC Flow Logs mining pool detection
cat << 'EOF' > mining-detection.sql
SELECT srcaddr, dstaddr, dstport, protocol,
       COUNT(*) as connection_count,
       SUM(bytes) as total_bytes
FROM vpc_flow_logs
WHERE dstport IN (3333, 4444, 5555, 8333, 9999, 14444)
  AND action = 'ACCEPT'
  AND start >= date_add('hour', -24, now())
GROUP BY srcaddr, dstaddr, dstport, protocol
HAVING COUNT(*) > 10
ORDER BY connection_count DESC
EOF
```

### Paso 4: Detectar minería en entornos de contenedores

Monitoree las definiciones de tareas de ECS y los despliegues de pods de EKS en busca de imágenes de contenedores de minería conocidas y ejecución sospechosa de procesos.

```bash
# Check for recently registered ECS task definitions with suspicious images
aws ecs list-task-definitions --sort DESC --max-items 50 | \
  jq -r '.taskDefinitionArns[]' | while read arn; do
    aws ecs describe-task-definition --task-definition "$arn" \
      --query 'taskDefinition.containerDefinitions[*].[name,image]' --output text
  done

# Known malicious mining images to watch for:
# - Images with high pull counts from unknown registries
# - Images containing xmrig, cpuminer, minergate, or ccminer binaries
# - Images with entrypoint pointing to /tmp/.hidden or /dev/shm paths

# Monitor CloudTrail for suspicious ECS/EKS activity
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=RegisterTaskDefinition \
  --start-time $(date -d '-24 hours' +%Y-%m-%dT%H:%M:%S) \
  --query 'Events[*].[EventName,Username,EventTime]'
```

### Paso 5: Responder y contener la actividad de minería

Ejecute acciones inmediatas de contención cuando se confirme la minería, preservando la evidencia forense antes de finalizar las cargas de trabajo maliciosas.

```python
# Auto-remediation Lambda for cryptomining incidents
import boto3
import json

def lambda_handler(event, context):
    finding = event['detail']
    resource_type = finding['resource']['resourceType']

    if resource_type == 'Instance':
        instance_id = finding['resource']['instanceDetails']['instanceId']
        ec2 = boto3.client('ec2')

        # Snapshot EBS volumes for forensics before isolation
        volumes = ec2.describe_instances(InstanceIds=[instance_id])
        for reservation in volumes['Reservations']:
            for instance in reservation['Instances']:
                for vol in instance['BlockDeviceMappings']:
                    volume_id = vol['Ebs']['VolumeId']
                    ec2.create_snapshot(
                        VolumeId=volume_id,
                        Description=f'Forensic snapshot - crypto mining - {instance_id}',
                        TagSpecifications=[{
                            'ResourceType': 'snapshot',
                            'Tags': [{'Key': 'Incident', 'Value': 'CryptoMining'},
                                     {'Key': 'SourceInstance', 'Value': instance_id}]
                        }]
                    )

        # Disable API termination protection if set by attacker
        ec2.modify_instance_attribute(
            InstanceId=instance_id,
            DisableApiTermination={'Value': False}
        )

        # Isolate instance with empty security group
        vpc_id = finding['resource']['instanceDetails']['networkInterfaces'][0]['vpcId']
        isolation_sg = ec2.create_security_group(
            GroupName=f'crypto-isolation-{instance_id}',
            Description='Cryptomining isolation - no traffic allowed',
            VpcId=vpc_id
        )
        # Revoke default egress rule
        ec2.revoke_security_group_egress(
            GroupId=isolation_sg['GroupId'],
            IpPermissions=[{'IpProtocol': '-1', 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}]
        )
        ec2.modify_instance_attribute(
            InstanceId=instance_id,
            Groups=[isolation_sg['GroupId']]
        )

        return {'status': 'contained', 'instance': instance_id}
```

### Paso 6: Rastrear el vector de acceso inicial

Investigue los registros de CloudTrail para determinar cómo el atacante obtuvo acceso para desplegar cargas de trabajo de minería. Los vectores comunes incluyen credenciales IAM comprometidas, claves de acceso expuestas y ataques a la cadena de suministro a través de imágenes de contenedores.

```bash
# Trace the initial access for the compromised identity
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=compromised-user \
  --start-time 2025-02-01T00:00:00Z \
  --query 'Events[?EventName==`ConsoleLogin` || EventName==`GetSessionToken`].[EventTime,SourceIPAddress,EventName]' \
  --output table

# Check for RunInstances calls in unusual regions
for region in $(aws ec2 describe-regions --query 'Regions[*].RegionName' --output text); do
  count=$(aws cloudtrail lookup-events \
    --region $region \
    --lookup-attributes AttributeKey=EventName,AttributeValue=RunInstances \
    --start-time $(date -d '-7 days' +%Y-%m-%dT%H:%M:%S) \
    --query 'Events | length(@)')
  if [ "$count" -gt 0 ]; then
    echo "Region: $region - RunInstances calls: $count"
  fi
done
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| Cryptojacking | Uso no autorizado de recursos de cómputo en la nube para minar criptomonedas, típicamente Monero (XMR) debido a su algoritmo favorable a CPU |
| Protocolo Stratum | Protocolo de comunicación de pools de minería que opera en los puertos TCP 3333, 4444 o personalizados, identificable en los registros de flujo de red |
| XMRig | Software de minería de Monero de código abierto encontrado comúnmente en ataques de cryptojacking, a menudo desplegado como binario oculto en contenedores |
| Protección contra terminación de API | Atributo de EC2 que los atacantes habilitan para evitar que los equipos de seguridad terminen rápidamente las instancias de minería comprometidas |
| Cost Anomaly Detection | Servicio de AWS que utiliza aprendizaje automático para identificar patrones de gasto inusuales que pueden indicar uso no autorizado de recursos |
| Runtime Monitoring | Capacidad de GuardDuty que despliega agentes para detectar actividad a nivel de proceso, incluyendo la ejecución de binarios de criptominería |
| Attack Sequence | Hallazgo de GuardDuty Extended Threat Detection que correlaciona robo de credenciales, despliegue de infraestructura y ejecución de minería en un único evento crítico |

## Herramientas y sistemas

- **Amazon GuardDuty**: Detecta minería de criptomonedas mediante análisis de tráfico de red, consultas DNS y monitoreo de procesos en tiempo de ejecución
- **AWS Cost Anomaly Detection**: Servicio basado en aprendizaje automático que identifica aumentos inesperados de costos por el despliegue de instancias de minería
- **VPC Flow Logs**: Metadatos de tráfico de red que muestran conexiones a direcciones IP y puertos de pools de minería
- **Falco**: Herramienta de seguridad en tiempo de ejecución de código abierto para detectar ejecución de procesos de criptominería en contenedores
- **Amazon Detective**: Herramienta de investigación basada en grafos para rastrear la ruta de ataque desde el acceso inicial hasta el despliegue de la minería

## Escenarios comunes

### Escenario: Credenciales de IAM comprometidas utilizadas para minería EC2 a gran escala

**Contexto**: Credenciales de IAM expuestas en un repositorio público de GitHub se utilizan para lanzar 200 instancias GPU en 8 regiones de AWS en 10 minutos. El atacante habilita la protección contra terminación por API y deshabilita CloudTrail en cada región.

**Enfoque**:
1. AWS Cost Anomaly Detection activa una alerta inmediata por más de \$15,000 de gasto por hora en EC2
2. GuardDuty genera los hallazgos `Stealth:IAMUser/CloudTrailLoggingDisabled` y `CryptoCurrency:EC2/BitcoinTool.B`
3. Desactivar inmediatamente la clave de acceso IAM comprometida
4. Volver a habilitar CloudTrail en todas las regiones afectadas para restaurar la visibilidad
5. Deshabilitar la protección contra terminación por API en las 200 instancias y terminarlas
6. Crear instantáneas forenses de instancias representativas antes de la terminación
7. Revisar el historial de commits de GitHub para identificar y eliminar las credenciales expuestas
8. Implementar reglas de AWS Config que impidan deshabilitar CloudTrail y exijan IMDSv2

**Errores comunes**: No verificar todas las regiones de AWS en busca de instancias de minería deja mineros activos ejecutándose en regiones pasadas por alto. No deshabilitar la protección contra terminación de API antes de intentar detener las instancias desperdicia tiempo de respuesta.

## Formato de salida

```
Cryptomining Incident Response Report
=======================================
Incident ID: INC-2025-0223-CRYPTO
Detection Time: 2025-02-23T14:23:00Z
Containment Time: 2025-02-23T14:41:00Z (18 minutes)

INITIAL ACCESS:
  Vector: Exposed IAM access key in public GitHub repository
  Credential: AKIAIOSFODNN7EXAMPLE (user: ci-deploy)
  First Malicious Activity: 2025-02-23T14:12:00Z

IMPACT:
  Instances Launched: 200 (p3.2xlarge GPU instances)
  Regions Affected: 8 (us-east-1, us-west-2, eu-west-1, eu-central-1, ...)
  Estimated Cost: $4,200 (18 minutes at $15,400/hour)
  Mining Pool: stratum+tcp://pool.supportxmr.com:3333
  Cryptocurrency: Monero (XMR)

DETECTION SIGNALS:
  [14:15] GuardDuty: Stealth:IAMUser/CloudTrailLoggingDisabled (HIGH)
  [14:18] Cost Anomaly: EC2 spend 4,200% above baseline
  [14:23] GuardDuty: CryptoCurrency:EC2/BitcoinTool.B (HIGH) x 200

CONTAINMENT ACTIONS:
  [14:25] IAM access key AKIAIOSFODNN7EXAMPLE deactivated
  [14:30] CloudTrail re-enabled in all 8 regions
  [14:35] API termination protection disabled on 200 instances
  [14:41] All 200 instances terminated

REMEDIATION:
  - Compromised access key deleted
  - GitHub repository secret scanning enabled
  - AWS Config rule deployed: cloudtrail-enabled (auto-remediate)
  - SCP deployed: deny ec2:RunInstances for GPU instance types without approval
```
