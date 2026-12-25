---
name: investigacion-forense-en-la-nube
description: Recopile y analice evidencia forense en la nube utilizando AWS CLI, Azure CLI o gcloud para crear instantáneas de volúmenes, capturar metadatos de instancias y configuraciones de grupos de seguridad, y preservar registros nativos de la nube (CloudTrail, Activity Log, Audit Log). Úsese al investigar una presunta brecha en AWS, Azure o GCP, rastrear accesos no autorizados mediante registros de API o analizar una máquina virtual, contenedor o función sin servidor comprometida.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forense
- forense-en-la-nube
- aws
- azure
- gcp
- respuesta-a-incidentes
- analisis-de-registros
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1005
- T1074
- T1119
- T1070
- T1078.004
---

# Investigación forense en la nube

## Cuándo utilizarlo

- Al investigar una brecha de seguridad en entornos en la nube de AWS, Azure o GCP.
- Para recopilar evidencia volátil y no volátil desde la infraestructura en la nube.
- Al rastrear accesos no autorizados mediante los registros de API de servicios en la nube.
- Durante la respuesta a incidentes que requiera preservar evidencia basada en la nube.
- Para analizar máquinas virtuales, contenedores o funciones sin servidor comprometidas.

## Requisitos previos

- Acceso administrativo a la cuenta en la nube bajo investigación.
- AWS CLI, Azure CLI o gcloud CLI configurados con los permisos apropiados.
- Comprensión del registro nativo de la nube (CloudTrail, Activity Log, Audit Log).
- Estación de trabajo forense con los SDK de nube instalados.
- Conocimiento de servicios de IAM, redes y cómputo en la nube de destino.
- Procedimientos de preservación de evidencia para entornos en la nube.

## Flujo de trabajo

### Paso 1: Preservar la evidencia en la nube y establecer el alcance

```bash
# === AWS Evidence Preservation ===
# Snapshot compromised EC2 instance volumes
INSTANCE_ID="i-0abc123def456789"
VOLUME_IDS=$(aws ec2 describe-instances --instance-ids $INSTANCE_ID \
   --query 'Reservations[].Instances[].BlockDeviceMappings[].Ebs.VolumeId' --output text)

for vol in $VOLUME_IDS; do
   aws ec2 create-snapshot --volume-id $vol \
      --description "Forensic snapshot - Case 2024-001 - $(date -u)" \
      --tag-specifications "ResourceType=snapshot,Tags=[{Key=Case,Value=2024-001},{Key=Evidence,Value=true}]"
done

# Capture instance metadata
aws ec2 describe-instances --instance-ids $INSTANCE_ID \
   > /cases/case-2024-001/cloud/instance_metadata.json

# Capture security group rules
aws ec2 describe-security-groups --group-ids $(aws ec2 describe-instances \
   --instance-ids $INSTANCE_ID --query 'Reservations[].Instances[].SecurityGroups[].GroupId' --output text) \
   > /cases/case-2024-001/cloud/security_groups.json

# Capture network interfaces
aws ec2 describe-network-interfaces --filters "Name=attachment.instance-id,Values=$INSTANCE_ID" \
   > /cases/case-2024-001/cloud/network_interfaces.json

# Isolate the instance (replace security group with forensic isolation SG)
aws ec2 modify-instance-attribute --instance-id $INSTANCE_ID \
   --groups sg-forensic-isolation

# === Azure Evidence Preservation ===
# Snapshot a compromised VM disk
az snapshot create --resource-group forensics-rg \
   --name "case-2024-001-osdisk-snapshot" \
   --source "/subscriptions/SUB_ID/resourceGroups/RG/providers/Microsoft.Compute/disks/vm-osdisk"

# === GCP Evidence Preservation ===
gcloud compute disks snapshot compromised-disk \
   --snapshot-names="case-2024-001-forensic" \
   --zone=us-central1-a
```

### Paso 2: Recopilar registros de API y acceso en la nube

```bash
# === AWS CloudTrail Logs ===
# Download CloudTrail events for the investigation period
aws cloudtrail lookup-events \
   --start-time "2024-01-15T00:00:00Z" \
   --end-time "2024-01-20T23:59:59Z" \
   --max-results 1000 \
   > /cases/case-2024-001/cloud/cloudtrail_events.json

# Filter for specific user activity
aws cloudtrail lookup-events \
   --lookup-attributes AttributeKey=Username,AttributeValue=compromised-user \
   --start-time "2024-01-15T00:00:00Z" \
   > /cases/case-2024-001/cloud/user_activity.json

# Download S3 access logs
aws s3 sync s3://my-cloudtrail-bucket/AWSLogs/ /cases/case-2024-001/cloud/cloudtrail_s3/

# Query CloudTrail with Athena for large-scale analysis
aws athena start-query-execution \
   --query-string "SELECT eventTime, eventName, userIdentity.arn, sourceIPAddress, errorCode
                   FROM cloudtrail_logs
                   WHERE eventTime BETWEEN '2024-01-15' AND '2024-01-20'
                   AND sourceIPAddress NOT IN ('10.0.0.0/8')
                   ORDER BY eventTime" \
   --result-configuration OutputLocation=s3://forensics-bucket/athena-results/

# === AWS VPC Flow Logs ===
aws logs filter-log-events \
   --log-group-name "vpc-flow-logs" \
   --start-time $(date -d "2024-01-15" +%s000) \
   --end-time $(date -d "2024-01-20" +%s000) \
   --filter-pattern "ACCEPT" \
   > /cases/case-2024-001/cloud/vpc_flow_logs.json

# === Azure Activity Log ===
az monitor activity-log list \
   --start-time "2024-01-15T00:00:00Z" \
   --end-time "2024-01-20T23:59:59Z" \
   --output json > /cases/case-2024-001/cloud/azure_activity.json

# === GCP Audit Logs ===
gcloud logging read 'logName="projects/PROJECT_ID/logs/cloudaudit.googleapis.com%2Factivity"
   AND timestamp>="2024-01-15T00:00:00Z"
   AND timestamp<="2024-01-20T23:59:59Z"' \
   --format=json > /cases/case-2024-001/cloud/gcp_audit.json
```

### Paso 3: Analizar patrones de IAM y acceso

```bash
# Analyze compromised credentials usage
python3 << 'PYEOF'
import json
from collections import defaultdict

with open('/cases/case-2024-001/cloud/cloudtrail_events.json') as f:
    data = json.load(f)

# Analyze by source IP
ip_events = defaultdict(list)
error_events = []
critical_actions = []

for event in data.get('Events', []):
    ct = json.loads(event.get('CloudTrailEvent', '{}'))
    source_ip = ct.get('sourceIPAddress', 'Unknown')
    event_name = ct.get('eventName', 'Unknown')
    user_arn = ct.get('userIdentity', {}).get('arn', 'Unknown')
    error = ct.get('errorCode')
    timestamp = ct.get('eventTime', '')

    ip_events[source_ip].append(event_name)

    if error:
        error_events.append({'time': timestamp, 'action': event_name, 'error': error, 'ip': source_ip})

    # Flag critical actions
    critical = ['CreateUser', 'CreateAccessKey', 'AttachUserPolicy', 'CreateRole',
                'PutBucketPolicy', 'StopLogging', 'DeleteTrail', 'CreateKeyPair',
                'RunInstances', 'AuthorizeSecurityGroupIngress']
    if event_name in critical:
        critical_actions.append({'time': timestamp, 'action': event_name, 'user': user_arn, 'ip': source_ip})

print("=== SOURCE IP ANALYSIS ===")
for ip, events in sorted(ip_events.items(), key=lambda x: len(x[1]), reverse=True):
    print(f"  {ip}: {len(events)} events ({len(set(events))} unique actions)")

print(f"\n=== ACCESS ERRORS ({len(error_events)} total) ===")
for e in error_events[:10]:
    print(f"  [{e['time']}] {e['action']} -> {e['error']} from {e['ip']}")

print(f"\n=== CRITICAL ACTIONS ({len(critical_actions)} total) ===")
for a in critical_actions:
    print(f"  [{a['time']}] {a['action']} by {a['user']} from {a['ip']}")
PYEOF
```

### Paso 4: Adquirir y analizar la imagen de disco de la VM

```bash
# Create a forensic analysis instance from the snapshot
SNAPSHOT_ID="snap-0abc123def456789"

# Create volume from snapshot in isolated forensic VPC
FORENSIC_VOL=$(aws ec2 create-volume --snapshot-id $SNAPSHOT_ID \
   --availability-zone us-east-1a \
   --tag-specifications "ResourceType=volume,Tags=[{Key=Case,Value=2024-001}]" \
   --query 'VolumeId' --output text)

# Attach to forensic analysis instance (read-only mount)
aws ec2 attach-volume --volume-id $FORENSIC_VOL \
   --instance-id i-forensic-workstation \
   --device /dev/xvdf

# On the forensic instance, mount read-only
sudo mount -o ro /dev/xvdf1 /mnt/evidence

# Perform standard disk forensics on the mounted volume
# Extract logs, analyze file system, check for persistence
ls /mnt/evidence/var/log/
cp -r /mnt/evidence/var/log/ /cases/case-2024-001/cloud/vm_logs/
cp -r /mnt/evidence/etc/crontab /cases/case-2024-001/cloud/persistence/
cp -r /mnt/evidence/home/*/.ssh/ /cases/case-2024-001/cloud/ssh_keys/
cp -r /mnt/evidence/home/*/.bash_history /cases/case-2024-001/cloud/bash_history/
```

### Paso 5: Generar el informe forense en la nube

```bash
# Compile findings into structured report
python3 << 'PYEOF'
report = """
CLOUD FORENSICS INVESTIGATION REPORT
======================================
Case: 2024-001
Cloud Provider: AWS (Account: 123456789012)
Region: us-east-1
Investigation Period: 2024-01-15 to 2024-01-20

EVIDENCE PRESERVED:
- EC2 Instance Snapshot: snap-0abc123def456789 (i-0abc123def456789)
- CloudTrail Logs: 2024-01-15 to 2024-01-20
- VPC Flow Logs: 2024-01-15 to 2024-01-20
- Instance Metadata: captured and hashed
- Security Group Configuration: captured at time of isolation

FINDINGS:
1. Initial Access:
   - Compromised IAM access key AKIA... used from IP 203.0.113.45
   - First unauthorized API call: 2024-01-15 14:32:00 UTC
   - IP geolocation: Foreign jurisdiction (not company IP range)

2. Persistence:
   - New IAM user 'backup-admin' created with AdministratorAccess
   - New access key pair generated for backup-admin
   - SSH key added to EC2 instance authorized_keys

3. Lateral Movement:
   - S3 bucket policies modified to allow public access
   - Security group rules modified to allow SSH from 0.0.0.0/0
   - 3 additional EC2 instances launched for crypto-mining

4. Data Exfiltration:
   - S3 bucket 'company-confidential' accessed 234 times
   - 12 GB of data downloaded via GetObject API calls
   - Data transferred to external IP 185.x.x.x

5. Anti-Forensics:
   - CloudTrail logging disabled at 2024-01-18 03:00 UTC
   - CloudWatch log groups deleted

RECOMMENDATIONS:
- Rotate all IAM credentials immediately
- Enable MFA on all accounts
- Restore CloudTrail logging
- Review and restrict S3 bucket policies
- Implement GuardDuty for continuous monitoring
"""

with open('/cases/case-2024-001/cloud/cloud_forensics_report.txt', 'w') as f:
    f.write(report)
print(report)
PYEOF
```

## Conceptos clave

| Concepto | Descripción |
|----------|-------------|
| Registro de API en la nube | Registros de servicio que documentan todas las llamadas API (CloudTrail, Activity Log, Audit Log). |
| Instantáneas de volumen | Copias puntuales de los volúmenes de disco en la nube para preservación forense. |
| VPC Flow Logs | Registros de metadatos de tráfico de red que muestran origen, destino y acción. |
| Compromiso de credenciales IAM | Uso no autorizado de claves de acceso, tokens o roles asumidos. |
| Metadatos de instancia | Datos de configuración de EC2/VM que incluyen ajustes de red, almacenamiento y seguridad. |
| Responsabilidad compartida | El proveedor asegura la infraestructura; el cliente asegura los datos y el acceso. |
| Volatilidad de la evidencia | Los recursos en la nube pueden terminarse; la evidencia debe preservarse rápidamente. |
| Artefactos multirregión | Los ataques pueden abarcar múltiples regiones, requiriendo recopilación de registros entre regiones. |

## Herramientas y sistemas

| Herramienta | Propósito |
|-------------|-----------|
| AWS CLI | Interfaz de línea de comandos para interactuar con servicios de AWS y recopilar registros. |
| CloudTrail | Servicio de registro de llamadas API de AWS para investigación y auditoría. |
| Azure Monitor | Plataforma de registro y diagnóstico de Azure. |
| GCP Cloud Logging | Servicio de registro de auditoría y acceso de Google Cloud. |
| Athena | Servicio de consultas SQL sin servidor de AWS para analizar registros de CloudTrail a escala. |
| Prowler | Herramienta de código abierto para evaluación de seguridad y recopilación forense en AWS. |
| ScoutSuite | Herramienta de auditoría de seguridad multinube. |
| CADO Response | Plataforma nativa en la nube de informática forense y respuesta a incidentes. |

## Escenarios comunes

**Escenario 1: Claves de acceso IAM comprometidas**
Identifique la clave comprometida en CloudTrail, rastree todas las llamadas API realizadas con ella, determine las IP de origen y acciones ejecutadas, verifique mecanismos de persistencia (nuevos usuarios, roles, claves), revoque las credenciales comprometidas y evalúe el alcance del acceso a datos.

**Escenario 2: Cryptojacking en instancias EC2**
Detecte el lanzamiento no autorizado de instancias en CloudTrail, cree instantáneas de las instancias de minería para análisis, examine cambios en los grupos de seguridad que permitieron comunicación C2, identifique el vector de acceso inicial (claves robadas, SSRF) y calcule los costos de recursos incurridos.

**Escenario 3: Brecha de datos en S3**
Analice los registros de acceso a S3 y CloudTrail en busca de eventos `GetObject`/`PutBucketPolicy`, identifique quién modificó las políticas del bucket para permitir acceso público, determine el alcance de la exposición de datos, verifique descargas desde IP no autorizadas y evalúe requisitos de notificación regulatoria.

**Escenario 4: Escape de contenedor en EKS/AKS/GKE**
Recopile los registros de auditoría de Kubernetes y del proveedor de nube, analice eventos de creación de pods en busca de intentos de escalada de privilegios, examine registros a nivel de nodo para evidencia de escape de contenedor, verifique accesos no autorizados al servicio de metadatos en la nube (`169.254.169.254`) y rastree el movimiento lateral hacia APIs de la nube.

## Formato de salida

```
Cloud Forensics Summary:
  Cloud: AWS (us-east-1) Account: 123456789012
  Investigation: 2024-01-15 to 2024-01-20
  Incident Type: IAM Credential Compromise + Data Exfiltration

  Evidence Collected:
    EBS Snapshots:    3 volumes preserved
    CloudTrail Events: 12,456 (1,234 from attacker IP)
    VPC Flow Logs:    45,678 records
    S3 Access Logs:   2,345 entries

  Attack Timeline:
    2024-01-15 14:32 - Compromised access key first used from 203.0.113.45
    2024-01-15 14:45 - New IAM user created with admin privileges
    2024-01-16 02:00 - S3 bucket policy modified (public access enabled)
    2024-01-16 03:00 - 12 GB downloaded from company-confidential bucket
    2024-01-18 03:00 - CloudTrail logging disabled

  Impact Assessment:
    Data Exposed: 12 GB from 3 S3 buckets
    Resources Created: 3 EC2 instances (crypto mining)
    Estimated Cost: $4,500 in unauthorized compute
```
