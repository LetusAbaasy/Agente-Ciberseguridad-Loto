---
name: performing-cloud-native-threat-hunting-with-aws-detective
description: Investigar incidentes de seguridad de AWS mediante los grafos de comportamiento de Amazon Detective,
  creados a partir de CloudTrail, VPC Flow Logs, GuardDuty y registros de auditoría de EKS, para rastrear
  cronologías de entidades y crear perfiles de usuarios IAM, roles, instancias EC2 y direcciones IP en busca de
  movimiento lateral. Utilícelo al clasificar hallazgos de GuardDuty, investigar un presunto compromiso de AWS
  o reconstruir la cronología de actividad de un atacante entre cuentas AWS.
domain: cybersecurity
subdomain: cloud-security
tags:
- aws-detective
- threat-hunting
- cloud-security
- guardduty
- behavior-graph
- aws
- iam
- ec2
- incident-investigation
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

# Caza de amenazas nativa de la nube con AWS Detective

## Descripción general

AWS Detective recopila y analiza automáticamente datos de registro de AWS CloudTrail, VPC Flow Logs, hallazgos de GuardDuty y registros de auditoría de EKS para crear grafos de comportamiento interactivos. Estos grafos permiten a los analistas de seguridad investigar entidades (usuarios IAM, roles, direcciones IP e instancias EC2) a lo largo del tiempo, identificar llamadas API anómalas, detectar movimiento lateral entre cuentas y correlacionar hallazgos de GuardDuty en narrativas de ataque coherentes, todo ello sin analizar manualmente los registros.

## Requisitos previos

- Cuenta AWS con Detective habilitado (requiere que GuardDuty esté activo durante más de 48 horas)
- AWS CLI v2 configurado con permisos IAM adecuados (`detective:*`, `guardduty:List*`)
- Python 3.9+ con boto3
- Política IAM: `AmazonDetectiveFullAccess` o una política personalizada con `detective:SearchGraph`, `detective:GetInvestigation` y `detective:ListIndicators`

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| **Grafo de comportamiento** | Estructura de datos que vincula registros de CloudTrail, VPC Flow, GuardDuty y EKS para una cuenta o región |
| **Entidad** | Objeto investigable: usuario IAM, rol IAM, instancia EC2, dirección IP, bucket S3 o clúster EKS |
| **Grupo de hallazgos** | Conjunto correlacionado de hallazgos de GuardDuty vinculados a la misma campaña de ataque |
| **Perfil de entidad** | Cronología de llamadas API, conexiones de red y acceso a recursos de una entidad específica |
| **Ámbito temporal** | Ventana de investigación (24 h por defecto, máximo de 1 año) para el análisis de comportamiento |

## Pasos

### Paso 1: Enumerar los grafos de comportamiento disponibles

```bash
aws detective list-graphs --output table
```


### Paso 2: Investigar un usuario IAM sospechoso

```bash
# Get entity profile for an IAM user
aws detective get-investigation \
  --graph-arn arn:aws:detective:us-east-1:123456789012:graph:a1b2c3d4 \
  --investigation-id 000000000000000000001
```


### Paso 3: Buscar entidades mediante programación

```python
#!/usr/bin/env python3
"""Search AWS Detective for suspicious entities."""
import boto3
import json
from datetime import datetime, timedelta

detective = boto3.client('detective')

def list_behavior_graphs():
    """List all Detective behavior graphs."""
    response = detective.list_graphs()
    return response.get('GraphList', [])

def get_investigation_indicators(graph_arn, investigation_id, max_results=50):
    """Get indicators for a specific investigation."""
    response = detective.list_indicators(
        GraphArn=graph_arn,
        InvestigationId=investigation_id,
        MaxResults=max_results
    )
    return response.get('Indicators', [])

def investigate_guardduty_findings(graph_arn):
    """List high-severity investigations correlated by Detective."""
    response = detective.list_investigations(
        GraphArn=graph_arn,
        FilterCriteria={
            'Severity': {'Value': 'CRITICAL'},
            'Status': {'Value': 'RUNNING'}
        },
        MaxResults=20
    )

    for investigation in response.get('InvestigationDetails', []):
        print(f"Investigation: {investigation['InvestigationId']}")
        print(f"  Entity: {investigation['EntityArn']}")
        print(f"  Status: {investigation['Status']}")
        print(f"  Severity: {investigation['Severity']}")
        print(f"  Created: {investigation['CreatedTime']}")
        print()

if __name__ == "__main__":
    graphs = list_behavior_graphs()
    for graph in graphs:
        print(f"Graph: {graph['Arn']}")
        investigate_guardduty_findings(graph['Arn'])
```


### Paso 4: Analizar grupos de hallazgos para identificar campañas de ataque

```bash
# List investigations with high severity
aws detective list-investigations \
  --graph-arn arn:aws:detective:us-east-1:123456789012:graph:a1b2c3d4 \
  --filter-criteria '{"Severity":{"Value":"HIGH"}}' \
  --max-results 10
```


### Paso 5: Comprobar los indicadores de una entidad

```bash
# Get indicators for a specific investigation
aws detective list-indicators \
  --graph-arn arn:aws:detective:us-east-1:123456789012:graph:a1b2c3d4 \
  --investigation-id 000000000000000000001 \
  --max-results 50
```


## Salida esperada

El comando `list-investigations` devuelve metadatos de la investigación:

```json
{
  "InvestigationDetails": [
    {
      "InvestigationId": "000000000000000000001",
      "Severity": "CRITICAL",
      "Status": "RUNNING",
      "State": "ACTIVE",
      "EntityArn": "arn:aws:iam::123456789012:user/suspicious-user",
      "EntityType": "IAM_USER",
      "CreatedTime": "2026-03-15T14:30:00Z"
    }
  ]
}
```


Los indicadores se recuperan por separado mediante `list-indicators` e incluyen tipos como `TTP_OBSERVED`, `IMPOSSIBLE_TRAVEL`, `FLAGGED_IP_ADDRESS`, `NEW_GEOLOCATION`, `NEW_ASO`, `NEW_USER_AGENT`, `RELATED_FINDING` y `RELATED_FINDING_GROUP`.

## Verificación

1. Confirme que el grafo de comportamiento contiene datos: `aws detective list-graphs` devuelve una lista no vacía
2. Valide que los resultados de la investigación contienen cronologías de entidades con secuencias de llamadas API
3. Compare los hallazgos de Detective con los registros sin procesar de CloudTrail para comprobar su exactitud
4. Verifique que las correlaciones de grupos de hallazgos coinciden con las conclusiones de la investigación manual
5. Confirme que las alertas automatizadas se activan para investigaciones de gravedad HIGH/CRITICAL
