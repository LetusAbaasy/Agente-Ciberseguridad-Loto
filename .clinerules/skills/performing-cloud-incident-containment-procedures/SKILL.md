---
name: performing-cloud-incident-containment-procedures
description: Ejecute la contenciÃ³n de incidentes nativos de la nube en AWS, Azure y GCP mediante las CLI de cada plataforma para revocar o deshabilitar credenciales IAM comprometidas, aislar recursos con grupos de seguridad y ACL de red, y preservar evidencias forenses mediante instantÃ¡neas. UtilÃ­celo al responder a un incidente de seguridad en la nube que requiera detener el movimiento lateral mientras se conserva la evidencia para investigaciones posteriores.
domain: cybersecurity
subdomain: incident-response
tags:
- cloud-security
- incident-containment
- aws
- azure
- gcp
- cloud-forensics
- credential-revocation
- network-isolation
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1021
d3fend_techniques:
- Restore Access
- Password Authentication
- Biometric Authentication
- Strong Password Policy
- Restore User Account Access
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---
# Procedimientos de contenciÃ³n de incidentes en la nube

## DescripciÃ³n general

La contenciÃ³n de incidentes en la nube requiere enfoques nativos de la nube que difieren significativamente de la respuesta tradicional en las instalaciones. Los procedimientos deben aprovechar controles especÃ­ficos de la plataforma, incluidos grupos de seguridad, polÃ­ticas IAM, ACL de red y aislamiento a nivel de servicio, para restringir recursos comprometidos mientras se conserva la evidencia forense. SegÃºn el Unit 42 Global Incident Response Report de 2025, responder a incidentes en la nube requiere comprender los modelos de responsabilidad compartida, la infraestructura efÃ­mera y las operaciones controladas por API. La contenciÃ³n eficaz implica revocar credenciales, aislar recursos, crear instantÃ¡neas de evidencia y ejecutar playbooks de respuesta automatizados.

## CuÃ¡ndo utilizarlo

- Al realizar evaluaciones de seguridad que impliquen procedimientos de contenciÃ³n de incidentes en la nube
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar actividades programadas de pruebas o auditorÃ­a de seguridad
- Al vÃ¡lidasr controles de seguridad mediante pruebas prÃ¡cticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de respuesta a incidentes
- Acceso a un entorno de pruebas o laboratorio para una ejecuciÃ³n segura
- Python 3.8+ con las dependencias requeridas instaladas
- AutorizaciÃ³n adecuada para cualquier actividad de prueba

## Procedimientos de contenciÃ³n de AWS

### 1. Contencion del compromiso de credenciales
```bash
# Disable compromised IAM user access keys
aws iam update-access-key --user-name compromised-user \
  --access-key-id AKIA... --status Inactive

# List and disable all access keys for user
aws iam list-access-keys --user-name compromised-user
aws iam delete-access-key --user-name compromised-user --access-key-id AKIA...

# Attach deny-all policy to compromised user
aws iam put-user-policy --user-name compromised-user \
  --policy-name DenyAll \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*"
    }]
  }'

# Revoke all active sessions for IAM role
aws iam put-role-policy --role-name compromised-role \
  --policy-name RevokeOldSessions \
  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "DateLessThan": {"aws:TokenIssueTime": "'$(date -u +%Y-%m-%dT%H:%M:%SZ)'"}
      }
    }]
  }'

# Invalidate temporary credentials by updating role trust policy
aws iam update-assume-role-policy --role-name compromised-role \
  --policy-document '{"Version":"2012-10-17","Statement":[]}'
```

### 2. Aislamiento de instancias EC2
```bash
# Create quarantine security group (no inbound, no outbound)
aws ec2 create-security-group --group-name quarantine-sg \
  --description "Quarantine - No traffic allowed" --vpc-id vpc-xxxxx

# Remove all rules from quarantine SG (default allows outbound)
aws ec2 revoke-security-group-egress --group-id sg-quarantine \
  --ip-permissions '[{"IpProtocol":"-1","FromPort":-1,"ToPort":-1,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'

# Take forensic snapshot BEFORE containment
aws ec2 create-snapshot --volume-id vol-xxxxx \
  --description "Forensic snapshot - IR Case 2025-001" \
  --tag-specifications 'ResourceType=snapshot,Tags=[{Key=IR-Case,Value=2025-001}]'

# Apply quarantine security group to compromised instance
aws ec2 modify-instance-attribute --instance-id i-xxxxx \
  --groups sg-quarantine

# Tag instance as compromised
aws ec2 create-tags --resources i-xxxxx \
  --tags Key=IR-Status,Value=Contained Key=IR-Case,Value=2025-001

# Capture memory (if SSM agent available)
aws ssm send-command --instance-ids i-xxxxx \
  --document-name "AWS-RunShellScript" \
  --parameters 'commands=["dd if=/dev/mem of=/tmp/memory.dump bs=1M"]'
```

### 3. Contencion de buckets S3
```bash
# Block all public access
aws s3api put-public-access-block --bucket compromised-bucket \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

# Apply deny policy to bucket
aws s3api put-bucket-policy --bucket compromised-bucket \
  --policy '{
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": "DenyAllExceptForensics",
      "Effect": "Deny",
      "NotPrincipal": {"AWS": "arn:aws:iam::ACCOUNT:role/IR-Forensics"},
      "Action": "s3:*",
      "Resource": ["arn:aws:s3:::compromised-bucket","arn:aws:s3:::compromised-bucket/*"]
    }]
  }'

# Enable versioning to preserve evidence
aws s3api put-bucket-versioning --bucket compromised-bucket \
  --versioning-configuration Status=Enabled

# Enable Object Lock for evidence preservation
aws s3api put-object-lock-configuration --bucket evidence-bucket \
  --object-lock-configuration '{
    "ObjectLockEnabled": "Enabled",
    "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 365}}
  }'
```

### 4. Contencion de funciones Lambda
```bash
# Set reserved concurrency to 0 (stops all invocations)
aws lambda put-function-concurrency --function-name compromised-function \
  --reserved-concurrent-executions 0

# Remove all event source mappings
aws lambda list-event-source-mappings --function-name compromised-function
aws lambda delete-event-source-mapping --uuid mapping-uuid
```

## Procedimientos de contenciÃ³n de Azure
### 1. Contencion de identidad
```powershell
# Revoke all user sessions
Revoke-AzureADUserAllRefreshToken -ObjectId "user-object-id"

# Disable user account
Set-AzureADUser -ObjectId "user-object-id" -AccountEnabled $false

# Reset user password
Set-AzureADUserPassword -ObjectId "user-object-id" -Password (
  ConvertTo-SecureString "TempP@ss!" -AsPlainText -Force
) -ForceChangePasswordNextLogin $true

# Block sign-in via Conditional Access (emergency policy)
# Create policy blocking user from all cloud apps

# Revoke Azure AD application consent
Remove-AzureADServiceAppRoleAssignment -ObjectId "sp-object-id" \
  -AppRoleAssignmentId "assignment-id"
```

### 2. Aislamiento de VM
```powershell
# Create Network Security Group with deny-all rules
$nsg = New-AzNetworkSecurityGroup -ResourceGroupName "rg" -Location "eastus" `
  -Name "quarantine-nsg" `
  -SecurityRules @(
    New-AzNetworkSecurityRuleConfig -Name "DenyAllInbound" -Protocol * `
      -Direction Inbound -Priority 100 -SourceAddressPrefix * `
      -SourcePortRange * -DestinationAddressPrefix * `
      -DestinationPortRange * -Access Deny,
    New-AzNetworkSecurityRuleConfig -Name "DenyAllOutbound" -Protocol * `
      -Direction Outbound -Priority 100 -SourceAddressPrefix * `
      -SourcePortRange * -DestinationAddressPrefix * `
      -DestinationPortRange * -Access Deny
  )

# Take disk snapshot for forensics
$vm = Get-AzVM -ResourceGroupName "rg" -Name "compromised-vm"
$snapshotConfig = New-AzSnapshotConfig -SourceUri $vm.StorageProfile.OsDisk.ManagedDisk.Id `
  -Location "eastus" -CreateOption Copy
New-AzSnapshot -ResourceGroupName "rg" -SnapshotName "forensic-snap" -Snapshot $snapshotConfig

# Apply quarantine NSG to VM NIC
$nic = Get-AzNetworkInterface -ResourceGroupName "rg" -Name "compromised-nic"
$nic.NetworkSecurityGroup = $nsg
Set-AzNetworkInterface -NetworkInterface $nic
```

### 3. Contencion de cuentas de almacenamiento
```powershell
# Remove network access
Update-AzStorageAccountNetworkRuleSet -ResourceGroupName "rg" `
  -Name "storageaccount" -DefaultAction Deny

# Regenerate access keys
New-AzStorageAccountKey -ResourceGroupName "rg" -Name "storageaccount" -KeyName key1
New-AzStorageAccountKey -ResourceGroupName "rg" -Name "storageaccount" -KeyName key2

# Revoke all SAS tokens (by rotating keys)
# Enable immutability for evidence preservation
```

## Procedimientos de contenciÃ³n de GCP
### 1. Contencion de IAM
```bash
# Remove all IAM bindings for compromised service account
gcloud projects get-iam-policy PROJECT_ID --format=json > policy.json
# Edit policy.json to remove compromised account bindings
gcloud projects set-iam-policy PROJECT_ID policy.json

# Disable service account
gcloud iam service-accounts disable SA_EMAIL

# Delete service account keys
gcloud iam service-accounts keys list --iam-account SA_EMAIL
gcloud iam service-accounts keys delete KEY_ID --iam-account SA_EMAIL
```

### 2. Aislamiento de instancias de computo
```bash
# Create forensic snapshot
gcloud compute disks snapshot compromised-disk \
  --snapshot-names forensic-snap-$(date +%Y%m%d) \
  --zone us-central1-a

# Apply firewall rule to deny all traffic
gcloud compute firewall-rules create quarantine-deny-all \
  --network default --action DENY --rules all \
  --target-tags quarantine --priority 0

# Tag compromised instance
gcloud compute instances add-tags compromised-instance \
  --tags quarantine --zone us-central1-a

# Remove external IP
gcloud compute instances delete-access-config compromised-instance \
  --access-config-name "External NAT" --zone us-central1-a
```

## Buenas prÃ¡cticas de preservaciÃ³n de evidencias
1. **Crear siempre la instantÃ¡nea antes de la contenciÃ³n** - Cree instantÃ¡neas de disco/volumen antes del aislamiento de red
2. **Preservar CloudTrail y los registros de actividad** - Copie los registros a almacenamiento protegido contra escritura
3. **Documentar todas las acciones** - Registre la fecha y hora de cada paso de contenciÃ³n realizado
4. **Usar procedimientos de break-glass** - Establezca previamente acceso de emergencia para el equipo de respuesta
5. **Mantener la cadena de custodia forense** - Calcule hashes de todos los artefactos de evidencia
## TÃ©cnicas de nube de MITRE ATT&CK
| TÃ©cnica | AcciÃ³n de contenciÃ³n |
|-----------|-------------------|
| T1078 - Cuentas vÃ¡lidass | Deshabilitar cuentas y revocar tokens |
| T1530 - Datos de almacenamiento en la nube | Bloquear polÃ­ticas de buckets y almacenamiento |
| T1537 - Transferencia a una cuenta en la nube | Bloquear el acceso entre cuentas |
| T1578 - Modificar computaciÃ³n en la nube | Aislar instancias y crear instantÃ¡neas de discos |
| T1552 - Credenciales no protegidas | Rotar todas las claves de acceso y secretos |
## Referencias
- [Sygnia: Buenas prÃ¡cticas de respuesta a incidentes en la nube](https://www.sygnia.co/blog/incident-response-to-cloud-security-incidents-aws-azure-and-gcp-best-practices/)
- [Unit 42: Respuesta a incidentes en la nube](https://unit42.paloaltonetworks.com/responding-to-cloud-incidents/)
- [Wiz: Lista de comprobaciÃ³n de respuesta a incidentes en la nube](https://www.wiz.io/academy/incident-response-checklist)
- [Microsoft Cloud Security Benchmark - IR](https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-incident-response)
