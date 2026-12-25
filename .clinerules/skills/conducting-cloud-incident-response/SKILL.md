---`r`n---
name: conducting-cloud-incident-response
description: Respond to security incidents in AWS, Azure, and GCP via identity-based containment, cloud-native log analysis (CloudTrail, Azure Activity Logs, GCP Audit Logs), resource isolation, and forensic evidence acquisition adapted for ephemeral cloud infrastructure. Use when CSPM alerts or audit logs show compromised cloud credentials, unauthorized IAM changes, or a breach spanning cloud services.
domain: cybersecurity
subdomain: incident-response
tags:
- cloud-IR
- AWS-forensics
- Azure-incident-response
- GCP-security
- identity-containment
mitre_attack:
- T1078
- T1537
- T1580
- T1525
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---`r`n# Realizar Respuesta a Incidentes en la Nube

## Cuándo Usar

- Alertas de gestión de postura de seguridad en la nube (CSPM) sobre cambios no autorizados de recursos
- CloudTrail, Azure Activity Logs o GCP Audit Logs muestran llamadas API sospechosas
- Claves de acceso a la nube o credenciales de entidad de servicio se sospecha que están comprometidas
- Se detectan instancias de cómputo no autorizadas, buckets de almacenamiento o cambios en IAM
- Una aplicación hospedada en la nube ha sido comprometida y la actividad del atacante abarca servicios en la nube

**No usar** para incidentes on-premises sin componente en la nube; utilizar procedimientos estándar de respuesta a incidentes empresariales.

## Requisitos Previos

- Registro nativo de la nube habilitado y centralizado: AWS CloudTrail (todas las regiones), Azure Activity/Sign-in Logs, GCP Cloud Audit Logs
- Roles IAM específicos para respuesta a incidentes pre-provisionados con acceso solo de lectura para fines forenses
- Cuenta/suscripción/proyecto aislado para preservar evidencia
- Guías de procedimientos específicas para respuesta a incidentes en cada proveedor de nube
- Herramientas de seguridad nativas: AWS GuardDuty, Azure Defender for Cloud, GCP Security Command Center
- Registro de tráfico de red: VPC Flow Logs (AWS/GCP), NSG Flow Logs (Azure)

## Flujo de Trabajo

### Paso 1: Detectar y Confirmar el Incidente en la Nube

Identifique el alcance y la naturaleza del compromiso:

**Indicadores de AWS:**
```
CloudTrail suspicious events to investigate:
- ConsoleLogin from unexpected geolocation or IP
- CreateAccessKey for existing IAM user (persistence)
- RunInstances for crypto-mining (large instance types)
- PutBucketPolicy making S3 bucket public
- AssumeRole to cross-account roles
- DeleteTrail or StopLogging (defense evasion)
- CreateUser or AttachUserPolicy (privilege escalation)
```

**Indicadores de Azure:**
```
Azure Activity Log events to investigate:
- Sign-in from anonymous IP or TOR exit node
- Service principal credential added
- Role assignment changes (Owner, Contributor added)
- VM created in unusual region
- Storage account access key regenerated
- Conditional Access policy modified or deleted
- MFA disabled for user account
```

**Indicadores de GCP:**
```
GCP Audit Log events to investigate:
- SetIamPolicy changes granting broad access
- CreateServiceAccountKey for existing SA
- InsertInstance in unexpected zone
- SetBucketIamPolicy with allUsers
- DeleteLog or UpdateSink (log tampering)
```

### Paso 2: Contener el Compromiso de Identidad en la Nube

El contención en la nube es principalmente una operación de identidad:

**Contención de AWS:**
```bash
# Disable compromised IAM access keys
aws iam update-access-key --user-name compromised-user \
  --access-key-id AKIA... --status Inactive

# Attach deny-all policy to compromised user
aws iam attach-user-policy --user-name compromised-user \
  --policy-arn arn:aws:iam::aws:policy/AWSDenyAll

# Revoke all active sessions for compromised IAM role
aws iam put-role-policy --role-name compromised-role \
  --policy-name RevokeOlderSessions --policy-document '{
    "Version":"2012-10-17",
    "Statement":[{
      "Effect":"Deny",
      "Action":"*",
      "Resource":"*",
      "Condition":{"DateLessThan":
        {"aws:TokenIssueTime":"2025-11-15T15:00:00Z"}}
    }]
  }'

# Isolate compromised EC2 instance
aws ec2 modify-instance-attribute --instance-id i-0abc123 \
  --groups sg-isolate-forensic
```

**Contención de Azure:**
```powershell
# Disable compromised user
Set-AzureADUser -ObjectId "user@tenant.onmicrosoft.com" -AccountEnabled $false

# Revoke all sessions
Revoke-AzureADUserAllRefreshToken -ObjectId "user-object-id"

# Remove role assignments
Remove-AzRoleAssignment -ObjectId "sp-object-id" -RoleDefinitionName "Contributor"

# Isolate VM with NSG deny-all rule
$nsg = New-AzNetworkSecurityGroup -Name "isolate-nsg" -ResourceGroupName "rg" -Location "eastus"
$nsg | Add-AzNetworkSecurityRuleConfig -Name "DenyAll" -Priority 100 -Direction Inbound `
  -Access Deny -Protocol * -SourceAddressPrefix * -SourcePortRange * `
  -DestinationAddressPrefix * -DestinationPortRange *
```

### Paso 3: Preservar Evidencia en la Nube

Recopile evidencia antes de que los recursos efímeros sean terminados o los registros roten:

**Colección de Evidencia de AWS:**
- Exporte eventos de CloudTrail a S3 en la cuenta forense
- Haga una copia de seguridad de volúmenes EBS de instancias EC2 comprometidas
- Copie registros de acceso y versiones de objetos de S3
- Exporte VPC Flow Logs para el VPC afectado
- Capture informes de credenciales IAM y datos de access advisor

**Colección de Evidencia de Azure:**
- Exporte Azure Activity Logs y Sign-in Logs (90 días de retención por defecto)
- Haga una copia de seguridad de discos administrados de máquinas virtuales comprometidas
- Exporte registros de auditoría de Azure AD
- Capture NSG flow logs
- Exporte detalles de inicio de sesión con Conditional Access

**Colección de Evidencia de GCP:**
- Exporte Cloud Audit Logs a un bucket de almacenamiento forense
- Haga una copia de seguridad de discos persistentes de máquinas virtuales comprometidas
- Exporte VPC Flow Logs
- Capture instantáneas de políticas IAM

### Paso 4: Investigar Patrones de Ataque Específicos de la Nube

Analice los registros para técnicas comunes de ataque en la nube:

```
Common Cloud Attack Patterns:
â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”â”
1. Credential Compromise â†’ IAM Privilege Escalation â†’ Resource Abuse
2. Public S3/Blob â†’ Data Exfiltration
3. SSRF from Web App â†’ IMDS Token Theft â†’ Lateral Movement
4. Compromised CI/CD Pipeline â†’ Malicious Deployment
5. Cross-Account Role Abuse â†’ Multi-Account Pivot
6. Lambda/Function Abuse â†’ Crypto-mining or Data Processing
```

**Investigación de Robo de Tokens IMDS (AWS):**
```bash
# Search CloudTrail for API calls using instance role credentials from external IP
aws cloudtrail lookup-events --lookup-attributes \
  AttributeKey=EventSource,AttributeValue=ec2.amazonaws.com \
  --start-time 2025-11-14 --end-time 2025-11-16 \
  | jq '.Events[] | select(.CloudTrailEvent | fromjson | .sourceIPAddress != "internal")'
```

### Paso 5: Eliminar y Recuperar

Elimine el acceso del adversario y restaure el estado seguro:

- Gire todas las credenciales comprometidas (claves de acceso, contraseñas, secretos de entidad de servicio)
- Elimine usuarios IAM, roles, políticas y claves de acceso no autorizadas creadas por el atacante
- Termine instancias de cómputo no autorizadas (minería criptográfica, servidores C2)
- Restaure las políticas modificadas de buckets S3 y accesos de almacenamiento a su estado previo al incidente
- Reactive controles de seguridad que fueron deshabilitados (CloudTrail, GuardDuty, Defender for Cloud)
- Revise y restaure políticas de Conditional Access y configuraciones de MFA

### Paso 6: Duroening Post-Incidente en la Nube

Implemente controles para prevenir recurrencia:

- Habilite MFA para todos los usuarios IAM y exija MFA para llamadas API sensibles
- Implemente SCPs (AWS) o Azure Policy para evitar deshabilitación de registro
- Habilite GuardDuty / Defender for Cloud / Security Command Center con auto-remediación
- Implemente políticas IAM de mínimo privilegio usando datos del analizador de acceso
- Habilite IMDS v2 (requiere token) en todas las instancias EC2 para prevenir robos de tokens mediante SSRF
- Configure alertas de presupuesto para detectar picos de costos por minería criptográfica

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **IMDS (Instance Metadata Service)** | Servicio en la nube que proporciona credenciales de instancia accesibles desde dentro de una VM; los ataques SSRF apuntan al IMDS para robar tokens |
| **CloudTrail** | Servicio de AWS que registra todas las llamadas API a través de la cuenta de AWS; fuente primaria de evidencia para respuesta a incidentes en AWS |
| **Service Principal** | Identidad no humana en Azure AD usada por aplicaciones y servicios; su compromiso permite acceso persistente a APIs |
| **SCP (Service Control Policy)** | Política de AWS Organizations que limita los permisos máximos disponibles en cuentas; útil como guardrails |
| **Infraestructura Efímera** | Recursos en la nube (contenedores, funciones, instancias escalables) que pueden ser terminados antes de que se pueda recopilar evidencia |
| **Asunción de Rol entre Cuentas** | Mecanismo de AWS que permite a una cuenta acceder temporalmente a recursos en otra; los atacantes pivotan mediante roles asumidos |

## Herramientas y Sistemas

- **AWS CloudTrail / Azure Activity Logs / GCP Audit Logs**: Servicios nativos de registro API proporcionando la pista auditiva primaria
- **Cado Response**: Plataforma forense nativa en la nube para captura automática de evidencia desde AWS, Azure y GCP
- **Prowler (AWS) / ScoutSuite (multi-cloud)**: Herramientas abiertas de evaluación de seguridad en la nube para revisión post-incidente de postura
- **Steampipe**: Herramienta abierta basada en SQL para consultar APIs de la nube para investigar configuraciones IAM y estados de recursos
- **Cartography (Lyft)**: Herramienta abierta para mapeo de relaciones de infraestructura en la nube e identificación de rutas de ataque

## Escenarios Comunes

### Escenario: Clave de Acceso AWS Comprometida a través de Repositorio Público de GitHub

**Contexto**: Alertas de AWS GuardDuty sobre llamadas API desde una IP no esperada usando una clave IAM. La clave fue accidentalmente comprometida en un repositorio público de GitHub hace 4 horas.

**Enfoque**:
1. Deshabilite inmediatamente la clave de acceso comprometida a través de AWS IAM
2. Adjunte la política AWSDenyAll al usuario IAM afectado
3. Consulte CloudTrail para todas las llamadas API realizadas con la clave comprometida desde su exposición
4. Identifique recursos creados o modificados por el atacante (instancias EC2 para minería criptográfica, nuevos usuarios IAM para persistencia)
5. Termine recursos no autorizados y elimine entidades IAM de backdoor
6. Gire todas las credenciales a las que tuvo acceso el usuario comprometido
7. Habilite escaneo de secretos en GitHub para prevenir futras fugas de credenciales

**Errores Comunes**:
- Solo deshabilitar la clave de acceso sin verificar nuevas claves o usuarios IAM creados como persistencia
- No revisar todas las regiones de AWS para recursos creados por el atacante (minerías criptográficas desplegadas en cada región)
- Olvidar revocar credenciales temporales desde roles asumidos (tokens STS siguen válidos hasta su expiración)
- No calcular el impacto financiero del uso no autorizado de recursos para reclamaciones de seguro