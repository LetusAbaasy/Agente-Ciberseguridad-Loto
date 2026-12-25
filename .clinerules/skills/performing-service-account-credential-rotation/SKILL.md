---
name: rotacion-credenciales-cuentas-servicio
description: Automatiza la rotación de credenciales para cuentas de servicio en Active Directory, plataformas en la nube y bases de datos de aplicaciones para eliminar secretos obsoletos y reducir el riesgo de compromiso. Úsese al rotar o automatizar la rotación de contraseñas de cuentas de servicio, claves API o secretos almacenados en una bóveda.
domain: cybersecurity
subdomain: identity-access-management
tags:
- cuentas-de-servicio
- rotacion-de-credenciales
- gestion-de-secretos
- pam
- automatizacion
- boveda
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
- T1003
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - stealth
  techniques:
  - id: F1006.001
    name: 'Account Takeover: Exposed API Key'
    tactic: initial-access
    source: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
  - id: T1110
    name: Brute Force
    tactic: initial-access
    source: attack
  - id: F1005
    name: Account Manipulation
    tactic: positioning
    source: f3
  - id: F1023
    name: Device Fingerprint Spoofing
    tactic: stealth
    source: f3
---

# Rotación de Credenciales de Cuentas de Servicio

## Descripción General

Las cuentas de servicio son identidades no humanas utilizadas por aplicaciones, demonios, canalizaciones CI/CD y procesos automatizados para autenticarse ante sistemas y API. Estas cuentas suelen tener privilegios elevados y sus credenciales (contraseñas, claves API, certificados, tokens) con frecuencia son de larga duración y se comparten entre equipos, lo que las convierte en objetivos principales para los atacantes. La rotación de credenciales es el proceso sistemático de reemplazar estos secretos de forma programada, propagar las nuevas credenciales a todos los sistemas dependientes y verificar la continuidad del servicio tras la rotación.


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren rotación de credenciales de cuentas de servicio
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Inventario de todas las cuentas de servicio en AD, la nube y aplicaciones
- Plataforma de gestión de secretos (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault o CyberArk)
- Mapeo de dependencias de servicios (qué servicios usan qué credenciales)
- Proceso de gestión de cambios para ventanas de rotación
- Monitoreo de la salud del servicio posterior a la rotación

## Conceptos Fundamentales

### Tipos de Cuentas de Servicio

| Tipo | Plataforma | Credencial | Método de Rotación |
|------|------------|------------|--------------------|
| Cuenta de Servicio de Active Directory | Windows/AD | Contraseña | gMSA (automático) o gestionada por PAM |
| Usuario IAM de AWS | AWS | Access Key/Secret Key | Lambda de rotación de AWS Secrets Manager |
| Cuenta de Servicio de GCP | GCP | Archivo de clave JSON | Rotación de claves vía API IAM |
| Entidad de Servicio de Azure | Azure | Secreto de cliente/certificado | Key Vault + política de rotación |
| Cuenta de Servicio de Base de Datos | SQL/Oracle/Postgres | Contraseña | Secretos dinámicos de Vault |
| Clave API | Aplicaciones SaaS | Token API | API específica de la aplicación |

### Cuentas de Servicio Administradas de Grupo (gMSA)

Las gMSA de Windows proporcionan gestión automática de contraseñas por Active Directory:
- AD rota automáticamente la contraseña cada 30 días
- La contraseña es de 240 bytes, criptográficamente aleatoria
- Múltiples servidores pueden usar la misma gMSA simultáneamente
- Ningún administrador conoce o gestiona la contraseña
- Elimina la rotación manual para servicios Windows

### Arquitectura de Rotación

```
Secrets Manager / Vault
        │
        ├── Rotation Trigger (schedule or on-demand)
        │
        ├── Generate new credential
        │
        ├── Update credential at source (AD, cloud IAM, database)
        │
        ├── Update credential in all consumers:
        │   ├── Application configuration
        │   ├── CI/CD pipeline secrets
        │   ├── Kubernetes secrets
        │   └── Other dependent services
        │
        ├── Verify service health
        │   ├── Health check endpoints
        │   ├── Authentication test
        │   └── Functional smoke test
        │
        └── Revoke old credential (after grace period)
```

## Flujo de Trabajo

### Paso 1: Descubrir e Inventariar Cuentas de Servicio

Enumere todas las cuentas de servicio y sus dependencias:

```powershell
# Active Directory: Find all service accounts
Get-ADServiceAccount -Filter * -Properties *
Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName,PasswordLastSet,LastLogonDate

# Find accounts with passwords older than 90 days
$threshold = (Get-Date).AddDays(-90)
Get-ADUser -Filter {PasswordLastSet -lt $threshold -and Enabled -eq $true} -Properties PasswordLastSet,ServicePrincipalName |
    Where-Object {$_.ServicePrincipalName} |
    Select-Object Name, PasswordLastSet, ServicePrincipalName
```

### Paso 2: Implementar gMSA para Servicios Windows

```powershell
# Create KDS Root Key (one-time, domain-wide)
Add-KdsRootKey -EffectiveImmediately

# Create the gMSA account
New-ADServiceAccount -Name "svc-webapp-gmsa" `
    -DNSHostName "svc-webapp-gmsa.corp.example.com" `
    -PrincipalsAllowedToRetrieveManagedPassword "WebServerGroup" `
    -KerberosEncryptionType AES128,AES256

# Install on target server
Install-ADServiceAccount -Identity "svc-webapp-gmsa"

# Test the account
Test-ADServiceAccount -Identity "svc-webapp-gmsa"

# Configure IIS Application Pool to use gMSA
# Set identity to: CORP\svc-webapp-gmsa$
```

### Paso 3: Rotación de Claves de Acceso de AWS con Secrets Manager

```python
import boto3
import json

def rotate_iam_access_key(secret_arn, iam_username):
    """Rotate an IAM user's access key via Secrets Manager."""
    iam = boto3.client("iam")
    sm = boto3.client("secretsmanager")

    # Create new access key
    new_key = iam.create_access_key(UserName=iam_username)
    new_access_key = new_key["AccessKey"]["AccessKeyId"]
    new_secret_key = new_key["AccessKey"]["SecretAccessKey"]

    # Store new credentials in Secrets Manager
    sm.put_secret_value(
        SecretId=secret_arn,
        SecretString=json.dumps({
            "accessKeyId": new_access_key,
            "secretAccessKey": new_secret_key,
            "username": iam_username,
        })
    )

    # List old access keys and deactivate them
    keys = iam.list_access_keys(UserName=iam_username)
    for key in keys["AccessKeyMetadata"]:
        if key["AccessKeyId"] != new_access_key and key["Status"] == "Active":
            iam.update_access_key(
                UserName=iam_username,
                AccessKeyId=key["AccessKeyId"],
                Status="Inactive"
            )

    return {"new_key_id": new_access_key, "old_keys_deactivated": True}
```

### Paso 4: Rotación de Credenciales de Base de Datos con Vault

```python
import hvac

def configure_vault_database_rotation(vault_url, vault_token, db_config):
    """Configure HashiCorp Vault for automatic database credential rotation."""
    client = hvac.Client(url=vault_url, token=vault_token)

    # Enable database secrets engine
    client.sys.enable_secrets_engine(
        backend_type="database",
        path="database"
    )

    # Configure database connection
    client.secrets.database.configure(
        name=db_config["name"],
        plugin_name="postgresql-database-plugin",
        connection_url=f"postgresql://{{{{username}}}}:{{{{password}}}}@"
                       f"{db_config['host']}:{db_config['port']}/{db_config['database']}",
        allowed_roles=[db_config["role_name"]],
        username=db_config["admin_user"],
        password=db_config["admin_password"],
    )

    # Create a role for dynamic credentials
    client.secrets.database.create_role(
        name=db_config["role_name"],
        db_name=db_config["name"],
        creation_statements=[
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{{{{name}}}}\";"
        ],
        default_ttl="1h",
        max_ttl="24h",
    )

    return {"status": "configured", "role": db_config["role_name"]}
```

### Paso 5: Verificación Posterior a la Rotación

Después de cada rotación, verifique la continuidad del servicio:

```python
import requests
import time

def verify_service_health(service_endpoints, max_retries=3, delay=10):
    """Check that services are healthy after credential rotation."""
    results = []
    for endpoint in service_endpoints:
        for attempt in range(max_retries):
            try:
                response = requests.get(
                    endpoint["health_url"],
                    timeout=10,
                    headers=endpoint.get("headers", {})
                )
                healthy = response.status_code == 200
                results.append({
                    "service": endpoint["name"],
                    "status": "healthy" if healthy else f"unhealthy ({response.status_code})",
                    "attempt": attempt + 1,
                })
                if healthy:
                    break
            except requests.RequestException as e:
                results.append({
                    "service": endpoint["name"],
                    "status": f"error: {str(e)}",
                    "attempt": attempt + 1,
                })
            if attempt < max_retries - 1:
                time.sleep(delay)

    return results
```

## Lista de Verificación de Validación

- [ ] Inventario completo de cuentas de servicio con mapeo de dependencias
- [ ] gMSA implementado para todas las cuentas de servicio Windows elegibles
- [ ] Claves de acceso en la nube rotadas mediante gestor de secretos (AWS, GCP, Azure)
- [ ] Credenciales de base de datos gestionadas mediante secretos dinámicos (Vault) o política de rotación
- [ ] Cronograma de rotación definido (30-90 días según el nivel de riesgo)
- [ ] Comprobaciones de salud posteriores a la rotación automatizadas
- [ ] Alertas configuradas para fallos de rotación
- [ ] Credenciales antiguas revocadas tras el período de gracia
- [ ] Eventos de rotación registrados y auditables
- [ ] Procedimiento de reversión documentado y probado

## Referencias

- [Google Cloud Service Account Key Rotation](https://cloud.google.com/iam/docs/key-rotation)
- [AWS Secrets Manager Rotation](https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotating-secrets.html)
- [Microsoft gMSA Documentation](https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview)
- [HashiCorp Vault Database Secrets Engine](https://developer.hashicorp.com/vault/docs/secrets/databases)
