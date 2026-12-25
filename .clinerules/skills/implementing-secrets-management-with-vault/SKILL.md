---
name: implementando-gestion-de-secretos-con-vault
description: 'Despliega HashiCorp Vault para gestión centralizada de secretos, cubriendo generación
  dinámica de secretos para bases de datos y proveedores en la nube, cifrado en tránsito (Transit),
  gestión de certificados PKI e integración con Kubernetes. Úsalo al eliminar credenciales codificadas
  del código de aplicaciones o pipelines CI/CD, migrar a secretos de corta duración con rotación automática
  o brindar a cargas de trabajo en Kubernetes acceso seguro a credenciales de bases de datos o nube.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- hashicorp-vault
- secrets-management
- dynamic-secrets
- credential-rotation
- zero-trust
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
---


# Implementación de gestión de secretos con Vault

## Cuándo utilizarlo

- Cuando las aplicaciones almacenen contraseñas de bases de datos, claves API o certificados en variables de entorno o archivos de configuración
- Al migrar de credenciales estáticas de larga duración a secretos dinámicos de corta duración
- Cuando las cargas de trabajo de Kubernetes necesiten acceso seguro a credenciales de bases de datos o API de proveedores en la nube
- Cuando los requisitos de cumplimiento exijan gestión centralizada de credenciales con registro de auditoría
- Cuando los pipelines CI/CD contengan secretos codificados que representen un riesgo para la cadena de suministro

**No utilizar** para entornos exclusivos de AWS donde AWS Secrets Manager resulte suficiente sin requisitos multinube, para lógica de cifrado a nivel de aplicación pura (aunque Vault Transit puede ayudar) ni para federación de identidades (ver `managing-cloud-identity-with-okta`).

## Requisitos previos

- Servidor HashiCorp Vault desplegado en modo de alta disponibilidad (backend de almacenamiento Consul o Raft)
- Certificados TLS para los endpoints de escucha de Vault
- Licencia de Vault Enterprise para namespaces, políticas Sentinel y replicación (opcional)
- Clúster de Kubernetes con Vault Agent Injector o proveedor CSI para integración con cargas de trabajo

## Flujo de trabajo

### Paso 1: Desplegar Vault en modo de alta disponibilidad

Despliega Vault utilizando almacenamiento integrado (Raft) para alta disponibilidad sin dependencias externas. Configura TLS, registro de auditoría y auto-unseal mediante un KMS en la nube.

```hcl
# vault-config.hcl
storage "raft" {
  path    = "/opt/vault/data"
  node_id = "vault-node-1"

  retry_join {
    leader_api_addr = "https://vault-node-2.internal:8200"
  }
  retry_join {
    leader_api_addr = "https://vault-node-3.internal:8200"
  }
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_cert_file = "/opt/vault/tls/vault.crt"
  tls_key_file  = "/opt/vault/tls/vault.key"
}

seal "awskms" {
  region     = "us-east-1"
  kms_key_id = "alias/vault-unseal-key"
}

api_addr      = "https://vault-node-1.internal:8200"
cluster_addr  = "https://vault-node-1.internal:8201"

telemetry {
  prometheus_retention_time = "30s"
  disable_hostname         = true
}
```

```bash
# Initialize Vault
vault operator init -key-shares=5 -key-threshold=3

# Enable audit logging
vault audit enable file file_path=/var/log/vault/audit.log

# Enable syslog audit for SIEM integration
vault audit enable syslog tag="vault" facility="AUTH"
```

### Paso 2: Configurar métodos de autenticación

Habilita backends de autenticación para operadores humanos, aplicaciones y pipelines CI/CD. Usa AppRole para autenticación de máquinas y OIDC para acceso humano.

```bash
# Enable OIDC auth for human users via Okta
vault auth enable oidc
vault write auth/oidc/config \
  oidc_discovery_url="https://company.okta.com/oauth2/default" \
  oidc_client_id="vault-client-id" \
  oidc_client_secret="vault-client-secret" \
  default_role="default"

# Enable AppRole for application authentication
vault auth enable approle
vault write auth/approle/role/web-app \
  secret_id_ttl=10m \
  token_num_uses=10 \
  token_ttl=20m \
  token_max_ttl=30m \
  secret_id_num_uses=1 \
  token_policies="web-app-policy"

# Enable Kubernetes auth for pod-based access
vault auth enable kubernetes
vault write auth/kubernetes/config \
  kubernetes_host="https://kubernetes.default.svc:443" \
  token_reviewer_jwt=@/var/run/secrets/kubernetes.io/serviceaccount/token \
  kubernetes_ca_cert=@/var/run/secrets/kubernetes.io/serviceaccount/ca.crt
```

### Paso 3: Habilitar motores de secretos dinámicos

Configura motores de secretos de base de datos para generar credenciales de corta duración bajo demanda. Cada conjunto de credenciales tiene un TTL y se revoca automáticamente al expirar.

```bash
# Enable database secrets engine for PostgreSQL
vault secrets enable database
vault write database/config/production-db \
  plugin_name=postgresql-database-plugin \
  allowed_roles="readonly,readwrite" \
  connection_url="postgresql://{{username}}:{{password}}@db.internal:5432/production?sslmode=require" \
  username="vault_admin" \
  password="initial-password"

# Rotate the root credentials so Vault manages them exclusively
vault write -force database/rotate-root/production-db

# Create a readonly role with 1-hour TTL
vault write database/roles/readonly \
  db_name=production-db \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{{name}}\";" \
  revocation_statements="REVOKE ALL ON ALL TABLES IN SCHEMA public FROM \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl="1h" \
  max_ttl="24h"

# Enable AWS secrets engine for dynamic IAM credentials
vault secrets enable aws
vault write aws/config/root \
  access_key=AKIAEXAMPLE \
  secret_key=secretkey \
  region=us-east-1

vault write aws/roles/deploy-role \
  credential_type=iam_user \
  policy_document=@deploy-policy.json \
  default_sts_ttl=3600
```

### Paso 4: Integrar con cargas de trabajo de Kubernetes

Usa Vault Agent Injector o el proveedor CSI para entregar secretos a los pods sin cambios en el código de la aplicación. Los secretos se renderizan como archivos en un volumen compartido.

```yaml
# Kubernetes deployment with Vault Agent Injector annotations
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-app
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject: "true"
        vault.hashicorp.com/role: "web-app"
        vault.hashicorp.com/agent-inject-secret-db-creds: "database/creds/readonly"
        vault.hashicorp.com/agent-inject-template-db-creds: |
          {{- with secret "database/creds/readonly" -}}
          export DB_USERNAME="{{ .Data.username }}"
          export DB_PASSWORD="{{ .Data.password }}"
          {{- end }}
    spec:
      serviceAccountName: web-app
      containers:
        - name: web-app
          image: company/web-app:v2.1
          command: ["/bin/sh", "-c", "source /vault/secrets/db-creds && ./start.sh"]
```

### Paso 5: Implementar cifrado Transit y PKI

Usa el motor de secretos Transit para cifrado a nivel de aplicación sin gestionar claves en el código. Despliega el motor PKI para gestión automática de certificados TLS.

```bash
# Enable Transit engine for encryption as a service
vault secrets enable transit
vault write -f transit/keys/payment-data type=aes256-gcm96

# Encrypt sensitive data
vault write transit/encrypt/payment-data \
  plaintext=$(echo "card-number-4111-1111-1111-1111" | base64)

# Enable PKI for internal certificate management
vault secrets enable pki
vault secrets tune -max-lease-ttl=87600h pki

# Generate root CA
vault write pki/root/generate/internal \
  common_name="Internal Root CA" \
  ttl=87600h

# Configure intermediate CA for issuing certificates
vault secrets enable -path=pki_int pki
vault write pki_int/intermediate/generate/internal \
  common_name="Internal Intermediate CA" \
  ttl=43800h

# Create a role for issuing certificates
vault write pki_int/roles/internal-services \
  allowed_domains="internal.company.com" \
  allow_subdomains=true \
  max_ttl=720h
```

### Paso 6: Establecer políticas y registro de auditoría

Define políticas ACL granulares siguiendo el principio de mínimo privilegio. Habilita el registro de auditoría completo para todo acceso a secretos y operaciones administrativas.

```hcl
# web-app-policy.hcl
path "database/creds/readonly" {
  capabilities = ["read"]
}

path "transit/encrypt/payment-data" {
  capabilities = ["update"]
}

path "transit/decrypt/payment-data" {
  capabilities = ["update"]
}

path "secret/data/web-app/*" {
  capabilities = ["read", "list"]
}

# Deny access to admin paths
path "sys/*" {
  capabilities = ["deny"]
}
```

```bash
# Apply the policy
vault policy write web-app-policy web-app-policy.hcl

# Verify audit log captures all operations
vault audit list -detailed
```

## Conceptos clave

| Término | Definición |
|------|------------|
| **Secretos dinámicos** | Credenciales generadas bajo demanda con expiración y revocación automáticas, eliminando credenciales estáticas de larga duración |
| **Motor de secretos (Secret Engine)** | Componente de Vault que almacena, genera o cifra datos; incluye motores KV, base de datos, AWS, PKI y Transit |
| **Auto-Unseal** | Mecanismo basado en KMS en la nube que desbloquea automáticamente los nodos de Vault al reiniciarse sin ingreso manual de claves |
| **AppRole** | Método de autenticación orientado a máquinas que usa Role ID y Secret ID para acceso de aplicaciones y pipelines CI/CD |
| **Motor Transit** | Motor de cifrado como servicio que realiza operaciones criptográficas sin exponer las claves de cifrado a las aplicaciones |
| **Concesión (Lease)** | Credencial limitada en el tiempo con un TTL que Vault revoca automáticamente al expirar salvo que se renueve |
| **Namespace** | Función de Vault Enterprise que brinda aislamiento de inquilinos con gestión independiente de autenticación, secretos y políticas |
| **Response Wrapping** | Técnica que envuelve las respuestas con secretos en un token de un solo uso para evitar exposiciones de intermediario durante la entrega |

## Herramientas y sistemas

- **HashiCorp Vault**: Plataforma principal de gestión de secretos que ofrece secretos dinámicos, cifrado y acceso basado en identidad
- **Vault Agent Injector**: Webhook mutante de Kubernetes que inyecta automáticamente secretos de Vault en volúmenes de pods mediante contenedores sidecar
- **Vault CSI Provider**: Controlador CSI de Kubernetes que monta secretos de Vault directamente en volúmenes de pods sin contenedores sidecar
- **consul-template**: Demonio de renderizado de plantillas que observa secretos de Vault y vuelve a renderizar archivos de configuración cuando cambian
- **Vault Radar**: Herramienta de escaneo de secretos que detecta credenciales codificadas en código fuente, pipelines CI/CD y configuraciones en la nube

## Escenarios comunes

### Escenario: Eliminar credenciales de base de datos codificadas de un pipeline CI/CD

**Contexto**: Un equipo de DevOps almacena credenciales de PostgreSQL en secretos de GitHub Actions y almacenes de credenciales de Jenkins. Las mismas credenciales se comparten entre entornos de pruebas y producción sin rotación durante 18 meses.

**Enfoque**:
1. Despliega Vault con autenticación AppRole habilitada para sistemas CI/CD
2. Configura el motor de secretos de base de datos con roles separados para staging (`readwrite`, TTL de 2 h) y producción (`readonly`, TTL de 1 h)
3. Crea políticas separadas de Vault para cada etapa del pipeline restringiendo el acceso al rol de base de datos apropiado
4. Actualiza los flujos de GitHub Actions para autenticarse vía AppRole y solicitar credenciales dinámicas al inicio de cada trabajo
5. Rota las credenciales estáticas de PostgreSQL y entrega el acceso raíz exclusivamente a Vault
6. Habilita el registro de auditoría para rastrear cada solicitud de credenciales junto con los metadatos del trabajo del pipeline

**Errores frecuentes**: No rotar las credenciales estáticas originales tras migrar a Vault deja válidas las credenciales antiguas. Establecer TTL demasiado cortos provoca la expiración de credenciales a mitad del despliegue en trabajos de larga duración.

## Formato de salida

```
Vault Secrets Management Audit Report
=======================================
Vault Cluster: vault.internal.company.com
HA Mode: Raft (3 nodes)
Seal Type: AWS KMS Auto-Unseal
Report Date: 2025-02-23

SECRET ENGINES:
  database/         PostgreSQL dynamic creds   Leases Active: 47
  aws/              Dynamic IAM credentials    Leases Active: 12
  transit/          Encryption as a service    Keys: 8
  pki/              Root CA                    Certs Issued: 0
  pki_int/          Intermediate CA            Certs Issued: 234
  secret/           KV v2 static secrets       Versions: 1,892

AUTH METHODS:
  oidc/             Okta SSO for humans        Active Tokens: 23
  approle/          CI/CD pipelines            Active Tokens: 156
  kubernetes/       Pod-based auth             Active Tokens: 89

AUDIT FINDINGS:
  [WARN] 3 AppRole secret_id_num_uses set to 0 (unlimited)
  [WARN] 12 KV secrets not accessed in 90+ days (potential orphans)
  [PASS] All dynamic secret TTLs under 24 hours
  [PASS] Audit logging enabled on all nodes
  [PASS] Root token revoked after initial setup

CREDENTIAL HYGIENE:
  Static Secrets (KV): 234
  Dynamic Secrets Active: 59
  Average Lease TTL: 2.3 hours
  Secrets Rotated This Month: 12,456
```