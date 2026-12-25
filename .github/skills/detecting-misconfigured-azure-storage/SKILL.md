---
name: detección-de-almacenamiento-de-azure-mal-configurado
description: Audita cuentas de Azure Storage en busca de contenedores blob públicos, cifrado faltante, tokens SAS demasiado permisivos, registro deshabilitado y violaciones de acceso de red usando Azure CLI, PowerShell y Microsoft Defender for Storage. Úsalo para auditorías de seguridad de almacenamiento entre suscripciones, respuesta a alertas de acceso anónimo de Defender for Storage, verificación de controles de cumplimiento o establecimiento de líneas base de seguridad al incorporar una suscripción.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- seguridad-en-la-nube
- azure
- seguridad-de-almacenamiento
- almacenamiento-blob
- tokens-sas
- protección-de-datos
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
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
- T1610
---

# Detección de Almacenamiento de Azure Mal Configurado

## Cuándo Usar

- Al realizar una auditoría de seguridad de cuentas de Azure Storage entre suscripciones
- Al responder a alertas de Microsoft Defender for Storage sobre acceso anónimo o exfiltración de datos
- Cuando el cumplimiento normativo requiere verificar cifrado, restricciones de red y registro de accesos
- Al investigar una posible exposición de datos mediante contenedores blob accesibles públicamente
- Al incorporar suscripciones de Azure y establecer líneas base de seguridad de almacenamiento

**No usar** para auditorías de seguridad de Azure SQL o Cosmos DB (usa herramientas dedicadas de seguridad de bases de datos), para detección de amenazas en tiempo real sobre operaciones de almacenamiento (usa Defender for Storage) ni para auditorías específicas de Azure Files o Data Lake Gen2 sin adaptar las comprobaciones.

## Requisitos Previos

- Azure CLI instalado y autenticado (`az login`) con roles `Reader` y `Storage Account Contributor`
- Módulo Az PowerShell instalado para consultas avanzadas (`Install-Module Az.Storage`)
- Microsoft Defender for Storage habilitado para detección de amenazas
- Acceso a Azure Resource Graph para consultas entre suscripciones
- Proveedor Azure de ScoutSuite o Prowler para evaluación automatizada

## Flujo de Trabajo

### Paso 1: Enumerar Todas las Cuentas de Almacenamiento y su Configuración Básica

Lista todas las cuentas de almacenamiento en las suscripciones y evalúa sus configuraciones de seguridad base.

```bash
# List all storage accounts across all subscriptions
az storage account list \
  --query "[].{Name:name, ResourceGroup:resourceGroup, Location:location, Kind:kind, Sku:sku.name, HttpsOnly:enableHttpsTrafficOnly, MinTLS:minimumTlsVersion, PublicAccess:allowBlobPublicAccess}" \
  -o table

# Use Resource Graph for cross-subscription enumeration
az graph query -q "
  Resources
  | where type == 'microsoft.storage/storageaccounts'
  | project name, resourceGroup, subscriptionId, location,
    properties.allowBlobPublicAccess,
    properties.enableHttpsTrafficOnly,
    properties.minimumTlsVersion,
    properties.networkAcls.defaultAction
" -o table
```

### Paso 2: Detectar Contenedores Blob Accesibles Públicamente

Identifica cuentas de almacenamiento y contenedores que permitan acceso público anónimo a los datos blob.

```bash
# Check each storage account for public blob access setting
for account in $(az storage account list --query "[].name" -o tsv); do
  public=$(az storage account show --name "$account" --query "allowBlobPublicAccess" -o tsv)
  echo "$account: allowBlobPublicAccess=$public"
done

# List containers with public access level set
for account in $(az storage account list --query "[?allowBlobPublicAccess==true].name" -o tsv); do
  key=$(az storage account keys list --account-name "$account" --query "[0].value" -o tsv)
  echo "=== $account ==="
  az storage container list \
    --account-name "$account" \
    --account-key "$key" \
    --query "[?properties.publicAccess!='off' && properties.publicAccess!=null].{Container:name, PublicAccess:properties.publicAccess}" \
    -o table 2>/dev/null
done

# Test anonymous access to discovered public containers
curl -s "https://ACCOUNT.blob.core.windows.net/CONTAINER?restype=container&comp=list" | head -50
```

### Paso 3: Auditar Acceso de Red y Reglas de Firewall

Comprueba qué cuentas de almacenamiento son accesibles desde todas las redes frente a aquellas restringidas a VNets o rangos de IP específicos.

```bash
# Find storage accounts with default network action set to Allow (open to all networks)
az storage account list \
  --query "[?networkRuleSet.defaultAction=='Allow'].{Name:name, DefaultAction:networkRuleSet.defaultAction, VNetRules:networkRuleSet.virtualNetworkRules}" \
  -o table

# Detailed network rule audit
for account in $(az storage account list --query "[].name" -o tsv); do
  echo "=== $account ==="
  az storage account show --name "$account" \
    --query "{DefaultAction:networkRuleSet.defaultAction, IPRules:networkRuleSet.ipRules[*].ipAddressOrRange, VNetRules:networkRuleSet.virtualNetworkRules[*].virtualNetworkResourceId, Bypass:networkRuleSet.bypass}" \
    -o json
done

# Find storage accounts with private endpoints
az network private-endpoint list \
  --query "[?privateLinkServiceConnections[0].groupIds[0]=='blob'].{Name:name, Storage:privateLinkServiceConnections[0].privateLinkServiceId}" \
  -o table
```

### Paso 4: Verificar Configuraciones de Cifrado y Gestión de Claves

Asegura que todas las cuentas de almacenamiento usen cifrado en reposo con una gestión de claves adecuada (claves administradas por Microsoft o por el cliente).

```bash
# Check encryption configuration for all storage accounts
for account in $(az storage account list --query "[].name" -o tsv); do
  echo "=== $account ==="
  az storage account show --name "$account" \
    --query "{Encryption:encryption.services, KeySource:encryption.keySource, KeyVaultUri:encryption.keyVaultProperties.keyVaultUri, InfraEncryption:encryption.requireInfrastructureEncryption}" \
    -o json
done

# Find accounts without infrastructure encryption (double encryption)
az storage account list \
  --query "[?encryption.requireInfrastructureEncryption!=true].{Name:name, KeySource:encryption.keySource}" \
  -o table

# Check for accounts using TLS version below 1.2
az storage account list \
  --query "[?minimumTlsVersion!='TLS1_2'].{Name:name, TLS:minimumTlsVersion}" \
  -o table
```

### Paso 5: Auditar Shared Access Signatures (SAS) y Claves de Acceso

Identifica tokens SAS demasiado permisivos y comprueba los patrones de uso de las claves de acceso.

```bash
# Check when storage account keys were last rotated
for account in $(az storage account list --query "[].name" -o tsv); do
  echo "=== $account ==="
  az storage account keys list \
    --account-name "$account" \
    --query "[].{KeyName:keyName, CreationTime:creationTime}" \
    -o table
done

# Check if storage account allows shared key access (should be disabled for AAD-only)
az storage account list \
  --query "[].{Name:name, AllowSharedKeyAccess:allowSharedKeyAccess}" \
  -o table

# Review stored access policies on containers (SAS governance)
for account in $(az storage account list --query "[].name" -o tsv); do
  key=$(az storage account keys list --account-name "$account" --query "[0].value" -o tsv 2>/dev/null)
  for container in $(az storage container list --account-name "$account" --account-key "$key" --query "[].name" -o tsv 2>/dev/null); do
    policies=$(az storage container policy list --container-name "$container" --account-name "$account" --account-key "$key" 2>/dev/null)
    [ -n "$policies" ] && echo "$account/$container: $policies"
  done
done
```

### Paso 6: Verificar Registro de Diagnóstico y Monitoreo

Verifica que el registro de análisis de almacenamiento y la configuración de diagnóstico de Azure Monitor estén habilitados.

```bash
# Check diagnostic settings for storage accounts
for account in $(az storage account list --query "[].name" -o tsv); do
  rg=$(az storage account show --name "$account" --query "resourceGroup" -o tsv)
  echo "=== $account ==="
  az monitor diagnostic-settings list \
    --resource "/subscriptions/$(az account show --query id -o tsv)/resourceGroups/$rg/providers/Microsoft.Storage/storageAccounts/$account" \
    --query "[].{Name:name, Logs:logs[*].category, Metrics:metrics[*].category}" \
    -o json 2>/dev/null || echo "  No diagnostic settings configured"
done

# Check blob service logging properties
for account in $(az storage account list --query "[].name" -o tsv); do
  key=$(az storage account keys list --account-name "$account" --query "[0].value" -o tsv 2>/dev/null)
  az storage logging show \
    --account-name "$account" \
    --account-key "$key" \
    --services b 2>/dev/null
done
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| Blob Public Access | Configuración de cuenta de almacenamiento que permite acceso anónimo de lectura a contenedores blob y su contenido sin autenticación |
| Shared Access Signature | URI con límite de tiempo y tokens de autenticación integrados que otorga acceso delegado a recursos de Azure Storage con permisos específicos |
| Network ACL Default Action | Configuración del firewall de almacenamiento que determina si el tráfico se permite o deniega de forma predeterminada, con excepciones para IPs y VNets especificadas |
| Customer-Managed Key | Clave de cifrado almacenada en Azure Key Vault controlada por el cliente para el cifrado de almacenamiento en lugar de claves administradas por Microsoft |
| Stored Access Policy | Política con nombre en un contenedor que define permisos SAS y horas de inicio/expiración, revocable independientemente de los tokens SAS individuales |
| Defender for Storage | Plan de Microsoft Defender que proporciona detección de amenazas para patrones anómalos de acceso a almacenamiento, carga de malware y exfiltración de datos |

## Herramientas y Sistemas

- **Azure CLI**: Herramienta principal para consultar configuración de cuentas de almacenamiento, contenedores y políticas de acceso
- **Azure Resource Graph**: Motor de consulta entre suscripciones para enumeración eficiente de configuraciones de seguridad de almacenamiento a escala
- **Microsoft Defender for Storage**: Servicio de detección de amenazas que identifica patrones de acceso anómalos y posible exfiltración de datos
- **Prowler Azure**: Herramienta de código abierto con comprobaciones automatizadas de seguridad de almacenamiento alineadas con CIS Azure Foundations
- **ScoutSuite**: Herramienta de auditoría multinube con verificaciones específicas de almacenamiento de Azure para acceso público, cifrado y redes

## Escenarios Comunes

### Escenario: Detección de una Cuenta de Almacenamiento Expuesta por Mala Configuración de un Desarrollador

**Contexto**: Un desarrollador crea una cuenta de almacenamiento para una aplicación web y habilita el acceso público a blobs para servir archivos estáticos. Accidentalmente almacena claves de API y cadenas de conexión de bases de datos en un contenedor accesible públicamente.

**Enfoque**:
1. Ejecutar `az storage account list` filtrando por `allowBlobPublicAccess=true`
2. Enumerar contenedores con nivel de acceso público establecido en `blob` o `container`
3. Listar el contenido de los contenedores públicos para identificar archivos sensibles
4. Comprobar alertas de Defender for Storage para accesos anómalos desde IPs inesperadas
5. Establecer inmediatamente `allowBlobPublicAccess` en `false` en la cuenta de almacenamiento
6. Rotar cualquier credencial expuesta encontrada en contenedores públicos
7. Habilitar ACLs de red que restrinjan el acceso a la VNet de la aplicación
8. Configurar Azure CDN o Front Door para entrega legítima de contenido público

**Errores Frecuentes**: Deshabilitar el acceso público a blobs de inmediato interrumpe las aplicaciones que sirven contenido públicamente. Coordina con el equipo de desarrollo e implementa Azure CDN antes de deshabilitar el acceso público. Los tokens SAS generados antes de una rotación de clave siguen siendo válidos hasta su expiración a menos que se regenere la clave de almacenamiento subyacente.

## Formato de Salida

```
Azure Storage Security Audit Report
======================================
Subscription: Production (SUB-ID)
Assessment Date: 2026-02-23
Storage Accounts Audited: 24

CRITICAL FINDINGS:
[STOR-001] Public Blob Access Enabled
  Account: webapp-static-prod
  Container: uploads (PublicAccess: blob)
  Risk: Anonymous users can read all blobs in the container
  Contents: 1,247 files including .env and config.json
  Remediation: Disable allowBlobPublicAccess, use Azure CDN with SAS

[STOR-002] Storage Account Open to All Networks
  Account: data-lake-analytics
  Default Action: Allow (no network restrictions)
  Risk: Accessible from any network including the internet
  Remediation: Set default action to Deny, add VNet rules

SUMMARY:
  Public blob access enabled:           3 / 24
  Open to all networks:                 8 / 24
  Missing infrastructure encryption:   12 / 24
  TLS version below 1.2:                2 / 24
  No diagnostic logging:               10 / 24
  Shared key access enabled:           18 / 24
  Keys not rotated in 90+ days:        14 / 24
```
