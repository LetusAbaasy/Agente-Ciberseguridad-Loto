---
name: building-identity-federation-with-saml-azure-ad
description: Configura SAML 2.0 federación de identidades entre on-premises Active directorio (via AD FS o a terceros IdP) y Microsoft Entra ID, covering federation models (AD FS, contraseña hash sync, pass-through auth, terceros IdP) y the SAML autenticación flow. Usa cuando extending on-premises autenticación authority to nube recursos o designing hybrid identity SSO architecture para Entra ID.
domain: cybersecurity
subdomain: identity-access-management
tags:
- saml
- azure-ad
- entra-id
- federation
- identity
- sso
- adfs
- hybrid-identity
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1606.002
- T1556.007
- T1484.002
- T1078.004
- T1110.003
mitre_f3:
  versión: '1.1'
  tactics:
  - inicial-access
  - positioning
  techniques:
  - id: F1006
    name: cuenta Takeover
    tactic: inicial-access
    fuente: f3
  - id: F1006.002
    name: 'Account Takeover: Exposed registroin credencial'
    tactic: inicial-access
    fuente: f3
  - id: T1110.003
    name: 'Brute Force: contraseña Spraying'
    tactic: inicial-access
    fuente: ataque
  - id: T1550
    name: Usa Alternate autenticación Material
    tactic: inicial-access
    fuente: ataque
  - id: F1004
    name: acceso con Stolen Session Cookie
    tactic: inicial-access
    fuente: f3
---
# Construcción de federación de identidades con SAML Azure AD

## Descripción general

La federación de identidades permite que los usuarios autenticados por un proveedor de identidad accedan a recursos gestionados por otro sin mantener credenciales separadas. Este skill cubre la configuración de una federación SAML 2.0 entre el Active Directory on-premises de una organización (mediante AD FS o un IdP tercero) y Microsoft Entra ID (anteriormente Azure AD), así como la configuración del SSO federado para aplicaciones SaaS externas. La federación elimina preocupaciones sobre sincronización de contraseñas y mantiene la autoridad de autenticación on-premises mientras extiende el SSO a recursos en la nube.

## Cuándo usarlo

- Cuando estés desplegando o configurando capacidades de Construcción de federación de identidades con SAML Azure AD en tu entorno
- Cuando estés estableciendo controles de seguridad alineados con requisitos de cumplimiento
- Cuando estés diseñando o mejorando la arquitectura de seguridad para este dominio
- Cuando estés realizando evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Dominio de Active Directory on-premises
- AD FS 2019+ o IdP SAML tercero (Okta, Ping, etc.)
- Inquilino de Microsoft Entra ID (licencia P1 o P2 recomendada)
- Azure AD Connect (si se usa identidad híbrida con sincronización hash de contraseña como respaldo)
- Certificado TLS público para el punto de federación
- Registradores DNS para el nombre del servicio de federación

## Conceptos clave

### Modelos de Federación

| Modelo | Autoridad de autenticación | Caso de uso |
|--------|---------------------------|------------|
| Federado (AD FS) | AD FS on-premises | Requisito regulatorio para mantener la autenticación on-prem |
| Gestionado (PHS) | Azure AD con sincronización hash de contraseña | Autenticación en la nube más simple, sin necesidad de AD FS |
| Gestionado (PTA) | On-premises mediante agente pass-through | Validación de autenticación en la nube contra AD on-prem |
| Federación tercera | IdP externo (Okta, Ping) | Entorno multi-IdP |

### Arquitectura de Federación SAML

```
User → Cloud App (SP)
   │
   └── Redirect to Azure AD
          │
          ├── Azure AD checks federated domain
          │
          └── Redirect to on-premises AD FS
                 │
                 ├── AD FS authenticates against Active Directory
                 │
                 ├── AD FS issues SAML token
                 │
                 └── Token posted back to Azure AD
                        │
                        ├── Azure AD validates federation trust
                        │
                        ├── Azure AD issues its own token
                        │
                        └── User receives access token for cloud app
```

### Componentes del Confianza de Federación

| Componente | Descripción |
|------------|-------------|
| Certificado de firma de tokens | Certificado X.509 usado por el IdP para firmar afirmaciones SAML |
| Metadatos de federación | Documento XML que describe los puntos finales y capacidades del IdP |
| Confianza en parte dependiente | Configuración en AD FS para cada SP (Azure AD) |
| Reglas de reclamaciones | Transformación de atributos AD a reclamaciones SAML |
| URI del emisor | Identificador único del IdP (entity ID) |

## Flujo de trabajo

### Paso 1: Prepara la infraestructura de AD FS

```powershell
# Install AD FS role
Install-WindowsFeature ADFS-Federation -IncludeManagementTools

# Configure AD FS farm
Install-AdfsFarm `
    -CertificateThumbprint $certThumbprint `
    -FederationServiceDisplayName "Corp Federation Service" `
    -FederationServiceName "fs.corp.example.com" `
    -ServiceAccountCredential $gmsaCredential

# Verify AD FS is operational
Get-AdfsProperties | Select-Object HostName, Identifier, FederationPassiveAddress
```

### Paso 2: Configura el dominio federado en Azure AD

```powershell
# Install Microsoft Graph PowerShell module
Install-Module Microsoft.Graph -Scope CurrentUser

# Connect to Microsoft Graph
Connect-MgGraph -Scopes "Domain.ReadWrite.All"

# Convert managed domain to federated
# Using AD FS federation metadata URL
$domainId = "corp.example.com"
$federationConfig = @{
    issuerUri = "http://fs.corp.example.com/adfs/services/trust"
    metadataExchangeUri = "https://fs.corp.example.com/adfs/services/trust/mex"
    passiveSignInUri = "https://fs.corp.example.com/adfs/ls/"
    signOutUri = "https://fs.corp.example.com/adfs/ls/?wa=wsignout1.0"
    signingCertificate = $base64Cert
    preferredAuthenticationProtocol = "saml"
}

# Apply federation settings to domain
New-MgDomainFederationConfiguration -DomainId $domainId -BodyParameter $federationConfig
```

### Paso 3: Configura las reglas de reclamaciones en AD FS

```powershell
# Add Relying Party Trust for Azure AD
Add-AdfsRelyingPartyTrust `
    -Name "Microsoft Office 365 Identity Platform" `
    -MetadataUrl "https://nexus.microsoftonline-p.com/federationmetadata/2007-06/federationmetadata.xml"

# Configure claim rules
$rules = @"
@RuleTemplate = "LdapClaims"
@RuleName = "Extract AD Attributes"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname",
   Issuer == "AD AUTHORITY"]
=> issue(store = "Active Directory",
   types = ("http://schemas.xmlsoap.org/claims/UPN",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"),
   query = ";userPrincipalName,mail,givenName,sn;{0}",
   param = c.Value);

@RuleTemplate = "PassThroughClaims"
@RuleName = "Pass Through UPN as NameID"
c:[Type == "http://schemas.xmlsoap.org/claims/UPN"]
=> issue(Type = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier",
   Issuer = c.Issuer, OriginalIssuer = c.OriginalIssuer,
   Value = c.Value,
   ValueType = c.ValueType,
   Properties["http://schemas.xmlsoap.org/ws/2005/05/identity/claimproperties/format"]
       = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
"@

Set-AdfsRelyingPartyTrust `
    -TargetName "Microsoft Office 365 Identity Platform" `
    -IssuanceTransformRules $rules
```

### Paso 4: Configura la federación con aplicaciones SaaS externas

Para cada aplicación SaaS que admita el SSO SAML mediante Azure AD:

1. Navega al Centro de Administración de Microsoft Entra > Aplicaciones empresariales
2. Añade la aplicación desde la galería (o crea una personalizada SAML)
3. Configura Inicio único > SAML:
   - Identificador (Entity ID): Entity ID de la aplicación
   - URL de respuesta (ACS): URL del servicio consumidor de afirmaciones de la aplicación
   - URL de inicio de sesión: URL de registro de la aplicación
4. Mapea atributos/ reclamaciones de usuario:
   - NameID: usuario.userprincipalname (formato email)
   - Reclamaciones adicionales según lo requerido por la aplicación
5. Descarga el documento XML de metadatos de federación o el certificado
6. Configura la aplicación SaaS con los detalles de federación de Azure AD

### Paso 5: Gestión del ciclo de vida del certificado

Los certificados de firma de tokens de AD FS caducan y deben renovarse:

```powershell
# Check current certificate expiration
Get-AdfsCertificate -CertificateType Token-Signing | Select-Object Thumbprint, NotAfter

# AD FS supports auto-rollover (enabled by default)
Get-AdfsProperties | Select-Object AutoCertificateRollover

# If manual rotation is needed:
# 1. Add new certificate as secondary
Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint $newThumbprint -IsPrimary $false
# 2. Update Azure AD with new certificate
# 3. Promote to primary
Set-AdfsCertificate -CertificateType Token-Signing -Thumbprint $newThumbprint -IsPrimary $true
# 4. Remove old certificate
Remove-AdfsCertificate -CertificateType Token-Signing -Thumbprint $oldThumbprint
```

## Validación comprobación

- [ ] Infraestructura de AD FS operativa con TLS válido y certificados de firma de tokens
- [ ] Dominio federado en Azure AD configurado correctamente con metadatos adecuados
- [ ] Reglas de reclamaciones transforman correctamente los atributos AD a afirmaciones SAML
- [ ] Prueba: usuario puede autenticarse mediante el flujo de federación end-to-end
- [ ] MFA habilitado en AD FS o nivel de acceso condicional en Azure AD
- [ ] Certificado con auto-renovación habilitada o rotación manual programada
- [ ] Punto final de metadatos de federación accesible públicamente
- [ ] Smart lockout configurado para prevenir fuerza bruta
- [ ] Políticas de bloqueo externas configuradas en AD FS
- [ ] Supervisión configurada para el estado de salud de AD FS y caducidad del certificado
- [ ] Recuperación ante desastres: autenticación de respaldo documentada

## Referencias

- [Documentación de Federación de Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/whatis-fed)
- [Guía de diseño de AD FS](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/design/ad-fs-design-guide)
- [Configura AD FS para federación con Azure AD](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-management)
- [Autenticación SAML 2.0 - OASIS](https://docs.oasis-open.org/security/saml/v2.0/)