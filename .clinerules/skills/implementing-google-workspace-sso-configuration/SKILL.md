---
name: implementing-google-workspace-sso-configuration
description: Configures SAML 2.0 single sign-on for Google Workspace against a third-party
  identity provider (Okta, Azure AD/Entra ID, ADFS), with Workspace as the Service
  Provider, to centralize authentication and enable immediate access revocation.
  Use when setting up or troubleshooting Google Workspace SSO/SAML federation or
  migrating from native Google passwords to an external IdP.
domain: cybersecurity
subdomain: identity-access-management
tags:
- google-workspace
- sso
- saml
- identity-provider
- authentication
- federation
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
mitre_f3:
  tactics:
  - initial-access
  - positioning
  techniques:
  - id: T1110
    name: Brute Force
    tactic: initial-access
    source: attack
  - id: T1110.004
    name: 'Brute Force:  Credential Stuffing'
    tactic: initial-access
    source: attack
  - id: T1539
    name: Steal Web Session Cookie
    tactic: positioning
    source: attack
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
  - id: F1006
    name: Account Takeover
    tactic: initial-access
    source: f3
---


# Implementing Google Workspace SSO Configuraci?n

## Descripci?n general

Single Sign-On (SSO) para Google Workspace allows organizations to authenticate users mediante their existing identity provider (IdP) such as Okta, Azure AD (Microsoft Entra ID), o ADFS, rather than managing separate Google passwords. This is implemented mediante SAML 2.0 protocol where Google Workspace acts as el Servicio Provider (SP) y el organization's IdP handles authentication. SSO centralizes credential management, enforces MFA policies at el IdP, y enables immediate access revocation when users leave el organization.


## Cu?ndo utilizarlo

- When deploying o configuring implementing google workspace sso configuration capabilities in your environment
- When establishing security controls aligned to compliance requirements
- When building o improving security architecture para this domain
- When conducting security assessments that require this implementation

## Requisitos previos

- Google Workspace Business, Enterprise, o Education edition
- Super Admin access to Google Admin Console
- Identity Provider con SAML 2.0 support (Okta, Azure AD, ADFS, Ping Identity)
- IdP signing certificate (X.509 PEM format, RSA o DSA)
- DNS verification para el Google Workspace domain

## Core Concepts

### SAML 2.0 SSO Flow

```
User navigates to Google Workspace app (Gmail, Drive, etc.)
        │
        ├── Google checks: Is SSO configured for this domain?
        │
        ├── YES → Redirect user to IdP Sign-In Page URL
        │          (SAML AuthnRequest sent via browser redirect)
        │
        ├── User authenticates at IdP (credentials + MFA)
        │
        ├── IdP generates SAML Response with signed assertion
        │
        ├── Browser POSTs SAML Response to Google ACS URL:
        │   https://www.google.com/a/{domain}/acs
        │
        ├── Google validates SAML signature against uploaded certificate
        │
        └── User is granted access to Google Workspace
```

### Key SAML Parameters

| Parameter | Value |
|-----------|-------|
| ACS URL | `https://www.google.com/a/{your-domain}/acs` |
| Entity ID | `google.com/a/{your-domain}` o `google.com` |
| NameID Format | `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress` |
| NameID Value | Usuario's primary Google Workspace email |
| Binding | HTTP-POST (para ACS), HTTP-Redirect (para SSO URL) |

## Workflow

### Step 1: Prepare el Identity Provider

**For Okta:**
1. Navigate to Applications > Add Application > Search "Google Workspace"
2. Configure el Google Workspace app con your domain
3. Assign users/groups to el application
4. Download el IdP metadata o note: SSO URL, Entity ID, Certificate

**For Azure AD (Microsoft Entra ID):**
1. Navigate to Enterprise Applications > New Application > Google Cloud/Workspace
2. Configure Single sign-on > SAML
3. Set Basic SAML Configuraci?n:
   - Identifier (Entity ID): `google.com`
   - Reply URL (ACS): `https://www.google.com/a/{your-domain}/acs`
   - Sign on URL: `https://www.google.com/a/{your-domain}/ServiceLogin`
4. Download Federation Metadata XML o Certificate (Base64)

**For ADFS:**
1. Add Relying Party Trust mediante federation metadata
2. Configure claim rules to pass NameID as email address
3. Export el token-signing certificate

### Step 2: Configure Google Workspace SSO

1. Sign in to Google Admin Console (admin.google.com) as Super Admin
2. Navigate to Seguridad > Autenticaci?n > SSO con third-party IdP
3. Click "Add SSO profile" o configure el default profile

**Third-Party SSO Profile Settings:**

| Setting | Value |
|---------|-------|
| Set up SSO con third-party IdP | Enabled |
| Sign-in page URL | IdP's SAML SSO endpoint (e.g., `https://idp.example.com/sso/saml`) |
| Sign-out page URL | IdP's logout URL (e.g., `https://idp.example.com/slo`) |
| Change password URL | IdP's password change URL |
| Verification certificate | Upload IdP's X.509 signing certificate |
| Use a domain-specific issuer | Enabled (uses `google.com/a/{domain}` as entity ID) |

### Step 3: Assign SSO Profile to Usuarios

SSO profiles puede be applied at different scopes:

```
Organization-wide (all users)
    │
    ├── Org Unit level (specific departments)
    │   ├── Engineering OU → SSO via Okta
    │   ├── Marketing OU → SSO via Azure AD
    │   └── Contractors OU → SSO via specific IdP
    │
    └── Group level (specific security groups)
        └── VPN Users → SSO with additional MFA
```

1. Navigate to Seguridad > Autenticaci?n > SSO con third-party IdP
2. Select el SSO profile to assign
3. Choose organizational units o groups
4. Save y wait para propagation (up to 24 hours, typically minutes)

### Step 4: Configure Red Masks (Opcional)

Red masks control when SSO is enforced based on el user's IP:

- If el user's IP matches a network mask, they use Google's sign-in page
- If el user's IP does NOT match, they are redirected to el IdP

This is useful para allowing direct Google login desde corporate network while enforcing SSO para external access.

### Step 5: Test SSO

1. Open un incognito browser window
2. Navigate to `https://mail.google.com/a/{your-domain}`
3. Verify redirect to IdP sign-in page
4. Authenticate at el IdP
5. Verify successful redirect back to Google Workspace
6. Test sign-out flow redirects to IdP logout page
7. Test con user not assigned in IdP (deber?a fail)

## Validaci?n Checklist

- [ ] IdP SAML application configured con correct ACS URL y Entity ID
- [ ] IdP signing certificate uploaded to Google Admin Console
- [ ] SSO profile assigned to target organizational units/groups
- [ ] SAML assertion includes correct NameID (email format)
- [ ] MFA enforced at IdP para all Google Workspace users
- [ ] Sign-out URL configured to terminate IdP session
- [ ] Red masks configured if internal/external access differs
- [ ] Break-glass Super Admin accounts bypass SSO (use Google auth)
- [ ] SSO tested con multiple user types (admin, standard, contractor)
- [ ] SAML response signature validated successfully
- [ ] Error handling tested (expired cert, invalid user, clock skew)

## Referencias

- [Google Workspace SSO Configuraci?n Guide](https://support.google.com/a/answer/12032922)
- [Set Up Custom SAML App - Google](https://support.google.com/a/answer/6087519)
- [Okta Google Workspace SAML Guide](https://saml-doc.okta.com/SAML_Docs/How-to-Habilitar-SAML-2.0-in-Google-Apps.html)
- [SAML 2.0 Technical Descripci?n general - OASIS](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html)
