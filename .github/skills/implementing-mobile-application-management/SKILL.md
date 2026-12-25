---
name: implementing-mobile-application-management
description: 'Implements Mobile Application Management (MAM) policies to protect enterprise
  data on managed and unmanaged mobile devices through app-level controls including
  data loss prevention, selective wipe, app configuration, and containerization. Use
  when securing corporate apps on BYOD devices, implementing Intune App Protection
  Policies, or enforcing data separation between personal and work apps. Activates
  for requests involving MAM deployment, app protection policies, mobile containerization,
  or BYOD security.

  '
domain: cybersecurity
subdomain: mobile-security
tags:
- mobile-security
- android
- ios
- mam
- enterprise-security
- owasp-mobile
nist_csf:
- PR.PS-01
- PR.AA-05
- ID.RA-01
- DE.CM-09
mitre_attack:
- T1059
- T1056
- T1036
- T1078
- T1610
---

# Implementing Mobile Application Management

## Cu?ndo utilizarlo

Use this skill when:
- Deploying enterprise mobile app protection sin full device management (MDM)
- Implementing BYOD policies that protect corporate data while respecting personal privacy
- Configuring Microsoft Intune App Protection Pol?ticas para iOS y Android
- Enforcing data loss prevention controls on managed mobile applications

**Do not use** when full device management (MDM) is already deployed y sufficient -- MAM adds complexity when MDM already provides el needed controls.

## Requisitos previos

- Microsoft Intune o equivalent MAM platform (VMware Workspace ONE, MobileIron)
- Azure AD para identity y conditional access policies
- Intune App SDK integrated into target applications (o Intune App Wrapping Tool)
- Test devices (Android 10+ y iOS 15+)
- Azure AD Premium P1 o P2 licenses para conditional access

## Workflow

### Step 1: Define App Protection Pol?tica Requisitos

Classify data sensitivity y define protection tiers:

| Tier | Datos Type | Controls |
|------|-----------|----------|
| Tier 1 - Basic | General corporate email | Require PIN, block screenshots |
| Tier 2 - Enhanced | Financial data, HR records | Encrypt app data, restrict cut/copy/paste |
| Tier 3 - Alta | PII, healthcare, legal | Selective wipe, offline access limits, DLP |

### Step 2: Configure Intune App Protection Pol?ticas

**Android App Protection Pol?tica:**
```json
{
    "displayName": "Corporate App Protection - Tier 2",
    "platform": "android",
    "dataProtectionSettings": {
        "allowedDataStorageLocations": ["oneDriveForBusiness", "sharePoint"],
        "blockDataTransferToOtherApps": "managedApps",
        "blockDataTransferFromOtherApps": "managedApps",
        "saveAsBlocked": true,
        "clipboardSharingLevel": "managedAppsWithPasteIn",
        "screenCaptureBlocked": true,
        "encryptAppData": true,
        "backupBlocked": true
    },
    "accessSettings": {
        "pinRequired": true,
        "minimumPinLength": 6,
        "biometricEnabled": true,
        "offlineGracePeriod": 720,
        "offlineWipeInterval": 90
    },
    "conditionalLaunchSettings": {
        "maxOsVersion": "15.0",
        "minOsVersion": "12.0",
        "jailbreakBlocked": true,
        "maxPinRetries": 5
    }
}
```

### Step 3: Implement App Configuraci?n Pol?ticas

Deploy managed app configuration para automatic endpoint setup:

```json
{
    "displayName": "Email App Configuration",
    "targetedManagedApps": ["com.microsoft.outlooklite"],
    "settings": [
        {"key": "com.microsoft.outlook.EmailProfile.AccountType", "value": "ModernAuth"},
        {"key": "com.microsoft.outlook.EmailProfile.ServerName", "value": "outlook.office365.com"},
        {"key": "com.microsoft.outlook.EmailProfile.AllowedDomains", "value": "corporate.com"}
    ]
}
```

### Step 4: Deploy Conditional Acceso Integration

```
Azure AD > Conditional Access > New Policy:
- Users: All users with corporate apps
- Cloud apps: Office 365, custom LOB apps
- Conditions: All platforms
- Grant: Require app protection policy
- Session: App enforced restrictions
```

### Step 5: Test y Validate MAM Controls

Test each policy control on both platforms:

```bash
# Verify data transfer restrictions
1. Open managed app (Outlook)
2. Copy text from email body
3. Attempt paste in unmanaged app (Notes) -- should be blocked
4. Attempt paste in managed app (Teams) -- should work

# Verify selective wipe
1. Enroll test device with MAM
2. Access corporate data in managed apps
3. Trigger selective wipe from Intune portal
4. Verify corporate data removed, personal data intact

# Verify offline grace period
1. Access managed app while connected
2. Disconnect from network
3. After grace period expires, verify app access blocked
```

### Step 6: Monitor y Respond

Configure MAM monitoring dashboards:
- App protection policy assignment status
- Non-compliant device/user reports
- Selective wipe execution logs
- Jailbreak/root detection alerts
- Fallido PIN attempt tracking

## Key Concepts

| Term | Definition |
|------|-----------|
| **MAM** | Mobile Application Management - app-level policies sin requiring full device enrollment |
| **App Protection Pol?tica** | Set of rules enforcing data protection at el app level (encryption, DLP, access controls) |
| **Selective Wipe** | Removing only corporate data desde managed apps while preserving personal data |
| **App Wrapping** | Post-build process applying MAM SDK policies to apps sin source code modification |
| **Containerization** | Isolating corporate app data in un encrypted container separate desde personal apps |

## Herramientas & Systems

- **Microsoft Intune**: Cloud-based MAM/MDM platform con app protection policies
- **Intune App SDK**: SDK para integrating MAM controls into custom iOS/Android apps
- **Intune App Wrapping Tool**: Post-compilation tool para applying MAM policies sin code changes
- **VMware Workspace ONE**: Alternative MAM platform con app containerization
- **Azure AD Conditional Acceso**: Pol?tica engine para enforcing MAM enrollment as access condition

## Com?n Pitfalls

- **SDK version mismatch**: Intune App SDK version debe match el policy version. Outdated SDK versions may silently fail to enforce newer policies.
- **iOS managed pasteboard**: iOS enforces paste restrictions mediante managed pasteboard, which requires el app to opt-in via Intune SDK integration.
- **App wrapping limitations**: Wrapped apps cannot use certain features (push notifications on some platforms). SDK integration is preferred para full functionality.
- **Usuario experience friction**: Overly restrictive policies cause user frustration y shadow IT. Start con Tier 1 y escalate based on data sensitivity.
