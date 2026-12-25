---
name: performing-entitlement-review-with-sailpoint-iiq
description: 'Ejecuta revisiones de derechos y campa?as de certificaci?n de acceso en SailPoint
  IdentityIQ, cubriendo certificaciones de responsables, revisiones de derechos espec?ficas, validación del
  acceso basado en roles, corrección de infracciones de segregaci?n de funciones y flujos de trabajo de
  revocaci?n automatizados. ?salo al realizar la recertificaci?n peri?dica del acceso de usuarios, auditar la
  gobernanza de acceso de SailPoint IIQ o investigar infracciones de SOD.'
domain: cybersecurity
subdomain: identity-access-management
tags:
- SailPoint
- IdentityIQ
- access-review
- entitlement-certification
- IGA
- access-governance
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
  - defense-impairment
  - resource-development
  techniques:
  - id: T1586
    name: Compromise Accounts
    tactic: resource-development
    source: attack
  - id: F1033
    name: Insider Access Abuse
    tactic: initial-access
    source: f3
  - id: F1005
    name: Account Manipulation
    tactic: positioning
    source: f3
  - id: F1005.002
    name: 'Account Manipulation: Add Authorized User'
    tactic: positioning
    source: f3
  - id: F1005.007
    name: 'Account Manipulation: Enable Account Features'
    tactic: defense-impairment
    source: f3
---

# Realizar una revisión de derechos con SailPoint IdentityIQ

## Cu?ndo utilizarlo

- Se requieren campa?as trimestrales o anuales de certificaci?n de acceso para cumplir con SOX, HIPAA o PCI-DSS.
- La organizaci?n necesita revisiones automatizadas del acceso basadas en responsables para todos sus subordinados directos.
- Se necesitan revisiones espec?ficas de derechos para aplicaciones sensibles o roles con privilegios elevados.
- Es necesario identificar y corregir las infracciones de segregaci?n de funciones (SOD).
- Es necesario descubrir y limpiar cuentas hu?rfanas y derechos excesivos.
- Los hallazgos de auditor?a requieren pruebas de la revisión peri?dica del acceso y seguimiento de las medidas correctivas.

**No lo utilices** para decisiones de control de acceso en tiempo real; las certificaciones de IdentityIQ son procesos de revisión peri?dica dise?ados para la gobernanza y la validación del cumplimiento.

## Requisitos previos

- SailPoint IdentityIQ 8.2+ implementado con un backend de base de datos (Oracle, MySQL o SQL Server).
- Conectores de aplicaciones configurados para todos los sistemas incluidos en el alcance (Active Directory, LDAP, bases de datos y aplicaciones SaaS).
- Cubos de identidad agregados con datos de derechos actuales de todas las fuentes conectadas.
- Servidor de correo configurado para las notificaciones de certificaci?n.
- Jerarqu?a de responsables definida en el modelo de identidad.
- Roles empresariales y glosario de derechos completados para proporcionar contexto al revisor.

## Flujo de trabajo

### Paso 1: Definir la estrategia de la campa?a de certificaci?n

Planifica el alcance de la certificaci?n y las asignaciones de revisores:

```java
// SailPoint IdentityIQ BeanShell - Campaign Configuration
import sailpoint.object.*;
import sailpoint.api.*;
import java.util.*;

// Define campaign schedule for quarterly manager certifications
CertificationSchedule schedule = new CertificationSchedule();
schedule.setName("Q1-2026-Manager-Access-Review");
schedule.setDescription("Quarterly manager certification for all active employees");
schedule.setType(Certification.Type.Manager);

// Configure campaign scope
CertificationDefinition certDef = new CertificationDefinition();
certDef.setName("Q1 Manager Certification");
certDef.setOwner(context.getObjectByName(Identity.class, "cert-admin"));

// Set certification options
certDef.setCertifierSelectionType(CertificationDefinition.CertifierSelectionType.Manager);
certDef.setIncludeEntitlements(true);
certDef.setIncludeRoles(true);
certDef.setIncludeAccounts(true);
certDef.setIncludeAdditionalEntitlements(true);

// Exclude service accounts from manager reviews
Filter exclusionFilter = Filter.ne("type", "service");
certDef.setExclusionFilter(exclusionFilter);

// Configure notification settings
certDef.setNotificationEnabled(true);
certDef.setReminderFrequency(7); // days
certDef.setEscalationEnabled(true);
certDef.setEscalationDays(14);
certDef.setEscalationRecipient("security-governance-team");

// Set active period
certDef.setActivePeriodDays(30);
certDef.setAutoCloseEnabled(true);
certDef.setDefaultRevoke(true); // Revoke if not reviewed

context.saveObject(certDef);
context.commitTransaction();
```

### Paso 2: Configurar la certificaci?n espec?fica de derechos

Configura revisiones centradas en aplicaciones de alto riesgo y derechos privilegiados:

```java
// Targeted certification for privileged access review
import sailpoint.object.*;
import sailpoint.api.*;

CertificationDefinition targetedCert = new CertificationDefinition();
targetedCert.setName("Privileged Access Targeted Review");
targetedCert.setType(Certification.Type.ApplicationOwner);

// Scope to specific high-risk applications
List applicationNames = new ArrayList();
applicationNames.add("Active Directory");
applicationNames.add("AWS IAM");
applicationNames.add("Oracle EBS");
applicationNames.add("SAP GRC");
applicationNames.add("CyberArk Vault");
targetedCert.setApplicationNames(applicationNames);

// Filter for privileged entitlements only
String entitlementFilter = "entitlement.classification == \"Privileged\" " +
    "|| entitlement.riskScore > 800 " +
    "|| entitlement.name.contains(\"Admin\") " +
    "|| entitlement.name.contains(\"Root\") " +
    "|| entitlement.name.contains(\"DBA\")";
targetedCert.setEntitlementFilter(entitlementFilter);

// Assign application owners as certifiers
targetedCert.setCertifierSelectionType(
    CertificationDefinition.CertifierSelectionType.ApplicationOwner
);

// Configure approval workflow
targetedCert.setApprovalRequired(true);
targetedCert.setSignOffRequired(true);
targetedCert.setReasonRequired(true);

// Enable SOD policy check during certification
targetedCert.setCheckSodPolicies(true);
targetedCert.setSodPolicyAction(CertificationDefinition.SodPolicyAction.Flag);

context.saveObject(targetedCert);
context.commitTransaction();
```

### Paso 3: Implementar comprobaciones de pol?ticas SOD en las certificaciones

Define pol?ticas de segregaci?n de funciones que se?alen infracciones durante las revisiones:

```java
// Create SOD policy for financial system access conflicts
import sailpoint.object.*;
import sailpoint.object.Policy;

Policy sodPolicy = new Policy();
sodPolicy.setName("Financial SOD - AP/AR Conflict");
sodPolicy.setType(Policy.TYPE_SOD);
sodPolicy.setDescription("Prevents users from having both Accounts Payable " +
    "and Accounts Receivable access simultaneously");
sodPolicy.setViolationOwner(
    context.getObjectByName(Identity.class, "compliance-team")
);

// Define conflicting entitlements
SODConstraint constraint = new SODConstraint();
constraint.setName("AP-AR Separation");

// Left side: Accounts Payable entitlements
PolicyConstraint leftSide = new PolicyConstraint();
leftSide.setApplication("SAP ERP");
leftSide.addEntitlement("SAP_AP_PROCESSOR");
leftSide.addEntitlement("SAP_AP_APPROVER");
leftSide.addEntitlement("SAP_AP_ADMIN");
constraint.setLeftConstraint(leftSide);

// Right side: Accounts Receivable entitlements
PolicyConstraint rightSide = new PolicyConstraint();
rightSide.setApplication("SAP ERP");
rightSide.addEntitlement("SAP_AR_PROCESSOR");
rightSide.addEntitlement("SAP_AR_APPROVER");
rightSide.addEntitlement("SAP_AR_ADMIN");
constraint.setRightConstraint(rightSide);

// Set violation severity and remediation
constraint.setViolationSeverity("High");
constraint.setCompensatingControl("Dual approval required for transactions > $10,000");

sodPolicy.addConstraint(constraint);
context.saveObject(sodPolicy);
context.commitTransaction();
```

### Paso 4: Configurar flujos de trabajo de revocaci?n y corrección

Automatiza la eliminaci?n del acceso cuando los certificadores revoquen derechos:

```java
// Configure automatic provisioning for revoked entitlements
import sailpoint.object.*;
import sailpoint.api.*;

// Create remediation workflow
Workflow remediationWorkflow = new Workflow();
remediationWorkflow.setName("Certification Revocation Workflow");
remediationWorkflow.setType(Workflow.Type.CertificationRemediation);

// Step 1: Create provisioning plan for revocation
Step createPlan = new Step();
createPlan.setName("Create Revocation Plan");
createPlan.setScript(
    "import sailpoint.object.ProvisioningPlan;\n" +
    "import sailpoint.object.ProvisioningPlan.AccountRequest;\n" +
    "import sailpoint.object.ProvisioningPlan.AttributeRequest;\n\n" +
    "ProvisioningPlan plan = new ProvisioningPlan();\n" +
    "plan.setIdentity(identity);\n" +
    "AccountRequest acctReq = new AccountRequest();\n" +
    "acctReq.setApplication(applicationName);\n" +
    "acctReq.setOperation(AccountRequest.Operation.Modify);\n" +
    "AttributeRequest attrReq = new AttributeRequest();\n" +
    "attrReq.setName(entitlementAttribute);\n" +
    "attrReq.setValue(entitlementValue);\n" +
    "attrReq.setOperation(ProvisioningPlan.Operation.Remove);\n" +
    "acctReq.add(attrReq);\n" +
    "plan.add(acctReq);\n" +
    "return plan;"
);

// Step 2: Execute provisioning with retry logic
Step executeProvisioning = new Step();
executeProvisioning.setName("Execute Revocation");
executeProvisioning.setScript(
    "import sailpoint.api.Provisioner;\n" +
    "Provisioner provisioner = new Provisioner(context);\n" +
    "provisioner.setNoTriggers(false);\n" +
    "ProvisioningResult result = provisioner.execute(plan);\n" +
    "if (result.isCommitted()) {\n" +
    "    auditEvent(\"Entitlement revoked successfully\", identity, plan);\n" +
    "} else {\n" +
    "    openWorkItem(\"Manual revocation required\", identity, plan);\n" +
    "}"
);

// Step 3: Send notification to user and manager
Step notification = new Step();
notification.setName("Send Revocation Notification");
notification.setScript(
    "import sailpoint.tools.EmailTemplate;\n" +
    "EmailTemplate template = context.getObjectByName(\n" +
    "    EmailTemplate.class, \"Access Revocation Notification\");\n" +
    "Map args = new HashMap();\n" +
    "args.put(\"identityName\", identity.getDisplayName());\n" +
    "args.put(\"applicationName\", applicationName);\n" +
    "args.put(\"entitlementName\", entitlementValue);\n" +
    "args.put(\"certifierName\", certifier.getDisplayName());\n" +
    "args.put(\"revocationReason\", decisionReason);\n" +
    "context.sendEmailNotification(template, args);"
);

context.saveObject(remediationWorkflow);
context.commitTransaction();
```

### Paso 5: Supervisar el progreso de las campa?as y las m?tricas de cumplimiento

Realiza el seguimiento de la finalizaci?n de las certificaciones y genera pruebas de cumplimiento:

```java
// Campaign monitoring and reporting script
import sailpoint.object.*;
import sailpoint.api.*;
import java.util.*;

// Get all active certification campaigns
QueryOptions qo = new QueryOptions();
qo.addFilter(Filter.eq("phase", Certification.Phase.Active));
Iterator certIterator = context.search(Certification.class, qo);

while (certIterator.hasNext()) {
    Certification cert = certIterator.next();

    System.out.println("Campaign: " + cert.getName());
    System.out.println("  Type: " + cert.getType());
    System.out.println("  Phase: " + cert.getPhase());
    System.out.println("  Due Date: " + cert.getExpiration());

    // Get completion statistics
    CertificationStats stats = cert.getStatistics();
    int totalItems = stats.getTotalEntities();
    int completedItems = stats.getCompletedEntities();
    int pendingItems = totalItems - completedItems;
    double completionPct = (completedItems * 100.0) / totalItems;

    System.out.println("  Total Items: " + totalItems);
    System.out.println("  Completed: " + completedItems + " (" +
        String.format("%.1f", completionPct) + "%)");
    System.out.println("  Pending: " + pendingItems);

    // Decision breakdown
    int approved = stats.getApprovedCount();
    int revoked = stats.getRevokedCount();
    int mitigated = stats.getMitigatedCount();
    int delegated = stats.getDelegatedCount();

    System.out.println("  Decisions:");
    System.out.println("    Approved: " + approved);
    System.out.println("    Revoked: " + revoked);
    System.out.println("    Mitigated: " + mitigated);
    System.out.println("    Delegated: " + delegated);

    // Identify overdue certifiers
    List certifiers = cert.getCertifiers();
    for (Object certObj : certifiers) {
        CertificationEntity entity = (CertificationEntity) certObj;
        if (!entity.isCompleted() && cert.isOverdue()) {
            System.out.println("  [OVERDUE] Certifier: " +
                entity.getCertifier().getDisplayName());
        }
    }
    System.out.println();
}
```

### Paso 6: Generar pruebas e informes de auditor?a

Exporta los resultados de certificaci?n para que los revisen los auditores:

```java
// Generate audit report for completed certifications
import sailpoint.object.*;
import sailpoint.api.*;
import sailpoint.tools.Util;

// Query completed certifications for the audit period
QueryOptions qo = new QueryOptions();
qo.addFilter(Filter.eq("phase", Certification.Phase.End));
qo.addFilter(Filter.ge("signed", Util.stringToDate("2026-01-01")));
qo.addFilter(Filter.le("signed", Util.stringToDate("2026-03-31")));

List results = context.getObjects(Certification.class, qo);

StringBuilder auditReport = new StringBuilder();
auditReport.append("ACCESS CERTIFICATION AUDIT REPORT\n");
auditReport.append("Period: Q1 2026\n");
auditReport.append("Generated: " + new Date() + "\n");
auditReport.append("=".repeat(50) + "\n\n");

int totalCampaigns = 0;
int totalDecisions = 0;
int totalRevocations = 0;

for (Certification cert : results) {
    totalCampaigns++;
    CertificationStats stats = cert.getStatistics();

    auditReport.append("Campaign: " + cert.getName() + "\n");
    auditReport.append("  Certifier: " + cert.getCertifiers().size() + " reviewers\n");
    auditReport.append("  Items Reviewed: " + stats.getTotalEntities() + "\n");
    auditReport.append("  Approved: " + stats.getApprovedCount() + "\n");
    auditReport.append("  Revoked: " + stats.getRevokedCount() + "\n");
    auditReport.append("  Completed: " + cert.getSigned() + "\n");
    auditReport.append("  Sign-off: " + (cert.isSignedOff() ? "YES" : "NO") + "\n\n");

    totalDecisions += stats.getTotalEntities();
    totalRevocations += stats.getRevokedCount();
}

auditReport.append("SUMMARY\n");
auditReport.append("Total Campaigns: " + totalCampaigns + "\n");
auditReport.append("Total Decisions: " + totalDecisions + "\n");
auditReport.append("Total Revocations: " + totalRevocations + "\n");
auditReport.append("Revocation Rate: " +
    String.format("%.1f%%", (totalRevocations * 100.0) / totalDecisions));

System.out.println(auditReport.toString());
```

## Conceptos clave

| T?rmino | Definici?n |
|------|------------|
| **Campa?a de certificaci?n** | Proceso de revisión organizado en el que certificadores designados validan si los usuarios deben conservar sus derechos de acceso actuales en una o m?s aplicaciones |
| **Revisión de acceso** | Unidad de revisión individual dentro de una campa?a en la que un certificador examina derechos espec?ficos de un usuario y decide aprobarlos o revocarlos |
| **Derecho** | Permiso espec?fico, pertenencia a un grupo, rol o derecho de acceso concedido a una identidad en una aplicaci?n de destino |
| **Certificador** | Revisor responsable de tomar decisiones de acceso, normalmente un responsable, propietario de aplicaci?n o propietario de datos |
| **Revocaci?n** | Decisi?n de eliminar un derecho de un usuario, que activa una solicitud de aprovisionamiento a la aplicaci?n de destino para retirar el acceso |
| **Infracci?n de SOD** | Conflicto de segregaci?n de funciones en el que un usuario posee derechos de dos o m?s grupos de acceso incompatibles, lo que crea un riesgo de segregaci?n |
| **Corrección** | Proceso automatizado o manual para eliminar el acceso revocado de los sistemas de destino despu?s de las decisiones de certificaci?n |

## Herramientas y sistemas

- **SailPoint IdentityIQ**: Plataforma empresarial de gobernanza de identidades que proporciona certificaciones de acceso, gesti?n del ciclo de vida e informes de cumplimiento.
- **IdentityIQ Compliance Manager**: M?dulo para ejecutar campa?as de certificaci?n, hacer seguimiento del progreso de los revisores y generar pruebas de cumplimiento.
- **SailPoint REST API**: Interfaz program?tica para automatizar campa?as de certificaci?n, consultar su estado y extraer datos de auditor?a.
- **IdentityIQ Report Builder**: Motor integrado de informes para generar estad?sticas de revisiones de acceso, res?menes de infracciones de SOD y an?lisis de tendencias.

## Escenarios comunes

### Escenario: revisión trimestral de acceso para el cumplimiento de SOX

**Contexto**: Una empresa que cotiza en bolsa debe demostrar revisiones trimestrales del acceso a todas las aplicaciones financieras conforme a la Secci?n 404 de SOX. El proceso manual de revisión anterior tardaba 6 semanas y produc?a resultados incoherentes.

**Enfoque**:
1. Define el alcance de las aplicaciones: SAP ERP, Oracle Financials, plataformas bancarias y sistemas de tesorer?a.
2. Configura certificaciones de responsables con un per?odo activo de 30 d?as para la revisión general del acceso.
3. Crea certificaciones espec?ficas de derechos para roles financieros privilegiados, con el propietario de la aplicaci?n como certificador.
4. Habilita comprobaciones de pol?ticas SOD para se?alar conflictos de AP/AR, contabilizaci?n/aprobaci?n de GL y administraci?n de usuarios/transacciones.
5. Configura recordatorios autom?ticos a los 7, 14 y 21 d?as, con escalamiento al equipo de cumplimiento el d?a 25.
6. Establece la revocaci?n predeterminada para los elementos no revisados al finalizar la campa?a, a fin de exigir responsabilidad sobre la finalizaci?n.
7. Genera informes de certificaci?n firmados con el registro de auditor?a de decisiones para los auditores externos.
8. Haz seguimiento de la finalizaci?n de las revocaciones para asegurar que todo acceso denegado se elimine realmente de los sistemas de destino.

**Errores frecuentes**:
- No rellenar previamente las descripciones de los derechos hace que los certificadores aprueben todo lo que no entienden.
- Configurar campa?as demasiado cortas (menos de 21 d?as) produce aprobaciones autom?ticas y revisiones de baja calidad.
- No validar que las revocaciones se aprovisionen realmente en los sistemas de destino deja el acceso activo aunque se haya aprobado su retirada en papel.
- Omitir del alcance de revisión las cuentas de servicio que tienen acceso a sistemas financieros.

## Formato de salida

```
ACCESS CERTIFICATION CAMPAIGN REPORT
=======================================
Campaign:          Q1-2026 Manager Access Review
Type:              Manager Certification
Period:            2026-01-15 to 2026-02-14
Status:            COMPLETED

COVERAGE
Identities Reviewed:    2,847
Applications In Scope:  34
Total Entitlements:     18,392

DECISION SUMMARY
Approved:              16,841 (91.6%)
Revoked:                1,203 (6.5%)
Mitigated:                 198 (1.1%)
Delegated:                 150 (0.8%)

REVOCATION STATUS
Provisioned:            1,089 / 1,203 (90.5%)
Pending:                   87
Failed:                    27 (manual work items created)

SOD VIOLATIONS
Flagged:                   43
Remediated:                31
Compensating Controls:     12

CERTIFIER COMPLIANCE
On-Time Completion:     89.3%
Required Escalation:    14 certifiers
Average Review Time:    3.2 minutes per item

SIGN-OFF
Campaign Signed:        2026-02-14 by compliance-admin
Audit Evidence:         Exported to /reports/Q1-2026-cert-evidence.pdf
```
