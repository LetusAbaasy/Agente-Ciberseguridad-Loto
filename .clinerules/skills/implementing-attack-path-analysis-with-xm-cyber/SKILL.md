---
name: implementing-attack-path-analysis-with-xm-cyber
description: Despliega la plataforma de gestión continua de exposición de XM Cyber para
  construir grafos de ataque que encadenan vulnerabilidades, errores de configuración,
  riesgos de identidad y debilidades de credenciales hacia activos críticos, identificando
  la pequeña fracción de exposiciones ubicadas en "choke points" convergentes. Úsalo al
  mapear rutas de ataque en un entorno o priorizar la remediación dentro de un programa de
  gestión continua de exposición a amenazas (CTEM).
domain: cybersecurity
subdomain: vulnerability-management
tags:
- xm-cyber
- attack-path-analysis
- exposure-management
- ctem
- choke-points
- breach-simulation
- attack-surface
nist_csf:
- ID.RA-01
- ID.RA-02
- ID.IM-02
- ID.RA-06
mitre_attack:
- T1190
- T1203
- T1068
---
# Implementación de Análisis de Rutas de Ataque con XM Cyber

## Descripción General
XM Cyber es una plataforma de gestión continua de exposición que utiliza análisis de grafos de ataque para identificar cómo los adversarios pueden encadenar exposiciones —vulnerabilidades, errores de configuración, riesgos de identidad y debilidades de credenciales— para alcanzar activos críticos del negocio. Según la investigación de XM Cyber de 2024 que analizó más de 40 millones de exposiciones en 11,5 millones de entidades, las organizaciones suelen tener alrededor de 15.000 exposiciones explotables, pero los CVE tradicionales representan menos del 1% del total. La plataforma identifica que solo el 2% de las exposiciones residen en "choke points" de rutas de ataque convergentes, lo que permite a los equipos de seguridad centrarse en las correcciones que eliminan el mayor riesgo con el menor esfuerzo.


## Cuándo Usar

- Al desplegar o configurar capacidades de análisis de rutas de ataque con XM Cyber en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Prerrequisitos
- Licencia de plataforma XM Cyber y acceso al tenant
- Conectividad de red a los entornos monitoreados (local, nube, híbrido)
- Acceso administrativo para despliegue de agentes o integración sin agentes
- Acceso a las API del proveedor en la nube (AWS, Azure, GCP) para análisis de rutas de ataque en la nube
- Acceso de lectura a Active Directory para modelado de rutas de ataque basadas en identidad
- CMDB o inventario de activos que defina los activos críticos del negocio

## Conceptos Clave

### Análisis de Grafos de Ataque
A diferencia del escaneo puntual de vulnerabilidades, XM Cyber modela continuamente todas las rutas de ataque posibles en todo el entorno:

| Escaneo Tradicional | Análisis de Rutas de Ataque de XM Cyber |
|---------------------|-----------------------------------------|
| Lista vulnerabilidades individuales | Mapea rutas de ataque encadenadas |
| Puntúa por severidad CVSS | Puntúa por alcanzabilidad hacia activos críticos |
| Evaluación puntual | Modelado continuo en tiempo real |
| Sin contexto de movimiento lateral | Modela cadenas completas de movimiento lateral |
| Trata cada vulnerabilidad por separado | Muestra cómo se encadenan las vulnerabilidades |

### Métricas Clave de la Investigación de XM Cyber (2024)

| Hallazgo | Estadística |
|----------|-------------|
| Exposiciones promedio por organización | ~15.000 |
| Exposiciones basadas en CVE | < 1% del total |
| Exposiciones por errores de configuración | ~80% del total |
| Exposiciones en choke points críticos | 2% |
| Organizaciones donde un atacante puede pivotar de on-prem a la nube | 70% |
| Activos críticos en la nube comprometibles en 2 saltos | 93% |
| Exposiciones de activos críticos en plataformas cloud | 56% |

### Concepto de Choke Point
Un choke point es una única entidad (host, identidad, credencial, error de configuración) ubicada en la intersección de múltiples rutas de ataque que conducen a activos críticos. Corregir un choke point elimina múltiples rutas de ataque simultáneamente, proporcionando la máxima reducción de riesgo por esfuerzo de remediación.

```
Attack Path 1:  Web Server -> SQL Injection -> DB Admin Creds
                                                    \
Attack Path 2:  VPN -> Stolen Creds -> File Server   -> Domain Controller
                                                    /     (Critical Asset)
Attack Path 3:  Workstation -> Mimikatz -> Cached Creds
                                    ^
                              CHOKE POINT
                     (Cached Domain Admin credential)
```

### Categorías de Exposición

| Categoría | % de Exposiciones | Ejemplos |
|-----------|-------------------|----------|
| Identity & Credentials | 40% | Credenciales en caché, cuentas con privilegios excesivos, SPN Kerberoastable |
| Misconfigurations | 38% | Recursos compartidos abiertos, permisos débiles, falta de endurecimiento |
| Network Exposures | 12% | Puertos abiertos, redes planas, falta de segmentación |
| Software Vulnerabilities | 8% | CVE sin parchear, software desactualizado |
| Cloud Exposures | 2% | Errores de IAM, almacenamiento público, roles demasiado permisivos |

## Flujo de Trabajo

### Paso 1: Definir Activos Críticos (Contexto de Negocio)

```
Critical Asset Definition:
    Tier 1 - Crown Jewels:
        - Domain Controllers (Active Directory)
        - Database servers with PII/financial data
        - ERP systems (SAP, Oracle)
        - Certificate Authority servers
        - Backup infrastructure (Veeam, Commvault)

    Tier 2 - High Value:
        - Email servers (Exchange)
        - File servers with IP/trade secrets
        - CI/CD pipeline servers
        - Jump servers / PAM vaults

    Tier 3 - Supporting Infrastructure:
        - DNS/DHCP servers
        - Monitoring systems
        - Logging infrastructure
```

### Paso 2: Desplegar Sensores de XM Cyber

```
Deployment Architecture:
    On-Premises:
        - Install XM Cyber sensor on management server
        - Configure AD integration (read-only service account)
        - Enable network discovery protocols
        - Set scanning scope (IP ranges, AD OUs)

    Cloud (AWS):
        - Deploy XM Cyber CloudConnect via CloudFormation
        - Configure IAM role with read-only permissions
        - Enable cross-account scanning for multi-account orgs

    Cloud (Azure):
        - Deploy via Azure Marketplace
        - Configure Entra ID (Azure AD) integration
        - Grant Reader role on subscriptions

    Hybrid:
        - Configure cross-environment path analysis
        - Map on-premises to cloud trust relationships
        - Enable identity correlation across environments
```

### Paso 3: Configurar Escenarios de Ataque

```
Scenario 1: External Attacker to Domain Admin
    Starting Point:  Internet-facing assets
    Target:          Domain Admin privileges
    Attack Techniques: Exploit public CVEs, credential theft,
                      lateral movement, privilege escalation

Scenario 2: Insider Threat to Financial Data
    Starting Point:  Any corporate workstation
    Target:          Financial database servers
    Attack Techniques: Credential harvesting, share enumeration,
                      privilege escalation, data access

Scenario 3: Cloud Account Takeover
    Starting Point:  Compromised cloud IAM user
    Target:          Production cloud infrastructure
    Attack Techniques: IAM privilege escalation, cross-account
                      pivot, storage access, compute compromise

Scenario 4: Ransomware Propagation
    Starting Point:  Phished workstation
    Target:          Maximum host compromise (lateral spread)
    Attack Techniques: Credential reuse, SMB exploitation,
                      PsExec/WMI lateral movement
```

### Paso 4: Analizar Resultados de Rutas de Ataque

```python
# Interpreting XM Cyber attack path analysis results
def analyze_choke_points(attack_graph_results):
    """Analyze attack graph results for priority remediation."""

    choke_points = []
    for entity in attack_graph_results.get("entities", []):
        if entity.get("is_choke_point"):
            choke_points.append({
                "entity_name": entity["name"],
                "entity_type": entity["type"],
                "attack_paths_blocked": entity["paths_through"],
                "critical_assets_protected": entity["protects_assets"],
                "remediation_complexity": entity["fix_complexity"],
                "exposure_type": entity["exposure_category"],
            })

    # Sort by impact (paths blocked * assets protected)
    choke_points.sort(
        key=lambda x: x["attack_paths_blocked"] * len(x["critical_assets_protected"]),
        reverse=True
    )

    print(f"Total choke points identified: {len(choke_points)}")
    print(f"\nTop 10 choke points for maximum risk reduction:")
    for i, cp in enumerate(choke_points[:10], 1):
        print(f"  {i}. {cp['entity_name']} ({cp['entity_type']})")
        print(f"     Paths blocked: {cp['attack_paths_blocked']}")
        print(f"     Assets protected: {len(cp['critical_assets_protected'])}")
        print(f"     Exposure type: {cp['exposure_type']}")
        print(f"     Fix complexity: {cp['remediation_complexity']}")

    return choke_points
```

### Paso 5: Priorizar Remediación por Impacto

```
Remediation Priority Matrix:

Priority 1 (Immediate - 48h):
    - Choke points on paths to Tier 1 assets
    - Identity exposures (cached Domain Admin creds)
    - Internet-facing vulnerabilities with attack paths

Priority 2 (Urgent - 7 days):
    - Choke points on paths to Tier 2 assets
    - Cloud IAM misconfigurations with privilege escalation
    - Network segmentation gaps enabling lateral movement

Priority 3 (Important - 30 days):
    - Remaining choke points
    - Misconfigurations reducing defense depth
    - Non-critical software vulnerabilities on attack paths

Priority 4 (Standard - 90 days):
    - Exposures NOT on any attack path to critical assets
    - Informational findings
    - Hardening recommendations
```

## Mejores Prácticas
1. Define los activos críticos antes de desplegar la plataforma; las rutas de ataque sin contexto de objetivo no tienen sentido
2. Enfoca la remediación primero en los choke points; corregir el 2% de las exposiciones puede eliminar la mayoría del riesgo
3. Usa el contexto de rutas de ataque para justificar la urgencia de remediación ante los equipos de TI (muestra la cadena, no solo la vulnerabilidad)
4. Vuelve a ejecutar el análisis de rutas de ataque tras cada remediación para verificar que las rutas realmente se eliminaron
5. Incluye los entornos en la nube en el análisis; el 56% de las exposiciones de activos críticos existen en plataformas cloud
6. Monitorea nuevas rutas de ataque creadas por cambios de infraestructura (nuevos servidores, cambios de permisos)
7. Integra los hallazgos con sistemas de tickets para el seguimiento automatizado de la remediación

## Errores Comunes
- Centrarse únicamente en CVE cuando el 80% de las exposiciones provienen de errores de configuración
- No definir los activos críticos, lo que lleva a un análisis de rutas de ataque sin enfoque
- Tratar todas las exposiciones por igual en lugar de priorizar los choke points
- Ignorar las rutas de ataque basadas en identidad (credenciales en caché, cuentas Kerberoastable)
- No correlacionar rutas de ataque locales y en la nube en entornos híbridos
- Ejecutar el análisis una sola vez en lugar de hacerlo de forma continua

## Habilidades Relacionadas
- implementing-continuous-security-validation-with-bas
- performing-asset-criticality-scoring-for-vulns
- detecting-lateral-movement-in-network
- exploiting-active-directory-with-bloodhound
