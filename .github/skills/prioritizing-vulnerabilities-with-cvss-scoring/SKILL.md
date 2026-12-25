---
name: priorizacion-vulnerabilidades-con-cvss
description: El Sistema Común de Puntuación de Vulnerabilidades (CVSS) es el marco
  estándar de la industria mantenido por FIRST (Forum of Incident Response and Security
  Teams) para evaluar la severidad de las vulnerabilidades. CVSS v4.0 (r
domain: cybersecurity
subdomain: vulnerability-management
tags:
- gestion-vulnerabilidades
- cve
- cvss
- riesgo
- priorizacion
- nist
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
# Priorización de vulnerabilidades con puntuación CVSS

## Resumen
El Sistema Común de Puntuación de Vulnerabilidades (CVSS) es el marco estándar de la industria mantenido por FIRST (*Forum of Incident Response and Security Teams*) para evaluar la severidad de las vulnerabilidades. CVSS v4.0 (publicado en noviembre de 2023) introduce métricas refinadas para una puntuación más precisa. Esta habilidad cubre el cálculo de puntuaciones CVSS, la interpretación de cadenas vectoriales y el uso de CVSS junto con factores contextuales como EPSS y CISA KEV para una priorización eficaz de vulnerabilidades.


## Cuándo usar

- Al gestionar operaciones de seguridad que requieran priorizar vulnerabilidades con puntuación CVSS
- Al mejorar la madurez del programa de seguridad y los procesos operativos
- Al establecer procedimientos estandarizados para flujos de trabajo de equipos de seguridad
- Al integrar inteligencia de amenazas o datos de vulnerabilidades en las operaciones

## Prerrequisitos
- Comprensión de los tipos comunes de vulnerabilidades (desbordamiento de búfer, inyección, XSS, etc.)
- Familiaridad con conceptos de redes (vectores de ataque, protocolos)
- Acceso a NVD (*National Vulnerability Database*) para consultas CVE
- Resultados de escaneos de vulnerabilidades que requieran priorización

## Conceptos fundamentales

### Grupos de métricas de CVSS v4.0

#### 1. Métricas base (severidad intrínseca)
Representan las características inherentes de una vulnerabilidad:

**Métricas de explotabilidad:**
- **Vector de ataque (AV)**: Red (N), Adyacente (A), Local (L), Físico (P)
- **Complejidad de ataque (AC)**: Baja (L), Alta (H)
- **Requisitos de ataque (AT)**: Ninguno (N), Presente (P) - NUEVO en v4.0
- **Privilegios requeridos (PR)**: Ninguno (N), Bajos (L), Altos (H)
- **Interacción del usuario (UI)**: Ninguna (N), Pasiva (P), Activa (A) - Ampliado en v4.0

**Métricas de impacto (sistema vulnerable):**
- **Confidencialidad (VC)**: Ninguna (N), Baja (L), Alta (H)
- **Integridad (VI)**: Ninguna (N), Baja (L), Alta (H)
- **Disponibilidad (VA)**: Ninguna (N), Baja (L), Alta (H)

**Métricas de impacto (sistema posterior):**
- **Confidencialidad (SC)**: Ninguna (N), Baja (L), Alta (H)
- **Integridad (SI)**: Ninguna (N), Baja (L), Alta (H)
- **Disponibilidad (SA)**: Ninguna (N), Baja (L), Alta (H)

#### 2. Métricas de amenaza (contexto dinámico)
- **Madurez del exploit (E)**: Atacado (A), POC (P), No reportado (U)

#### 3. Métricas ambientales (específicas de la organización)
Versiones modificadas de las métricas base que reflejan el contexto local de despliegue, además de:
- **Requisito de confidencialidad (CR)**: Alto (H), Medio (M), Bajo (L)
- **Requisito de integridad (IR)**: Alto (H), Medio (M), Bajo (L)
- **Requisito de disponibilidad (AR)**: Alto (H), Medio (M), Bajo (L)

#### 4. Métricas suplementarias (información de asesoramiento)
- **Seguridad física (S)**: Presente (P), Insignificante (X)
- **Automatizable (AU)**: Sí (Y), No (N)
- **Recuperación (R)**: Automática (A), Usuario (U), Irrecuperable (I)
- **Densidad de valor (V)**: Difusa (D), Concentrada (C)
- **Esfuerzo de respuesta a vulnerabilidad (RE)**: Bajo (L), Moderado (M), Alto (H)
- **Urgencia del proveedor (U)**: Rojo, Ámbar, Verde, Claro

### Calificaciones de severidad de CVSS v4.0
| Rango de puntuación | Severidad |
|---------------------|-----------|
| 0.0 | Ninguna |
| 0.1 - 3.9 | Baja |
| 4.0 - 6.9 | Media |
| 7.0 - 8.9 | Alta |
| 9.0 - 10.0 | Crítica |

### Formato de cadena vectorial de CVSS v4.0
```
CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N
```
Este ejemplo representa una vulnerabilidad explotable por red que no requiere privilegios, ni interacción del usuario, ni requisitos de ataque, con alto impacto en la confidencialidad, integridad y disponibilidad del sistema vulnerable.

## Flujo de trabajo

### Paso 1: Evaluar las métricas base
Para cada vulnerabilidad, evalúe:

```
Example: CVE-2024-3094 (XZ Utils Backdoor)

Attack Vector:        Network (N)     - Exploitable over network
Attack Complexity:    High (H)        - Specific conditions required
Attack Requirements:  Present (P)     - Specific build/config needed
Privileges Required:  None (N)        - No authentication needed
User Interaction:     None (N)        - No victim action needed

Vulnerable System Impact:
  Confidentiality:    High (H)        - Complete access to SSH keys
  Integrity:          High (H)        - Arbitrary code execution
  Availability:       High (H)        - Full system compromise

Subsequent System Impact:
  Confidentiality:    High (H)        - Lateral movement possible
  Integrity:          High (H)        - Network-wide compromise
  Availability:       None (N)        - No downstream availability impact

Vector: CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N
```

### Paso 2: Aplicar contexto de inteligencia de amenazas
Enriquezca CVSS con datos reales de amenazas:

```
Exploit Maturity:     Attacked (A)    - Active exploitation in the wild
EPSS Score:           0.94            - 94% probability of exploitation in 30 days
CISA KEV:            Listed           - Mandatory remediation for federal agencies
```

### Paso 3: Calcular la puntuación ambiental
Ajuste según el contexto organizacional:

```
Confidentiality Req:  High (H)        - Handles PII/financial data
Integrity Req:        High (H)        - Critical business process
Availability Req:     Medium (M)      - Has DR/failover capability

Modified Attack Vector: Network (N)   - Internet-facing deployment
```

### Paso 4: Matriz de priorización multifactorial

Combine CVSS con factores adicionales de priorización:

| Factor | Peso | Fuente |
|--------|------|--------|
| Puntuación base CVSS | 25 % | NVD/Escáner |
| Puntuación EPSS | 25 % | API EPSS de FIRST |
| Criticidad del activo | 20 % | Inventario de activos/CMDB |
| Listado en CISA KEV | 15 % | Catálogo CISA |
| Exposición de red | 15 % | Datos de segmentación de red |

### Paso 5: Definir los SLA de remediación

| Nivel de prioridad | Rango CVSS | EPSS | Nivel de activo | SLA |
|--------------------|------------|------|-----------------|-----|
| P1 - Emergencia | 9.0-10.0 | >0.5 | Nivel 1 | 24-48 horas |
| P2 - Crítica | 7.0-8.9 | >0.3 | Nivel 1-2 | 7 días |
| P3 - Alta | 7.0-8.9 | <0.3 | Nivel 2-3 | 14 días |
| P4 - Media | 4.0-6.9 | Cualquiera | Cualquiera | 30 días |
| P5 - Baja | 0.1-3.9 | Cualquiera | Cualquiera | 90 días |

## Mejores prácticas
1. Nunca confíe únicamente en la puntuación base CVSS para la priorización
2. Incorpore siempre inteligencia de amenazas (EPSS, KEV, bases de datos de exploits)
3. Mantenga calificaciones precisas de criticidad de activos en su CMDB
4. Ajuste las métricas ambientales según su contexto específico de despliegue
5. Utilice cadenas vectoriales CVSS v4.0 para una comunicación precisa entre equipos
6. Documente el fundamento de la puntuación para trazabilidad de auditoría y consistencia
7. Reevalúe las puntuaciones cuando haya nueva inteligencia de amenazas disponible
8. Capacite a los equipos de remediación en la interpretación de métricas y cadenas vectoriales CVSS

## Errores comunes
- Tratar la puntuación base CVSS como el único factor de priorización
- Ignorar las métricas ambientales que reflejan el riesgo organizacional
- No actualizar las métricas de amenaza cuando cambia la madurez del exploit
- Confundir la severidad CVSS con el riesgo organizacional real
- Usar puntuaciones obsoletas CVSS v2.0 en lugar de v3.1/v4.0
- Depender en exceso de las puntuaciones proporcionadas por el escáner sin validación

## Habilidades relacionadas
- prioritizing-patches-with-exploit-prediction-scoring
- implementing-risk-based-vulnerability-management
- implementing-vulnerability-remediation-sla