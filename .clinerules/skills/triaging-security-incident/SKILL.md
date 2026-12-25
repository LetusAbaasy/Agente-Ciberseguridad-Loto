---
name: triaje-de-incidentes-de-seguridad
description: 'Realiza el triaje inicial de incidentes de seguridad utilizando los
  marcos NIST SP 800-61r3 y SANS PICERL, clasificando el tipo de incidente, asignando
  prioridad según el impacto en el negocio y derivando al equipo de respuesta adecuado.
  Úselo cuando una alerta SIEM/EDR requiera clasificación humana, deban priorizarse
  alertas simultáneas o un reporte de usuario o coincidencia IOC de inteligencia de
  amenazas necesite categorización inicial.'
domain: cybersecurity
subdomain: incident-response
tags:
- triaje-de-incidentes
- NIST-800-61
- SANS-PICERL
- clasificacion-de-severidad
- operaciones-SOC
mitre_attack:
- T1486
- T1490
- T1070
- T1078
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Triaje de incidentes de seguridad

## Cuándo utilizar

- Se activa una alerta SIEM o EDR y requiere clasificación humana antes de escalar
- Llegan múltiples alertas concurrentes y el SOC debe priorizar el orden de respuesta
- Un usuario final reporta actividad sospechosa y el incidente requiere categorización inicial
- Una fuente de inteligencia de amenazas coincide con un IOC observado en el entorno

**No utilizar** para resultados rutinarios de escaneos de vulnerabilidades o hallazgos de auditorías de cumplimiento que no representen incidentes de seguridad activos.

## Requisitos previos

- Acceso a la plataforma SIEM (Splunk, Elastic, Microsoft Sentinel) con datos de alertas actuales
- Taxonomía de clasificación de incidentes alineada con las categorías de NIST SP 800-61r3
- Matriz de severidad predefinida que relacione criticidad del activo con tipo de amenaza
- Lista de contactos para rutas de escalamiento (Niveles 1 a 3 y CIRT)
- Inventario de activos con calificaciones de criticidad empresarial

## Flujo de trabajo

### Paso 1: Recopilar datos iniciales de la alerta

Reúna todo el contexto disponible de la alerta desencadenante antes de tomar decisiones de clasificación:

- **Fuente de la alerta**: Qué sistema de detección generó la alerta (EDR, SIEM, IDS/IPS, firewall, reporte de usuario)
- **Marca de tiempo**: Cuándo ocurrió el evento y cuándo se detectó (brecha de tiempo de permanencia)
- **Activos afectados**: Nombres de host, direcciones IP y cuentas de usuario involucradas
- **Fidelidad de la alerta**: Tasa histórica de verdaderos positivos para esta regla de detección
- **Evidencia sin procesar**: Entradas de registro, capturas de paquetes, cadenas de ejecución de procesos

```
Example SIEM alert context:
Source:       CrowdStrike Falcon
Detection:    Suspicious PowerShell Execution (T1059.001)
Host:         WORKSTATION-FIN-042
User:         jsmith@corp.example.com
Timestamp:    2025-11-15T14:23:17Z
Severity:     High (detection rule confidence: 92%)
Process:      powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA...
Parent:       outlook.exe (PID 4812)
```

### Paso 2: Clasificar el tipo de incidente

Asigne la alerta a una categoría de incidente estándar según NIST SP 800-61r3:

| Categoría | Ejemplos |
|-----------|----------|
| Acceso no autorizado | Credenciales comprometidas, escalada de privilegios, IDOR |
| Denegación de servicio | DDoS volumétrico, inundación en capa de aplicación, agotamiento de recursos |
| Código malicioso | Ejecución de malware, detonación de ransomware, criptominero |
| Uso indebido | Violación de políticas, exfiltración de datos por insiders, shadow IT |
| Reconocimiento | Escaneo de puertos, enumeración de directorios, password spraying |
| Ataque a aplicación web | Inyección SQL, XSS, explotación de SSRF |

### Paso 3: Asignar severidad mediante matriz de impacto

Calcule la severidad combinando la criticidad del activo con la gravedad de la amenaza:

```
Severity = f(Asset Criticality, Threat Type, Data Sensitivity, Lateral Movement Potential)

Critical (P1): Crown jewel systems compromised, active data exfiltration, ransomware spreading
High (P2):     Production system compromise, confirmed malware execution, privileged account takeover
Medium (P3):   Non-production compromise, unsuccessful exploitation attempt, single endpoint malware
Low (P4):      Reconnaissance activity, policy violation, benign true positive
```

Objetivos SLA de respuesta:
- P1: Acusar recibo en 15 minutos, contención en 1 hora
- P2: Acusar recibo en 30 minutos, contención en 4 horas
- P3: Acusar recibo en 2 horas, investigación en 24 horas
- P4: Acusar recibo en 8 horas, investigación en 72 horas

### Paso 4: Realizar enriquecimiento inicial

Antes de escalar, enriquezca la alerta con datos contextuales:

- **Inteligencia de amenazas**: Compare los IOCs (IP, hash, dominio) con plataformas TI (VirusTotal, OTX, MISP)
- **Contexto del activo**: Consulte la CMDB para conocer el propietario del activo, la función comercial y la clasificación de datos
- **Contexto del usuario**: Verifique en el proveedor de identidad anomalías recientes de autenticación y el estado de MFA
- **Correlación histórica**: Busque alertas relacionadas en el mismo host o usuario durante los últimos 30 días
- **Contexto de red**: Verifique si las IP de origen/destino son internas, socios conocidos o actores de amenazas externos

### Paso 5: Documentar y escalar

Cree un registro de triaje estructurado y diríjalo al nivel de respuesta adecuado:

```
Incident Triage Record
━━━━━━━━━━━━━━━━━━━━━
Ticket ID:       INC-2025-1547
Triage Analyst:  [analyst name]
Triage Time:     2025-11-15T14:35:00Z (12 min from alert)
Classification:  Malicious Code - Macro-based initial access
Severity:        P2 - High
Affected Assets: WORKSTATION-FIN-042 (Finance dept, handles PII)
Affected Users:  jsmith@corp.example.com
IOCs Identified: powershell.exe spawned by outlook.exe, encoded command
TI Matches:      Base64 payload matches known Qakbot loader pattern
Escalation:      Tier 2 - Malware IR team
Recommended:     Isolate endpoint, preserve memory dump, block sender domain
```

### Paso 6: Iniciar retención por contención

Si la severidad es P1 o P2, inicie acciones de contención inmediatas mientras espera la investigación completa:

- Aísle de la red el endpoint afectado mediante EDR (CrowdStrike contain, Defender isolate)
- Deshabilite las cuentas de usuario comprometidas en Active Directory o proveedor de identidad
- Bloquee las IP/dominios maliciosos identificados en el firewall y sinkhole DNS
- Preserve la evidencia volátil (volcado de memoria) antes de cualquier remediación

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Triaje** | Proceso de evaluación rápida para clasificar y priorizar incidentes de seguridad según severidad e impacto comercial |
| **PICERL** | Marco de respuesta a incidentes de SANS: Preparación, Identificación, Contención, Erradicación, Recuperación, Lecciones aprendidas |
| **Tiempo de permanencia (Dwell Time)** | Duración entre el compromiso inicial y la detección; el promedio es de 10 días según Mandiant M-Trends 2025 |
| **Tasa de verdaderos positivos** | Porcentaje de alertas de una regla de detección que representan incidentes de seguridad genuinos |
| **Activos críticos (Crown Jewels)** | Sistemas y datos esenciales para las operaciones del negocio cuyo compromiso causaría un impacto organizacional severo |
| **Fatiga de alertas** | Rendimiento degradado del analista causado por altos volúmenes de alertas de baja fidelidad o falsos positivos |
| **Tiempo medio de reconocimiento (MTTA)** | Tiempo promedio desde la generación de la alerta hasta el reconocimiento del analista; métrica clave del SOC |

## Herramientas y sistemas

- **Splunk Enterprise Security**: Plataforma SIEM para agregación de alertas, correlación y gestión del flujo de trabajo de triaje
- **CrowdStrike Falcon**: Plataforma EDR que proporciona telemetría de endpoints, detección y contención de hosts con un clic
- **TheHive**: Plataforma de respuesta a incidentes de código abierto para gestión de casos, seguimiento de tareas y colaboración en equipo
- **MISP**: Plataforma de intercambio de inteligencia de amenazas para enriquecimiento de IOC durante el triaje
- **Cortex XSOAR**: Plataforma SOAR para automatizar playbooks de enriquecimiento y árboles de decisión de triaje

## Escenarios comunes

### Escenario: PowerShell codificado desde el cliente de correo

**Contexto**: Un analista del SOC recibe una alerta P2 que muestra `powershell.exe` con un comando codificado en Base64 generado como proceso hijo de `outlook.exe` en una estación de trabajo del departamento financiero.

**Enfoque**:
1. Decodificar la carga útil en Base64 para determinar la intención del comando
2. Revisar la cadena de procesos padre en busca de anomalías (Outlook iniciando PowerShell es anormal)
3. Consultar en VirusTotal el hash de la carga útil decodificada
4. Correlacionar con los registros de la puerta de enlace de correo para identificar el mensaje desencadenante y el remitente
5. Comprobar si otros destinatarios de la organización recibieron el mismo correo
6. Aislar el endpoint y escalar al Nivel 2 con el contexto completo del triaje

**Errores comunes**:
- Descartar PowerShell codificado como un falso positivo sin decodificar la carga útil
- No comprobar la propagación lateral hacia otros destinatarios del mismo correo de phishing
- Remediar el endpoint antes de capturar la evidencia de memoria volátil

## Formato de salida

```
INCIDENT TRIAGE REPORT
======================
Ticket:          INC-[YYYY]-[NNNN]
Date/Time:       [ISO 8601 timestamp]
Triage Analyst:  [Name]
Time to Triage:  [minutes from alert to classification]

CLASSIFICATION
Type:            [NIST category]
Severity:        [P1-P4] - [Critical/High/Medium/Low]
Confidence:      [High/Medium/Low]
MITRE ATT&CK:   [Technique ID and name]

AFFECTED SCOPE
Assets:          [hostname(s), IP(s)]
Users:           [account(s)]
Data at Risk:    [classification level]
Business Unit:   [department]

EVIDENCE SUMMARY
[Bullet list of key observations]

ENRICHMENT RESULTS
TI Matches:      [Yes/No - details]
Historical:      [Related prior incidents]
Asset Criticality: [rating]

RECOMMENDED ACTIONS
1. [Immediate action]
2. [Investigation step]
3. [Escalation target]

ESCALATION
Routed To:       [Team/Individual]
SLA Target:      [Containment deadline]
```
