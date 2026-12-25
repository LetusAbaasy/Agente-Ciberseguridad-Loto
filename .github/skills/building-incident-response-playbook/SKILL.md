---
name: building-incident-response-playbook
description: Diseña y documenta estructurados manuales de respuesta con procedimientos paso a paso por tipo de incidente, árboles de decisiones, criterios de escalado, matrices RACI, e integración con plataforma SOAR, alineado con NIST SP 800-61r3 y SANS PICERL. Use cuando se crea o madura un programa de respuesta a incidentes, documenta manuales de respuesta para un nuevo tipo de incidente, o diseña integraciones de SOAR.
domain: cybersecurity
subdomain: incident-response
tags:
- IR-manual de respuesta
- ejecutarbook
- NIST-800-61
- SOAR-integration
- respuesta-procedures
mitre_attack:
- T1486
- T1566
- T1190
- T1041
- T1078
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---
# Construcción de manuales de respuesta a incidentes

## Cuándo usarlo

- Estableciendo o madurando un programa de respuesta a incidentes desde cero
- Documentando procedimientos para un nuevo tipo de incidente tras un ataque previo
- Automatizando flujos de trabajo de respuesta en una plataforma SOAR (Cortex XSOAR, Splunk SOAR)
- Preparando para auditorías de cumplimiento que requieren documentación de procedimientos de respuesta a incidentes (SOC 2, PCI-DSS, HIPAA)
- Realizando un análisis de brechas de capacidades existentes frente a escenarios específicos de amenazas

**No usar** para investigaciones ad hoc; los manuales de respuesta son documentos de procedimientos reutilizables, no informes específicos de caso.

## Requisitos previos

- Evaluación organizacional de riesgos identificando los escenarios principales de incidente por probabilidad e impacto
- Adopción del marco NIST SP 800-61r3 o SANS PICERL como estándar organizacional de respuesta a incidentes
- Inventario establecido con clasificación de criticidad de negocio y clasificación de datos
- Matriz RACI definiendo roles: comandante del incidente, analistas SOC, administradores de sistemas, legal, comunicación
- Inventario existente de capacidades de detección (reglas SIEM, detecciones EDR, firmas IDS)
- Acceso a una plataforma SOAR si se está construyendo manuales de respuesta automatizados

## Flujo de trabajo

### Paso 1: Selecciona y Delimita el tipo de incidente

Define el escenario específico que el manual de respuesta abordará:

- Identifica los tipos principales de incidentes basado en la evaluación organizacional de riesgos y datos históricos
- Limita cada manual de respuesta a un único tipo de incidente para claridad (no combine escenarios no relacionados)
- Define condiciones de disparador que activan el manual de respuesta

Tipos comunes de manuales de respuesta:
```
Priority Playbooks (build first):
1. Ransomware incident response
2. Phishing/credential compromise
3. Business email compromise
4. Malware infection
5. Data breach/exfiltration
6. DDoS attack
7. Insider threat
8. Account takeover
9. Web application compromise
10. Cloud infrastructure compromise
```

### Paso 2: Define la estructura del manual de respuesta

Cada manual de respuesta debe seguir una estructura consistente:

```
PLAYBOOK TEMPLATE
━━━━━━━━━━━━━━━━
1. Playbook Metadata
   - Name, version, owner, last review date
   - Trigger conditions
   - Severity criteria

2. RACI Matrix
   - Who is Responsible, Accountable, Consulted, Informed for each step

3. Detection & Triage
   - How the incident is detected
   - Initial triage checklist
   - Severity classification criteria

4. Containment
   - Short-term containment actions
   - Long-term containment actions
   - Evidence preservation requirements

5. Eradication
   - Root cause identification
   - Malware/threat removal steps
   - Verification procedures

6. Recovery
   - System restoration steps
   - Validation criteria
   - Monitoring requirements post-recovery

7. Post-Incident
   - Lessons learned meeting trigger
   - Report template
   - Detection improvement actions

8. Communication
   - Internal notification matrix
   - External notification requirements (regulators, customers, law enforcement)
   - Status update cadence

9. Appendices
   - Tool-specific procedures
   - Contact lists
   - Evidence collection checklists
```

### Paso 3: Escribe árboles de decisiones y criterios de escalado

Define puntos de decisión claros con resultados binarios:

```
Detection Alert Received
├── Is the alert a true positive?
│   ├── YES → Classify severity
│   │   ├── P1 (Critical) → Page incident commander, begin containment immediately
│   │   ├── P2 (High) → Notify IR lead, begin investigation within 30 min
│   │   ├── P3 (Medium) → Queue for investigation within 4 hours
│   │   └── P4 (Low) → Document and investigate within 24 hours
│   └── NO → Document as false positive, tune detection rule
└── Cannot determine → Escalate to Tier 2 for deeper analysis
```

Disparadores de escalado:
- Cualquier incidente P1: Escalado inmediato al líder de respuesta a incidentes y CISO
- Extracción confirmada de datos: Notificación al asesor legal y encargado de privacidad
- Datos de cliente involucrados: Activación del proceso de notificación al cliente
- Involucramiento de terceros: Contacto con el contacto de seguridad del proveedor
- Necesidad de autoridades legales: Autorización del consejero general antes de contactar

### Paso 4: Define procedimientos técnicos específicos

Escribe instrucciones específicas para cada paso (no orientaciones generales):

```
CONTAINMENT - Endpoint Isolation via CrowdStrike:
1. Open Falcon Console > Hosts > Search for affected hostname
2. Click on the host > Host Details
3. Click "Contain Host" button in upper right
4. Confirm isolation (host will only communicate with CrowdStrike cloud)
5. Document containment action in incident ticket with timestamp
6. Verify containment: Host should show "Contained" status badge

CONTAINMENT - Block C2 Domain at DNS:
1. SSH to DNS server: ssh admin@dns-primary.corp.local
2. Add to block zone: echo "zone evil.com { type master; file /etc/bind/db.sinkhole; };" >> /etc/bind/named.conf.local
3. Reload DNS: rndc reload
4. Verify: dig @dns-primary evil.com (should resolve to sinkhole IP 10.0.0.99)
5. Document blocked domain in incident ticket
```

### Paso 5: Integra con plataforma SOAR

Convierte los pasos del manual de respuesta en flujos automatizados:

- Mapea cada paso del manual de respuesta a una acción en la plataforma SOAR (llamada API, script, punto de decisión humano)
- Define límites de automatización (qué ejecuta automáticamente vs. qué requiere aprobación del analista)
- Construye automatizaciones de enriquecimiento para la fase de triaje
- Crea automatizaciones de contención con puertas de aprobación para acciones de alto impacto
- Configura automatizaciones de notificación para comunicación con stakeholders

### Paso 6: Prueba y Mantén el manual de respuesta

Valida el manual de respuesta mediante ejercicios y mantén su actualización:

- Realiza ejercicios de mesa (tabletop) con el equipo de respuesta a incidentes siguiendo el manual
- Realiza ejercicios en vivo simulando el tipo de incidente en un entorno de prueba
- Revisa y actualiza después de cada incidente real que utilice el manual
- Programa revisiones trimestrales para la precisión de listas de contactos, procedimientos de herramientas y caminos de escalado
- Rastrea métricas del manual de respuesta: tiempo medio de contención, tiempo medio de resolución, tasa de falsos positivos

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Manual de respuesta** | Documento estructurado y reutilizable de procedimientos para responder a un tipo específico de incidente |
| **Runbook** | Más granular que un manual de respuesta; instrucciones paso a paso técnicas para una tarea específica dentro del marco de un manual de respuesta |
| **Matriz RACI** | Gráfico de asignación de responsabilidades definiendo quién es Responsable, Cuenta con, Consultado y Informado por cada actividad |
| **Árbol de decisiones** | Registro basado en flujo de decisión que define el camino de respuesta según condiciones binarias en cada punto de decisión |
| **Criterios de escalado** | Condiciones predefinidas que disparan la notificación a personal de mayor nivel o partes externas |
| **Manual de respuesta SOAR** | Flujo automatizado de trabajo dentro de una plataforma de Orquestación, Automatización y Respuesta de Seguridad ejecutando los pasos del manual de respuesta |

## Herramientas y sistemas

- **Cortex XSOAR**: Plataforma SOAR con editor visual de manuales de respuesta, 700+ integraciones y sala de guerra colaborativa
- **Splunk SOAR**: Plataforma SOAR integrada con Splunk ES, constructor drag-and-drop de manuales de respuesta con 2,800+ acciones automatizadas
- **TheHive**: Plataforma de código abierto para respuesta a incidentes con plantillas de casos que funcionan como marcos de manuales de respuesta
- **Confluence / GitLab Wiki**: Plataformas de documentación para mantener documentos humanos legibles de manuales de respuesta con control de versiones
- **Tines**: Plataforma sin código de automatización de seguridad para construir flujos de trabajo de manuales de respuesta sin programación

## Escenarios habituales

### Escenario: Construcción de un manual de respuesta a phishing desde cero

**Contexto**: Una organización con un equipo SOC de 5 personas no tiene procedimientos documentados para responder a phishing. Los analistas gestionan informes de phishing inconsistentemente.

**Enfoque**:
1. Entrevista a los analistas del SOC para documentar su proceso actual ad hoc
2. Define el disparador: usuario reporta correo de phishing mediante el buzón abuse@ o botón de phishing
3. Escribe pasos de triaje: Extrae encabezados del email, verifica la reputación del remitente, analiza URLs/adjuntos en sandbox
4. Define contención: aísla el correo desde todos los buzones, bloquea el dominio del remitente, reinicia contraseñas si credenciales fueron ingresadas
5. Construye automatización SOAR: extrae IOCs automáticamente desde el informe de phishing, enriquece mediante VirusTotal, crea caso en TheHive
6. Prueba con un correo de phishing simulado y mide la mejora del tiempo de respuesta

**Errores comunes**:
- Escribir procedimientos demasiado generales que no refieren interfaces o comandos específicos de herramientas
- No incluir el plan de comunicación para notificar a los usuarios que recibieron el correo phishing
- Olvidar definir los criterios para cuando un informe de phishing se convierte en una investigación completa de incidente
- No versionar el manual de respuesta ni programar ciclos regulares de revisión

## Formato de salida

```
INCIDENT RESPONSE PLAYBOOK
============================
Playbook Name:    Phishing Incident Response
Owner:            SOC Manager
Last Reviewed:    2025-11-01
Next Review:      2026-02-01
Trigger:          Phishing email reported via abuse@corp.com or phish button

RACI MATRIX
Activity                    | SOC L1 | SOC L2 | IR Lead | Legal | Comms
Initial Triage              |   R    |   C    |   I     |       |
Email Analysis              |   R    |   A    |   I     |       |
Containment                 |        |   R    |   A     |   I   |
Credential Reset            |        |   R    |   A     |       |
User Notification           |        |   C    |   A     |       |   R
Regulatory Notification     |        |        |   C     |   R   |   A
Lessons Learned             |   C    |   C    |   R     |   I   |   I

PROCEDURE STEPS
[Detailed steps with tool-specific instructions]

DECISION TREE
[Flowchart logic]

ESCALATION MATRIX
[Conditions and contacts]

METRICS
Target MTTA: 15 minutes
Target MTTC: 1 hour
Target MTTR: 4 hours
```