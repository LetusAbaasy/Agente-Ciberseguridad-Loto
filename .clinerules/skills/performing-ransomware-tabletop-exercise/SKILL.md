---
name: realizacion-de-ejercicio-de-mesa-ransomware
description: 'Planifica y facilita ejercicios de mesa (tabletop) simulando incidentes de ransomware, utilizando escenarios realistas basados en actores de amenazas como LockBit y ALPHV/BlackCat con inyecciones que cubren doble extorsión y destrucción de copias de seguridad, evaluando luego las respuestas frente a las directrices de NIST CSF y CISA. Úsese al planificar o ejecutar un ejercicio de mesa de ransomware o un simulacro de preparación para respuesta a incidentes.

  '
domain: cybersecurity
subdomain: ransomware-defense
tags:
- ransomware
- respuesta-a-incidentes
- ejercicio-de-mesa
- defensa
- preparacion
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1059
- T1486
- T1490
mitre_f3:
  tactics:
  - positioning
  - monetization
  techniques:
  - id: T1531
    name: Account Access Removal
    tactic: positioning
    source: attack
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1047
    name: Transfer of funds
    tactic: monetization
    source: f3
  - id: F1017.001
    name: 'Conversion to Physical Monetary Instruments: Cash'
    tactic: monetization
    source: f3
---
# Realización de Ejercicio de Mesa de Ransomware

## Cuándo Usar

- Al probar los procedimientos organizacionales de respuesta ante ransomware anualmente o tras cambios importantes en la infraestructura
- Al validar los procesos de toma de decisiones para el pago de rescates, notificación regulatoria y divulgación pública
- Al capacitar a ejecutivos, TI, legal, relaciones públicas y equipos de operaciones sobre sus roles durante un incidente de ransomware
- Al cumplir requisitos de pólizas de seguro cibernético para pruebas documentadas de respuesta a incidentes
- Al identificar brechas en playbooks de recuperación, planes de comunicación y procedimientos de copias de seguridad

**No usar** como sustituto de pruebas de controles técnicos. Los ejercicios de mesa validan procedimientos y toma de decisiones, no capacidades técnicas de detección o prevención.

## Requisitos Previos

- Plan de respuesta a incidentes (IRP) documentado que los participantes deben haber leído antes del ejercicio
- Participantes identificados de: dirección ejecutiva, TI/seguridad, legal, comunicaciones/RR. PP., RR. HH., operaciones y asesoría externa
- Facilitador independiente del equipo de IR (para ofrecer una evaluación objetiva)
- Escenario de ransomware diseñado con inyecciones que escalen a lo largo de múltiples rondas
- Criterios de evaluación alineados con las funciones Respond/Recover de NIST CSF
- Sala de conferencias o reunión virtual de 2 a 4 horas sin interrupciones

## Flujo de Trabajo

### Paso 1: Diseñar el Escenario del Ejercicio

Construya un escenario realista basado en las TTP actuales de actores de amenazas:

**Estructura del Escenario:**
```
Phase 1: Initial Detection (30 min)
  - SOC receives alert for suspicious process execution on file server
  - EDR detects Cobalt Strike beacon on 3 workstations
  - Inject: External threat intel report links C2 IP to LockBit affiliate

Phase 2: Escalation (30 min)
  - Ransomware executes on 40% of servers during overnight hours
  - Ransom note demands $2M in Bitcoin with 72-hour deadline
  - Inject: Attackers contact media claiming data theft of customer PII

Phase 3: Decision Points (45 min)
  - Backup assessment reveals immutable copies are intact but primary backups encrypted
  - Legal advises on breach notification timeline (72 hours GDPR, varies by US state)
  - Inject: Threat actor publishes sample of stolen data on leak site

Phase 4: Recovery and Communication (45 min)
  - Recovery time estimate: 5-7 days from immutable backups
  - Insurance carrier engages negotiation firm
  - Inject: Major customer threatens contract termination without update within 24 hours
```

**Variables del Escenario para Personalizar:**
- Grupo de actores de amenazas y TTP conocidas
- Porcentaje de infraestructura cifrada
- Si las copias de seguridad están intactas, parcialmente comprometidas o totalmente destruidas
- Tipo de datos exfiltrados (PII, PHI, financieros, secretos comerciales)
- Marcos regulatorios aplicables (GDPR, HIPAA, PCI DSS, reglas de la SEC)
- Monto del rescate y fecha límite de pago

### Paso 2: Preparar los Materiales del Ejercicio

Cree los siguientes documentos para los participantes:

1. **Informe de Descripción General del Ejercicio** - Reglas básicas, objetivos, alcance y participantes
2. **Informes de Situación (SITREP)** - Uno por fase, distribuidos a medida que avanza el ejercicio
3. **Tarjetas de Inyección** - Nueva información introducida en momentos específicos para forzar la toma de decisiones
4. **Hojas de Trabajo de Puntos de Decisión** - Formularios estructurados para documentar decisiones grupales
5. **Tarjeta de Evaluación** - Criterios para evaluar la calidad de la respuesta

**Puntos de Decisión Clave a Incluir:**
- Cuándo activar al equipo de respuesta a incidentes
- Si apagar sistemas o contener selectivamente
- Si involucrar a las fuerzas del orden (FBI IC3, CISA)
- Si pagar el rescate y bajo qué condiciones
- Cuándo y cómo notificar a reguladores, clientes y al público
- Cómo priorizar el orden de recuperación de sistemas

### Paso 3: Facilitar el Ejercicio

**Responsabilidades del Facilitador:**
- Presentar cada fase del escenario y distribuir los SITREP
- Introducir inyecciones en momentos predeterminados para incrementar la presión
- Formular preguntas de sondeo para evaluar el razonamiento detrás de las decisiones
- Asegurar que todos los grupos participantes contribuyan (evitar que TI domine)
- Documentar todas las decisiones, justificaciones y elementos de acción
- Controlar la gestión del tiempo (muchos equipos pierden tiempo en las fases iniciales)

**Preguntas de Sondeo por Fase:**

Fase 1 - Detección:
- ¿Quién toma la decisión de declarar un incidente? ¿Qué criterios la disparan?
- ¿Cómo determinamos el alcance del compromiso a partir de las alertas iniciales?
- ¿Contamos con capacidad forense para investigar o necesitamos ayuda externa?

Fase 2 - Escalamiento:
- ¿Cuál es nuestro plan de comunicación para empleados? ¿Saben que no deben encender máquinas afectadas?
- ¿Hemos aislado la red para evitar un mayor cifrado?
- ¿Quién autoriza el apagado de sistemas que afectan las operaciones del negocio?

Fase 3 - Decisión:
- ¿Bajo qué condiciones consideraríamos pagar el rescate?
- ¿Cuáles son las obligaciones legales de notificación en este punto?
- ¿Cómo manejamos la filtración pública de datos de clientes?

Fase 4 - Recuperación:
- ¿Cuál es el orden de prioridad de recuperación? ¿Está documentado o se decide sobre la marcha?
- ¿Cuánto tiempo falta para reanudar las operaciones críticas del negocio?
- ¿Qué preservación de evidencias se requiere para las fuerzas del orden y la aseguradora?

### Paso 4: Evaluar y Calificar las Respuestas

Califique cada área funcional frente a criterios definidos:

| Área de Evaluación | Puntuación (1-5) | Criterios |
|--------------------|------------------|-----------|
| Detección y Escalamiento | | Declaración oportuna de incidente, cadena de mando adecuada |
| Contención | | Aislamiento de red, restablecimiento de credenciales, evaluación de alcance |
| Comunicación - Interna | | Notificación a empleados, informe ejecutivo, decisiones documentadas |
| Comunicación - Externa | | Notificación regulatoria, comunicación a clientes, respuesta a medios |
| Planificación de Recuperación | | Verificación de copias de seguridad, prioridad de recuperación, seguimiento de RTO |
| Legal y Cumplimiento | | Plazos de notificación de brechas, preservación de evidencias, contacto con autoridades |
| Continuidad del Negocio | | Operaciones manuales, mitigación de impacto al cliente, estimación de pérdida de ingresos |
| Decisión de Pago | | Marco estructurado, revisión legal, verificación de sanciones OFAC |

### Paso 5: Documentar Hallazgos y Plan de Remediación

Elabore un informe post-acción (AAR) en un plazo de 5 días hábiles:

**Contenido del AAR:**
1. Descripción general y objetivos del ejercicio
2. Resumen del escenario e inyecciones
3. Decisiones clave tomadas y justificación
4. Fortalezas observadas
5. Brechas identificadas con calificación de severidad
6. Acciones de remediación con responsables y fechas límite
7. Comparación con resultados de ejercicios anteriores (si aplica)

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Ejercicio de Mesa (TTX)** | Ejercicio basado en discusión donde los participantes recorren un escenario simulado de incidente para probar planes y procedimientos |
| **Inyección** | Nueva información introducida durante el ejercicio para cambiar el escenario y forzar toma de decisiones adicionales |
| **SITREP** | Informe de Situación que proporciona el estado actual del incidente simulado en cada fase del ejercicio |
| **Informe Post-Acción (AAR)** | Documento posterior al ejercicio que captura hallazgos, brechas, fortalezas y acciones de remediación |
| **Doble Extorsión** | Táctica de ransomware donde los atacantes cifran datos y amenazan con publicar datos robados a menos que se pague un rescate |
| **Verificación OFAC** | Verificación de que el destinatario del pago de rescate no está en la lista de sanciones OFAC del Tesoro de EE. UU., lo cual haría ilegal el pago |

## Herramientas y Sistemas

- **CISA Tabletop Exercise Packages (CTEPs)**: Paquetes de escenarios gratuitos de CISA diseñados para sectores de infraestructura crítica
- **FEMA Homeland Security Exercise and Evaluation Program (HSEEP)**: Metodología para diseñar, realizar y evaluar ejercicios
- **Immersive Labs**: Plataforma que ofrece simulaciones interactivas de crisis cibernéticas con puntuación en tiempo real
- **Tabletop Scenarios (de NCSC UK)**: Herramienta *Exercise in a Box* que proporciona ejercicios de mesa guiados gratuitos
- **Ransomware Readiness Assessment (CISA)**: Herramienta de autoevaluación para evaluar la preparación ante ransomware

## Escenarios Comunes

### Escenario: Ejercicio de Doble Extorsión en Sistema de Salud

**Contexto**: Un sistema de salud de 5 hospitales realiza un ejercicio de mesa anual de ransomware. El ejercicio anterior reveló brechas en la notificación de brechas HIPAA y en la prioridad de recuperación de sistemas clínicos. El escenario de este año simula un ataque de doble extorsión dirigido al sistema EMR.

**Enfoque**:
1. Diseñe el escenario basado en TTP de Cl0p MOO (Managed Operations Operator): explotación de vulnerabilidad en MOVEit para acceso inicial, exfiltración de 500,000 registros de pacientes, seguido del cifrado de servidores de base de datos EMR
2. Participantes: CISO, CIO, CMO (Director Médico), Asesor Jurídico General, VP de Comunicaciones, Director de Operaciones Clínicas, Oficial de Privacidad, representante de firma externa de IR
3. Inyección Fase 1: Sistema EMR caído, departamento de emergencias desviando pacientes al hospital vecino
4. Inyección Fase 2: HHS OCR (Oficina de Derechos Civiles) contacta a la organización sobre reportes de datos de pacientes en la dark web
5. Inyección Fase 3: El atacante proporciona muestra de clave de descifrado por $3.5M, plazo de 48 horas
6. Hallazgo clave: La organización carece de criterios documentados para la decisión de pago de rescate y no había identificado previamente un mecanismo de pago compatible con OFAC
7. Remediación: Establecer marco de decisión de pago, contratar previamente firma de negociación de ransomware y actualizar procedimientos de notificación de brechas HIPAA con plazos específicos

**Errores Comunes**:
- Diseñar escenarios poco realistas que no reflejen las TTP reales de ransomware, reduciendo la credibilidad del ejercicio
- Permitir que los equipos técnicos dominen el ejercicio mientras los participantes de negocio y legal permanecen pasivos
- No probar el plan de comunicación (muchas organizaciones descubren que su lista de notificaciones está desactualizada durante el incidente real)
- No dar seguimiento a las acciones de remediación identificadas en el AAR, anulando el valor del ejercicio

## Formato de Salida

```
## Ransomware Tabletop Exercise - After Action Report

**Exercise Date**: [Date]
**Facilitator**: [Name]
**Scenario**: [Brief description]
**Duration**: [Hours]
**Participants**: [Count by department]

### Exercise Objectives
1. [Objective] - Met / Partially Met / Not Met
2. [Objective] - Met / Partially Met / Not Met

### Key Decisions Log
| Time | Decision Point | Decision Made | Rationale | Assessment |
|------|---------------|--------------|-----------|------------|

### Strengths Observed
1. [Strength]

### Gaps Identified
| Gap | Severity | Affected Area | Current State | Desired State |
|-----|----------|--------------|---------------|---------------|

### Remediation Actions
| Action | Owner | Deadline | Priority | Status |
|--------|-------|----------|----------|--------|

### Comparison to Previous Exercise
| Area | Previous Score | Current Score | Trend |
|------|---------------|--------------|-------|
```
