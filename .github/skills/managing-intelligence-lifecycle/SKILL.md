---
name: gestion-del-ciclo-de-vida-de-inteligencia
description: 'Gestiona de principio a fin el ciclo de vida de la inteligencia de amenazas cibernéticas (CTI), desde la planificación y dirección hasta la recopilación, el procesamiento, el análisis, la difusión y la retroalimentación, para garantizar que los productos de inteligencia cumplan los requisitos de las partes interesadas y mejoren de forma continua. Úsese al establecer o madurar un programa CTI, definir requisitos de inteligencia con las partes interesadas del negocio o construir bucles de retroalimentación entre consumidores y productores de inteligencia. Se activa ante solicitudes relacionadas con la madurez de programas CTI, requisitos de inteligencia, PIRs o gestión del ciclo de vida de la inteligencia.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- CTI
- ciclo-de-vida-inteligencia
- PIR
- NIST-SP-800-150
- programa-inteligencia-amenazas
- NIST-CSF
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
---

# Gestión del Ciclo de Vida de Inteligencia

## Cuándo utilizarlo

Utiliza esta habilidad cuando:
- Establezcas un programa formal de CTI y definas su modelo operativo
- Realices revisiones trimestrales de requisitos de inteligencia con las partes interesadas del negocio
- Evalúes la madurez de un programa CTI frente a marcos establecidos (modelo de madurez FIRST CTI-SIG)

**No utilizar** esta habilidad para triaje diario de IOCs o tareas de inteligencia específicas de incidentes — esas utilizan flujos de trabajo de inteligencia operativa, no la gestión del ciclo de vida.

## Requisitos previos

- Patrocinio ejecutivo y estructura definida del equipo CTI (al menos 1 analista dedicado)
- Mapa de partes interesadas que identifique a los consumidores de inteligencia (SOC, IR, equipo ejecutivo, gestión de vulnerabilidades)
- Suscripciones a fuentes existentes o membresías en ISACs para establecer una línea base de recopilación
- Plataforma CTI (MISP, ThreatConnect, OpenCTI) para la gestión del ciclo de vida

## Flujo de trabajo

### Paso 1: Planificación y Dirección

Define los Requisitos Prioritarios de Inteligencia (PIRs) con las partes interesadas:
- Entrevista a los líderes del SOC, equipo de IR, CISO, gestión de riesgos y seguridad de producto
- Documenta los PIRs en un formato estructurado: "¿Cuál es la capacidad e intención actual de [actor de amenazas] para atacar [activo crítico] mediante [técnica]?"
- Prioriza de 5 a 10 PIRs para el trimestre, con revisión mensual

Ejemplo de PIR: "¿El grupo de ransomware Cl0p está atacando actualmente a organizaciones de nuestro sector mediante vulnerabilidades en MOVEit o GoAnywhere?"

### Paso 2: Planificación de la Recopilación

Mapea los PIRs a las fuentes de recopilación requeridas:
- Fuentes técnicas: fuentes comerciales, TAXII, datos de ISAC, telemetría de honeypots, monitoreo de dark web
- Fuentes humanas: informes de amenazas de proveedores, grupos de trabajo de la industria, alianzas con fuerzas del orden
- Fuentes internas: registros del SIEM, telemetría de EDR, buzón de reporte de phishing

Documenta las brechas de recopilación y los costos asociados para cubrirlas.

### Paso 3: Procesamiento y Normalización

Implementa un pipeline de procesamiento automatizado:
- Ingesta → normalización a STIX 2.1 → deduplicación → enriquecimiento → puntuación de confianza
- Rechaza indicadores no verificables o duplicados antes del análisis
- Etiqueta todos los datos procesados con la fuente, fecha de recopilación y expiración

### Paso 4: Análisis y Producción

Produce inteligencia en tres niveles:
- **Estratégico**: Informe trimestral del panorama de amenazas para ejecutivos; tendencias del sector y contexto geopolítico
- **Operativo**: Informes semanales de campañas para el liderazgo de seguridad; campañas activas y actividad de adversarios
- **Táctico**: Boletines diarios de IOCs para el SOC; indicadores accionables con recomendaciones de bloqueo/monitoreo

Aplica técnicas analíticas estructuradas: Análisis de Hipótesis en Competencia (ACH), Verificación de Supuestos Clave y Abogado del Diablo.

### Paso 5: Difusión

Adapta el formato del producto a cada audiencia:
- Ejecutivos: PDF de 1 página con calificaciones de riesgo, impacto en el negocio y decisiones recomendadas
- Analistas del SOC: lista de IOCs lista para SIEM, reglas Sigma y eventos MISP
- Gestión de vulnerabilidades: listas de CVEs con puntuaciones EPSS y probabilidad de explotación
- Liderazgo de TI/Seguridad: informe completo de inteligencia con apéndice técnico

Aplica las clasificaciones TLP y las listas de distribución correspondientes a cada tipo de producto.

### Paso 6: Retroalimentación y Evaluación

Recopila retroalimentación dentro de los 5 días hábiles posteriores a la difusión:
- ¿El producto respondió al PIR?
- ¿El nivel de accionabilidad fue suficiente?
- ¿Qué datos faltaron?

Realiza el seguimiento trimestral de métricas: tasa de cobertura de PIRs, tasa de verdaderos positivos de IOCs, tiempo hasta la difusión y puntuación de satisfacción de las partes interesadas (NPS o encuesta estructurada).

## Conceptos clave

| Término | Definición |
|------|-----------|
| **PIR** | Requisito Prioritario de Inteligencia: pregunta específica y accionable que guía la recopilación y el análisis de inteligencia |
| **Ciclo de Vida de Inteligencia** | Proceso iterativo de seis fases: Planificación → Recopilación → Procesamiento → Análisis → Difusión → Retroalimentación |
| **Inteligencia Estratégica** | Análisis de tendencias de amenazas a largo plazo para la toma de decisiones ejecutivas; horizonte temporal de 6 a 24 meses |
| **Inteligencia Operativa** | Análisis a nivel de campaña para decisiones del programa de seguridad; horizonte temporal de 1 a 6 meses |
| **Inteligencia Táctica** | IOCs y TTPs específicos para detección y bloqueo inmediatos; horizonte temporal de horas a días |
| **FIRST CTI-SIG** | Foro de Equipos de Respuesta a Incidentes y Seguridad — modelo de madurez del Grupo de Interés Especial en CTI |

## Herramientas y Sistemas

- **ThreatConnect**: Plataforma TIP con flujos de trabajo integrados del ciclo de vida de inteligencia, seguimiento de PIRs y paneles de informes para partes interesadas
- **MISP**: Plataforma TIP de código abierto que respalda el ciclo de vida de inteligencia desde la recopilación hasta el intercambio
- **OpenCTI**: Plataforma CTI basada en grafos con gestión de flujos de trabajo para productos de inteligencia
- **Recorded Future**: Plataforma comercial con informes de inteligencia estructurados alineados al ciclo de vida de la inteligencia

## Errores comunes

- **Recopilación sin dirección**: Ingerir todas las fuentes disponibles sin PIRs genera sobrecarga de datos y ninguna inteligencia accionable.
- **Ausencia de bucles de retroalimentación**: Sin retroalimentación estructurada, los equipos de CTI producen informes que no cubren las necesidades de las partes interesadas y pierden relevancia organizacional.
- **Enfoque únicamente táctico**: El énfasis excesivo en compartir IOCs descuida la inteligencia estratégica que orienta la inversión en seguridad y las decisiones de riesgo.
- **Falta de programa de métricas**: No es posible demostrar el valor del programa CTI sin medir contribuciones a la detección, tasas de verdaderos positivos y satisfacción de las partes interesadas.
- **Recopilación subfinanciada**: No es posible responder a los PIRs sin fuentes de recopilación adecuadas; documenta y escala las brechas en lugar de producir estimaciones con baja confianza.
