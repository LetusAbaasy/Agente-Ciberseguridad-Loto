---
name: generating-threat-intelligence-reports
description: 'Genera informes estructurados de inteligencia de ciberamenazas a nivel estratégico, operativo y táctico adaptados a audiencias específicas como ejecutivos, equipos de operaciones de seguridad y analistas técnicos. Usar al producir inteligencia terminada a partir de datos de recolección sin procesar, crear sesiones informativas sectoriales sobre amenazas o entregar evaluaciones de inteligencia posteriores a incidentes. Se activa para solicitudes que involucren redacción de informes CTI, resúmenes de amenazas, productos de inteligencia o informes de seguridad ejecutivos.'
domain: cybersecurity
subdomain: threat-intelligence
tags:
- CTI
- threat-intelligence
- intelligence-products
- TLP
- PIR
- report-writing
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
# Generación de Informes de Inteligencia de Amenazas

## Cuándo Usar

Utilizar esta habilidad cuando:
- Se elaboren resúmenes semanales, mensuales o trimestrales de inteligencia de amenazas para la dirección de seguridad
- Se cree una evaluación rápida de inteligencia en respuesta a una amenaza emergente (p. ej., nuevo zero-day, campaña activa de ransomware)
- Se generen informes de amenazas específicos del sector para la toma de decisiones ejecutivas sobre inversiones en seguridad

**No usar** esta habilidad para distribución sin procesar de IOCs; usar TIP/MISP para compartir IOCs de forma automatizada y reservar la generación de informes para inteligencia analizada y terminada.

## Requisitos Previos

- Análisis completado de la fase de recolección y procesamiento (PIRs respondidos parcial o totalmente)
- Perfil de la audiencia: nivel técnico, autoridad para la toma de decisiones y nivel de acceso a clasificación de información
- Decisión de clasificación TLP para el producto
- Plantilla de informe específica de la organización alineada con las expectativas de la audiencia

## Flujo de Trabajo

### Paso 1: Determinar el Tipo de Informe y la Audiencia

Seleccionar el tipo adecuado de producto de inteligencia:

**Informe de Inteligencia Estratégica**: Para alta dirección, junta directiva y comité de riesgos
- Contenido: Tendencias del panorama de amenazas, intención frente a capacidad del adversario y riesgo para los objetivos del negocio
- Formato: 1–3 páginas, jerga técnica mínima, lenguaje de impacto en el negocio y decisiones recomendadas
- Frecuencia: Mensual/Trimestral

**Informe de Inteligencia Operativa**: Para CISO, directores de seguridad y líderes de IR
- Contenido: Campañas activas, TTPs de adversarios, recomendaciones defensivas e incidentes de organizaciones pares del sector
- Formato: 3–8 páginas, detalle técnico moderado y lista priorizada de mitigaciones
- Frecuencia: Semanal

**Boletín de Inteligencia Táctica**: Para analistas del SOC, threat hunters y gestión de vulnerabilidades
- Contenido: IOCs específicos, reglas YARA, detecciones Sigma, CVEs y guías de parcheo
- Formato: Tablas estructuradas, bloques de código, 1–2 páginas
- Frecuencia: Diaria o según necesidad

**Informe Flash**: Notificación urgente ante amenazas inminentes o activas
- Contenido: Qué está ocurriendo, riesgo inmediato y qué hacer ahora mismo
- Formato: Máximo 1 página, distribuido en menos de 2 horas desde la identificación de la amenaza
- Frecuencia: Según necesidad (zero-day, campaña activa dirigida al sector)

### Paso 2: Estructurar el Informe con Estándares de Inteligencia

Aplicar estándares de redacción de inteligencia de la práctica gubernamental y profesional:

**Titular/Conclusión Principal**: Comenzar con el hallazgo más importante en lenguaje claro.
- Mal: "Este informe examina las TTPs de actores de amenazas asociadas con el ransomware Cl0p"
- Bien: "El grupo de ransomware Cl0p está explotando activamente CVE-2024-20353 en dispositivos Cisco ASA para obtener acceso inicial; las organizaciones que usan equipos ASA sin parchear enfrentan riesgo inminente de ransomware"

**Calificadores de Confianza** (usar lenguaje de DNI ICD 203):
- Alta confianza: "evaluamos con alta confianza" — evidencia sólida, pocas suposiciones
- Confianza media: "evaluamos" — fuentes creíbles, pero requiere suposiciones analíticas
- Baja confianza: "sugiere" — fuentes limitadas, incertidumbre significativa

**Atribución de Evidencia**: Citar fuentes mediante números de referencia [1], [2]; mantener la anonimización de fuentes en productos TLP:AMBER/RED.

### Paso 3: Redactar el Cuerpo del Informe

Utilizar un formato estructurado:

**Resumen Ejecutivo** (3–5 viñetas): Hallazgos clave, riesgo inmediato para el negocio y principal acción recomendada

**Panorama de la Amenaza**: ¿Quién es el adversario? ¿Cuál es su objetivo? ¿Por qué nos importa?

**Análisis Técnico**: TTPs con IDs de técnicas ATT&CK, IOCs y comportamiento observado de la campaña

**Evaluación de Impacto**: Impacto operativo, financiero y reputacional potencial si el ataque tiene éxito

**Acciones Recomendadas**: Medidas defensivas priorizadas y con plazos definidos, con asignación de responsables

**Apéndices**: Listas completas de IOCs, reglas YARA, detecciones Sigma y referencias de fuentes originales

### Paso 4: Aplicar Controles TLP y de Distribución

Seleccionar TLP según la sensibilidad de la fuente y los acuerdos de intercambio:
- **TLP:RED**: Solo destinatarios nombrados; no puede compartirse fuera de la sala de briefing
- **TLP:AMBER+STRICT**: Solo la organización; no compartir con subsidiarias ni socios
- **TLP:AMBER**: La organización y socios de confianza con necesidad de conocer
- **TLP:GREEN**: Intercambio a nivel de comunidad (miembros de ISAC y pares del sector)
- **TLP:WHITE/CLEAR**: Distribución pública; sin restricciones

Incluir marca de agua TLP en el encabezado y pie de página de cada hoja.

### Paso 5: Revisión y Control de Calidad

Antes de la difusión, aplicar estas verificaciones:
- **Precisión**: ¿Están todos los hechos respaldados por fuentes y citados? Sin afirmaciones sin sustento.
- **Claridad**: ¿Puede la audiencia objetivo comprender el informe sin contexto adicional?
- **Accionabilidad**: ¿Cada sección del informe impulsa una decisión o acción?
- **Clasificación**: ¿Está correctamente aplicado el TLP? ¿No hay identificación de fuentes en productos AMBER/RED?
- **Oportunidad**: ¿Sigue vigente esta inteligencia? Los eventos de más de 48 horas requieren evaluación de vigencia.

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Inteligencia Terminada** | Producto de inteligencia analizado y contextualizado listo para su consumo por quienes toman decisiones; distinto de los datos brutos recolectados |
| **Conclusión Principal (Key Judgment)** | Conclusión analítica primaria de un informe; claramente enunciada en el párrafo inicial |
| **TLP** | Traffic Light Protocol: sistema estándar FIRST de clasificación para controlar el alcance de intercambio de inteligencia |
| **ICD 203** | Intelligence Community Directive 203: estándar del gobierno de EE. UU. para normas analíticas, incluido el lenguaje de confianza |
| **Informe Flash** | Notificación urgente y sensible al tiempo para amenazas inminentes; prioriza la velocidad sobre la profundidad |
| **Brecha de Inteligencia** | Área donde la recolección es insuficiente para responder un PIR; debe documentarse explícitamente en los informes |

## Herramientas y Sistemas

- **ThreatConnect Reports**: Plantillas integradas con mapeo ATT&CK, tablas de IOCs y controles de distribución
- **Recorded Future**: Plantillas prediseñadas con abastecimiento automatizado desde conjuntos de datos propietarios
- **OpenCTI Reports**: Objetos de informe basados en STIX con entidades vinculadas para inteligencia estructurada
- **Microsoft Word/Confluence**: Formatos comunes de entrega; usar plantillas aprobadas con encabezados TLP

## Errores Comunes

- **Escribir para analistas en lugar de la audiencia**: El detalle técnico apropiado para analistas del SOC abruma a ejecutivos. Mantener una segmentación estricta de audiencia.
- **Omitir niveles de confianza**: Las afirmaciones sin calificadores de confianza parecen hechos establecidos cuando pueden ser evaluaciones de baja confianza.
- **Inteligencia sin recomendaciones**: Los informes que describen amenazas sin prescribir acciones dejan a los responsables sin dirección.
- **Inteligencia obsoleta**: Publicar un informe sobre una campaña resuelta hace dos semanas genera alarma sin utilidad. Incluir fechas de vigencia en todas las afirmaciones.
- **Sobreclasificación**: Aplicar TLP:RED a información que podría ser TLP:GREEN obstaculiza el intercambio comunitario y limita el valor defensivo del sector.
