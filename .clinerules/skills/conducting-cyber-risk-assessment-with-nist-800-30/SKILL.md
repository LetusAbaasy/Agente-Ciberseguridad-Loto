---`r`n---
name: conducting-cyber-risk-assessment-with-nist-800-30
description: >-
  Realice una evaluación defensible de riesgos cibernéticos utilizando la metodología NIST SP 800-30 Rev 1:
  prepare el alcance y un modelo de riesgo, identifique fuentes de amenaza y eventos de amenaza,
  identifique vulnerabilidades y condiciones predisponentes, determine probabilidad e impacto,
  calcule el riesgo y comunique los resultados como un registro de riesgos priorizado. Use cuando una
  organización necesita una evaluación real de riesgo (no una puntuación de madurez), cuando un marco de control
  (CSF, ISO 27001, RMF, SOC 2, PCI) requiere un análisis de riesgo documentado como entrada,
  cuando la dirección pregunta "¿cuáles son nuestros riesgos principales y cuán graves son?", cuando se evalúa el riesgo
  para un nuevo sistema o cambio importante, o al construir un registro de riesgos desde cero. Esta es
  la metodología que alimenta la selección de marcos, paquetes ATO y decisiones de tratamiento.
  Palabras clave: evaluación de riesgo, NIST 800-30, modelado de amenazas, probabilidad e impacto, registro de riesgos,
  análisis de riesgo, fuentes de amenaza, vulnerabilidades, determinación de riesgo, riesgo cualitativo, matriz de riesgo,
  riesgo residual, tratamiento de riesgo.
domain: cybersecurity
subdomain: compliance-governance
tags:
- risk-assessment
- nist-800-30
- risk-management
- threat-modeling
- risk-register
- governance
- nist-800-39
- compliance
nist_csf:
- GV.RM-01
- ID.RA-01
- ID.RA-03
- ID.RA-04
- ID.RA-05
mitre_attack:
- T1566
- T1078
- T1190
- T1486
- T1021
---`r`n# Realizar una Evaluación de Riesgo Cibernético con NIST SP 800-30

## Cuándo Usar

- Cuando la organización necesita una evaluación real de *riesgo* — un análisis de amenazas específicas, probabilidades e impactos — en lugar de una puntuación de madurez frente a un marco. (La madurez te dice cuán maduros son tus procesos; una evaluación de riesgo te dice qué podría dañarte y en qué medida.)
- Cuando otro marco requiere un análisis de riesgo documentado como entrada obligatoria: NIST CSF (ID.RA), ISO 27001 (Cláusula 6.1.2), NIST RMF / 800-37 (los pasos Prepare y Select), SOC 2 (CC3), PCI DSS, o HIPAA (Â§164.308(a)(1)(ii)(A)).
- Cuando se implementa un sistema nuevo o se realiza un cambio significativo y es necesario comprender su riesgo antes de la autorización o lanzamiento.
- Cuando la dirección pide conocer los riesgos principales de la organización, clasificados con una justificación que puedan defender ante el consejo o reguladores.
- Cuando se crea o se actualiza un registro empresarial de riesgos.

## Requisitos previos

- Un inventario de activos, sistemas y tipos de información que manejan (límite del sistema definido).
- Acceso a inteligencia de amenazas (historial interno de incidentes, feeds de ISAC sectoriales, MITRE ATT&CK) para fundamentar la probabilidad de eventos de amenaza en comportamientos observados.
- Datos de vulnerabilidades (resultados de escaneos, hallazgos de pruebas de penetración, revisión de configuraciones/arquitectura) para los sistemas dentro del alcance.
- Contexto empresarial: qué misiones/procesos apoyan los sistemas y cuál es el impacto en términos comerciales sobre confidencialidad, integridad o disponibilidad.
- Acuerdo previo sobre el **modelo de riesgo y escalas** antes de puntuar, para que los resultados sean comparables y reproducibles (ver `references/standards.md`).
- Familiaridad con el contexto de gestión de riesgos en tres niveles según NIST SP 800-39 (organización, proceso de negocio/misión, sistema de información).

## Flujo de trabajo

El NIST SP 800-30 Rev 1 define cuatro pasos. Los pasos 1 y 4 marcan el inicio y fin de la evaluación; el paso 2 es el núcleo analítico.

### 1. Preparar para la evaluación
Defina y documente:
- **Propósito** (por ejemplo, apoyar una decisión de autorización, informar la selección de controles, cumplir con ISO 6.1.2).
- **Alcance** — nivel organizacional (Tier 1/2/3), sistemas y horizonte temporal.
- **Asumpciones y restricciones** (por ejemplo, asumir una amenaza adversarial externa con capacidad moderada).
- **Fuentes de información** — entradas de amenazas, vulnerabilidades e impacto.
- **Modelo de riesgo y enfoque analítico** — los factores (fuente de amenaza, evento de amenaza, vulnerabilidad, probabilidad, impacto) y las escalas (cualitativas Muy Baja–Muy Alta, o semicuantitativas 0–10). Fije estas ahora.

### 2. Realizar la evaluación
Trabaje en orden los tareas analíticas. Los anexos del 800-30 proporcionan las taxonomías de referencia (D–I).

**2a. Identificar fuentes de amenaza (Anexo D).** Clasifique por tipo: **Adversarial** (individuos, grupos, estados nacionales — caracterice capacidad, intención, objetivos), **Accidental** (errores del usuario), **Estructurales** (falla de equipos/software), **Ambientales** (desastres naturales, interrupciones de infraestructura).

**2b. Identificar eventos de amenaza (Anexo E).** Las acciones específicas que una fuente podría realizar (por ejemplo, "adversario extrae credenciales mediante phishing y luego se mueve lateralmente"). Asigne a técnicas de MITRE ATT&CK para trazabilidad.

**2c. Identificar vulnerabilidades y condiciones predisponentes (Anexo F).** Debilidades (falta de MFA, servicio sin parchear) y condiciones que hacen más o menos probable la explotación (exposición a internet, red plana, falta de segmentación).

**2d. Determinar probabilidad (Anexo G).** Evalúe la probabilidad de que un evento de amenaza se *inicie* (adversarial) o *ocurra* (no adversarial), y la probabilidad de que resulte en impacto adverso dadas las vulnerabilidades. Combine para obtener una probabilidad general en la escala acordada.

**2e. Determinar impacto (Anexo H).** Magnitud del daño si el evento tiene éxito — sobre operaciones, activos, individuos, otras organizaciones o la nación. Expresarlo contra la escala acordada y en términos comerciales.

**2f. Determinar riesgo (Anexo I).** El riesgo es una función de probabilidad e impacto. Ubique cada evento de amenaza en la matriz de riesgo (por ejemplo, probabilidad × impacto → Muy Baja … Muy Alta). Registre el nivel de riesgo, los factores contribuyentes y las incertidumbres/assumptions.

### 3. Comunicar y compartir resultados
Produzca el **registro de riesgos** y una presentación ejecutiva. Para cada riesgo: el evento de amenaza, activos afectados, probabilidad, impacto, nivel de riesgo, vulnerabilidades clave contribuyentes y tratamiento recomendado. Ordene por nivel de riesgo para que los tomadores de decisiones vean los riesgos principales primero.

### 4. Mantener la evaluación
El riesgo no es estático. Defina una frecuencia de actualización y los desencadenantes que obliguen a reevaluar (nuevo sistema, cambio arquitectónico significativo, incidente importante, nueva inteligencia de amenazas). Rastree decisiones de aceptación de riesgos y progreso en tratamientos con el tiempo.

### 5. Impulsar decisiones de tratamiento
Entregue el registro clasificado a los propietarios de riesgo. Para cada riesgo, elija un tratamiento — **mitigar** (agregar/fortalecer controles), **transferir** (seguro, contractual), **evitar** (detener la actividad) o **aceptar** (documentar riesgo residual con firma autorizadora). Re-evalúe el riesgo residual después de implementar controles planificados para mostrar la posición post-tratamiento.

## Conceptos Clave

| Concepto | Definición |
|---|---|
| Fuente de amenaza | La causa de un evento de amenaza: adversarial, accidental, estructural o ambiental. |
| Evento de amenaza | Una acción específica u ocurrencia que podría causar daño (mapeado a ATT&CK en casos adversariales). |
| Vulnerabilidad | Debilidad que una amenaza puede explotar. |
| Condición predisponente | Condición que aumenta o disminuye la probabilidad de impacto adverso (por ejemplo, exposición a internet). |
| Probabilidad | La posibilidad de que un evento de amenaza se inicie/ocurra *y* resulte en impacto adverso. |
| Impacto | Magnitud del daño si el evento tiene éxito. |
| Riesgo | Función de probabilidad e impacto; el daño esperado a la organización. |
| Riesgo inherente vs residual | Riesgo antes vs después de controles planificados/implementados. |
| Aceptación o tolerancia al riesgo | Nivel de riesgo que la dirección está dispuesta a aceptar. |
| Registro de riesgos | El registro priorizado de riesgos, puntuaciones, propietarios y tratamientos. |

## Herramientas y Sistemas

- **NIST SP 800-30 Rev 1** — la metodología y los anexos D–I (taxonomías: fuentes de amenaza, eventos, vulnerabilidades, probabilidad, impacto, riesgo).
- **NIST SP 800-39** — contexto de gestión empresarial de riesgos (tres niveles).
- **MITRE ATT&CK** — para enumerar y fundamentar eventos adversariales en TTPs observados.
- **Escaneadores de vulnerabilidades / informes de pruebas de penetración** — entrada empírica de vulnerabilidades.
- **Fuentes de inteligencia de amenazas** — ISACs sectoriales, feeds de proveedores, historial interno de incidentes para fundamentar la probabilidad.
- **Herramientas GRC / registro de riesgos** — hoja de cálculo, o plataformas como ServiceNow GRC, Archer, OneTrust, para almacenar y rastrear el registro.
- **FAIR (opcional)** — modelo cuantitativo si la dirección desea expresar riesgo en rangos monetarios en lugar de bandas cualitativas.

## Escenarios Comunes

- **CSF/ISO/SOC 2 requieren un análisis de riesgo.** Ejecute el 800-30 para producir la evaluación documentada que esos marcos necesitan como entrada, luego mapee los resultados a sus conjuntos de controles.
- **Nuevo sistema antes del lanzamiento.** Evalúe eventos de amenaza frente a la arquitectura del sistema y alimente el resultado en la decisión de autorización (RMF Select/Authorize).
- **La junta quiere los riesgos principales.** Entregue un registro clasificado con impactos en términos comerciales y recomendaciones claras de tratamiento.
- **Post incidente.** Reevalúe los sistemas afectados; el incidente actualiza la evidencia de probabilidad y puede revelar nuevos eventos de amenaza.
- **Actualización anual.** Re-evalúe frente a inteligencia de amenazas actualizada y cambios en controles; muestre evolución del riesgo residual año tras año.

## Formato de Salida

Produzca un **Informe de Evaluación de Riesgos** usando `assets/template.md`, que incluya:

1. **Propósito, alcance y nivel** — qué se evaluó y por qué.
2. **Asumpciones, restricciones y modelo de riesgo** — los factores y escalas utilizados (para que los resultados sean reproducibles).
3. **Fuentes de amenaza** — por tipo, con caracterización adversarial.
4. **Eventos de amenaza** — cada uno con activos afectados y mapeo a ATT&CK donde sea adversarial.
5. **Vulnerabilidades y condiciones predisponentes** — vinculadas a eventos de amenaza.
6. **Registro de riesgos** — tabla: ID, evento de amenaza, activo, probabilidad, impacto, **nivel de riesgo**, vulnerabilidades contribuyentes, tratamiento recomendado, propietario, riesgo residual.
7. **Resumen de riesgos principales** — clasificados, en términos comerciales, para la dirección.
8. **Plan de mantenimiento** — frecuencia de actualización y desencadenantes de reevaluación.

Use `scripts/process.py` para puntuar el registro a partir de un JSON de entrada de riesgo (probabilidad × impacto → nivel de riesgo en una matriz configurable), clasificar los riesgos y emitir la tabla del registro.