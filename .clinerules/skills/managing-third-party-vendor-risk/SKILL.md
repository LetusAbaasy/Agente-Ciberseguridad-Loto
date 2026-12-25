---
name: gestionar-riesgo-de-proveedores-externos
description: >-
  Construye y opera un programa de gestión de riesgos de terceros/proveedores (TPRM)
  alineado con NIST SP 800-161 C-SCRM: inventaria y clasifica proveedores por nivel
  de riesgo, emite cuestionarios SIG/CAIQ, revisa evidencia SOC 2/ISO 27001, define
  cláusulas contractuales de derecho de auditoría, monitorea proveedores de forma
  continua y realiza desvinculaciones seguras. Úsalo al evaluar un nuevo proveedor,
  establecer un programa TPRM, segmentar una cartera, revisar un SOC 2/CAIQ o redactar
  cláusulas de seguridad en un contrato.
domain: cybersecurity
subdomain: compliance-governance
tags:
- riesgo-de-terceros
- gestion-de-riesgo-de-proveedores
- tprm
- riesgo-cadena-de-suministro
- c-scrm
- nist-800-161
- soc2
- caiq
- monitoreo-continuo
- gobernanza
nist_csf:
- GV.SC-01
- GV.SC-04
- GV.SC-06
- GV.SC-07
- ID.RA-05
- GV.OC-03
mitre_attack:
- T1199
- T1195
- T1078
- T1190
- T1567
---

# Gestión del riesgo de proveedores externos (TPRM)

## Cuándo utilizarlo

- Al evaluar un **nuevo proveedor** antes de su incorporación, especialmente si manejará datos sensibles, se conectará a tu red o formará parte de un proceso crítico.
- Al **establecer o madurar** un programa de gestión de riesgos de terceros (TPRM) y necesitar un flujo repetible de clasificación y evaluación.
- Al **segmentar una cartera de proveedores existente** para que el esfuerzo sea proporcional al riesgo.
- Al **revisar evidencia de un proveedor** —un informe SOC 2 Tipo II, certificado ISO 27001, CAIQ o resumen de prueba de penetración— y saber qué inspeccionar.
- Al redactar **requisitos de seguridad y privacidad en un contrato / DPA**, incluidos SLA de notificación de brechas y derecho de auditoría.
- Cuando un proveedor (o su subcontratista) sufre una **brecha** y debes evaluar la exposición.
- Al gestionar el riesgo en la **cadena de suministro de software** y de **cuartas partes o N-ésimas partes**.

## Requisitos previos

- Un **inventario de proveedores** (con quién trabajas, para qué y qué datos o accesos tiene cada uno).
- Un modelo definido de **clasificación de riesgo** (criterios y umbrales) acordado con el negocio.
- Acceso a **cuestionarios estandarizados** (Shared Assessments **SIG**, CSA **CAIQ**) y un medio para recopilar evidencia.
- Claridad sobre tus propias **obligaciones regulatorias** que deben trasladarse a los proveedores (por ejemplo, BAA de HIPAA, requisitos de CMMC, términos de encargado GDPR, PCI).
- Partes interesadas identificadas: compras, legal, seguridad, propietario de datos y patrocinador de negocio.

## Flujo de trabajo

### 1. Inventariar y clasificar proveedores

Cataloga a cada tercero y registra: sensibilidad de los datos tratados, tipo de acceso (red, físico, ninguno), criticidad para el negocio y alcance regulatorio. No puedes gestionar lo que no tienes inventariado: los proveedores no registrados (*shadow vendors*) son un punto ciego común.

### 2. Clasificar por nivel de riesgo inherente

Puntúa a cada proveedor según factores de riesgo inherente (sensibilidad de datos, acceso, criticidad, alcance regulatorio, gasto/concentración) y asigna un **nivel** (por ejemplo, Crítico / Alto / Moderado / Bajo). El nivel determina la **profundidad** de la evaluación y la **frecuencia** de reevaluación.

### 3. Ejecutar debida diligencia acorde al nivel

- **Crítico/Alto:** **SIG** completo (o SIG Core), solicitar **SOC 2 Tipo II** y/o **ISO 27001**, resumen reciente de **prueba de penetración** y evidencia de capacidad de respuesta a incidentes. Considerar una llamada con el evaluador.
- **Moderado:** **SIG Lite** o **CAIQ**, además de atestaciones clave.
- **Bajo:** cuestionario ligero / autoatestación.

### 4. Revisar la evidencia de forma crítica

No te limites a recopilar; **lee con detenimiento**:
- **SOC 2 Tipo II:** comprueba el alcance, los Trust Services Criteria cubiertos, el **periodo** de auditoría (no solo la fecha) y especialmente las **excepciones/desviaciones** y cualquier opinión con salvedades.
- **ISO 27001:** confirma que el **alcance** y la Declaración de Aplicabilidad cubran realmente el servicio que contratas.
- **CAIQ:** revisa las respuestas negativas ("no") y los dominios CCM dejados en blanco.
- **Prueba de penetración:** antigüedad, alcance y si se remediaron los hallazgos altos y críticos.

### 5. Identificar brechas y decidir

Compara los hallazgos con tus requisitos de control. Para cada brecha: aceptar, exigir remediación (con fecha límite), añadir un control compensatorio propio o descartar al proveedor. Registra el **riesgo residual** y la decisión del propietario del riesgo.

### 6. Formalizar en el contrato / DPA

Incorpora los requisitos en el acuerdo: obligaciones de controles de seguridad, **plazo de notificación de brechas**, términos de manejo y devolución/destrucción de datos, **derecho de auditoría / evidencia de evaluación**, traslado de obligaciones a subcontratistas (N-ésimas partes) y responsabilidad/seguros.

### 7. Monitorear de forma continua

La clasificación no es un trámite único. Para niveles altos: reevaluación periódica, feeds de **calificación de seguridad**, monitoreo de brechas/noticias, seguimiento de vencimiento de certificados y vigilancia de cambios materiales (adquisiciones, cambio de región, nuevos subprocesadores). Reclasifica ante cualquier cambio.

### 8. Gestionar el riesgo de N-ésimas partes y concentración

Mapea las **cuartas partes** críticas (subprocesadores clave de tu proveedor) y vigila la **concentración** (muchos proveedores dependiendo del mismo proveedor aguas arriba).

### 9. Desvincular de forma segura

Al finalizar la relación: revoca accesos y credenciales, confirma la **devolución o destrucción certificada de datos**, elimina integraciones/claves API y actualiza el inventario.

## Conceptos clave

| Concepto | Definición |
|---|---|
| Riesgo inherente | Riesgo que representa un proveedor antes de aplicar controles; determina el nivel. |
| Riesgo residual | Riesgo remanente después de los controles del proveedor (y los propios). |
| Nivel de proveedor | Banda de riesgo (Crítico/Alto/Moderado/Bajo) que fija la profundidad y cadencia de evaluación. |
| SIG | Cuestionario estandarizado de recopilación de información de Shared Assessments (Full / Lite / Core). |
| CAIQ | Cuestionario Consensus Assessments Initiative de CSA (mapeado a la Cloud Controls Matrix). |
| SOC 2 Tipo II | Atestación sobre el diseño **y** la efectividad operativa de los controles durante un periodo. |
| Derecho de auditoría | Derecho contractual a evaluar al proveedor u obtener evidencia de evaluación. |
| N-ésimas / cuartas partes | Los proveedores de tus proveedores (y más allá): riesgo indirecto en la cadena de suministro. |
| Riesgo de concentración | Dependencia de múltiples proveedores respecto al mismo proveedor aguas arriba. |
| C-SCRM | Gestión de riesgos de ciberseguridad en la cadena de suministro (NIST SP 800-161). |

## Herramientas y sistemas

- **NIST SP 800-161 Rev 1** — Prácticas de gestión de riesgos de ciberseguridad en la cadena de suministro.
- **NIST CSF 2.0 — GV.SC** — Categoría de gestión de riesgos de la cadena de suministro (columna vertebral del programa).
- **Shared Assessments SIG** y **CSA CAIQ / registro STAR** — Cuestionarios estandarizados.
- **SOC 2 / ISO 27001 / PCI AOC / informes de pentest** — Evidencia del proveedor.
- **Servicios de calificación de seguridad** (p. ej., BitSight/SecurityScorecard) — Señal externa continua.
- **Plataformas TPRM** — OneTrust, ProcessUnity, Prevalent, ServiceNow VRM, etc.
- **DPA GDPR / BAA HIPAA / flujo contractual CMMC** — Instrumentos contractuales regulatorios.

## Escenarios comunes

- **Incorporación de un nuevo SaaS.** Clasifícalo, envía el cuestionario adecuado, revisa excepciones del SOC 2, fija cláusulas contractuales y aprueba documentando el riesgo residual.
- **Cartera con 400 proveedores sin clasificar.** Clasifica primero; concentra el esfuerzo en el segmento Crítico/Alto en lugar de diluir recursos.
- **Brecha de un proveedor en las noticias.** Consulta el registro del proveedor, evalúa la exposición de datos/accesos, activa la cláusula de notificación de brecha y exige un informe post-incidente.
- **Un auditor solicita tu programa TPRM.** Presenta el modelo de clasificación, la cadencia de evaluación y la evidencia de monitoreo continuo mapeada a GV.SC.
- **Se identifica una cuarta parte crítica.** Documenta la dependencia y el riesgo de concentración; elabora un plan de contingencia.

## Formato de salida

Genera una **Evaluación de riesgo de proveedor** usando `assets/template.md` que contenga:

1. **Perfil del proveedor** — servicio, datos tratados, tipo de acceso, criticidad de negocio y alcance regulatorio.
2. **Nivel de riesgo inherente** — puntuación y nivel resultante, con justificación.
3. **Debida diligencia realizada** — cuestionario utilizado y evidencia recopilada (periodo SOC 2, alcance ISO, antigüedad del pentest).
4. **Hallazgos** — brechas con severidad, incluidas excepciones notables de SOC 2.
5. **Decisión y riesgo residual** — aprobar/condicional/rechazar, con firma del propietario del riesgo.
6. **Requisitos contractuales** — términos de seguridad, SLA de brecha, derecho de auditoría y obligaciones para subprocesadores.
7. **Plan de monitoreo y reevaluación** — cadencia, señales vigiladas y disparadores de reclasificación.
8. **Notas de N-ésimas partes** — subprocesadores críticos y riesgo de concentración.

Usa `scripts/process.py` para calcular el nivel de riesgo inherente de un proveedor a partir de un JSON de perfil, establecer la profundidad de evaluación y cadencia de reevaluación, y marcar evidencia faltante para el nivel asignado.
