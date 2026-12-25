---
name: ejecucion-de-nist-rmf-para-autorizacion-de-operacion
description: >-
  Conduce un sistema federal a través del Marco de Gestión de Riesgos de NIST (SP 800-37 Rev 2)
  hasta una Autorización para Operar (ATO): Preparar, Categorizar (FIPS 199), Seleccionar una línea base de controles
  (FIPS 200 / SP 800-53 Rev 5), Implementar, Evaluar (SP 800-53A), Autorizar y
  Monitorear continuamente. Úsalo cuando un sistema necesite un ATO o una renovación, al trabajar un
  paquete de autorización FISMA/FedRAMP, al crear o revisar un SSP, SAR o POA&M,
  al categorizar un sistema como impacto Bajo/Moderado/Alto, al seleccionar o adaptar una
  línea base de controles o al establecer monitoreo continuo (ConMon) tras la autorización.
  Cubre ATO, ATO condicional (cATO) y los artefactos que esperan los evaluadores. Palabras clave: NIST
  RMF, 800-37, ATO, autorización para operar, FISMA, FedRAMP, SSP, SAR, POA&M, FIPS 199,
  FIPS 200, 800-53, 800-53A, línea base de controles, categorización de seguridad, monitoreo
  continuo, oficial autorizador, límite del sistema, autorización continua.
domain: ciberseguridad
subdomain: cumplimiento-y-gobernanza
tags:
- nist-rmf
- nist-800-37
- ato
- fisma
- fedramp
- nist-800-53
- fips-199
- ssp
- poam
- monitoreo-continuo
- gobernanza
nist_csf:
- GV.OC-03
- GV.RM-01
- ID.AM-08
- ID.RA-05
- PR.IR-01
mitre_attack:
- T1078
- T1190
- T1068
- T1210
- T1486
---

# Ejecución de NIST RMF para una Autorización de Operación (ATO)

## Cuándo Usar

- Cuando un sistema federal o alineado federalmente (o un servicio en la nube FedRAMP) necesita una **Autorización para Operar (ATO)**, una reautorización o ha perdido su autorización.
- Cuando debes producir o revisar los artefactos principales de autorización: **System Security Plan (SSP)**, **Security Assessment Report (SAR)** y **Plan of Action & Milestones (POA&M)**.
- Al categorizar el nivel de impacto de un sistema (Bajo / Moderado / Alto) bajo **FIPS 199**.
- Al seleccionar, adaptar o implementar una línea base de controles **NIST SP 800-53 Rev 5**.
- Al establecer **monitoreo continuo (ConMon)** o buscar **autorización continua / cATO** después de un ATO inicial.

## Requisitos Previos

- Un **sistema** y un **límite de autorización** definidos (qué está incluido, qué es heredado, qué es un servicio aprovechado).
- Un **Oficial Autorizador (AO)**, un **Propietario del Sistema** y un **ISSO** identificados.
- Los tipos de información que maneja el sistema (usa **SP 800-60** para mapearlos a niveles de impacto).
- Para la nube: la **Matriz de Responsabilidad del Cliente (CRM)** del proveedor y cualquier ATO heredado o aprovechado.
- Acceso a fuentes de evidencia de evaluación (configuración, escaneos, políticas) para el paso Evaluar.

## Flujo de Trabajo

NIST SP 800-37 Rev 2 define **siete pasos**. Preparar es la base; los demás se ejecutan en orden y luego entran en ciclo mediante Monitorear.

### 0/1. Preparar (nivel organizacional y de sistema)
Establece el contexto: roles (AO, SO, ISSO, evaluador), estrategia y tolerancia de gestión de riesgos (vinculado a SP 800-39), una estrategia de línea base de controles, controles comunes disponibles para herencia y el contexto de misión/negocio del sistema. Define con precisión el **límite de autorización** — el corrimiento del alcance aquí infla todo el paquete.

### 2. Categorizar (FIPS 199 + SP 800-60)
Determina el nivel de impacto para **confidencialidad, integridad y disponibilidad** para cada tipo de información, y luego toma la **marca más alta (high-water mark)** entre los tres para definir la categorización general del sistema: **Bajo**, **Moderado** o **Alto**. Documéntalo en el SSP. Esta única decisión impulsa toda la línea base de controles.

### 3. Seleccionar (FIPS 200 + SP 800-53 Rev 5 + SP 800-53B)
Parte de la línea base SP 800-53B que coincida con la categorización (Bajo/Moderado/Alto). Luego **adapta**: aplica guía de alcance, selecciona controles compensatorios cuando sea necesario y asigna valores a parámetros definidos por la organización. Agrega superposiciones (p. ej., privacidad, FedRAMP). Registra el conjunto adaptado y su justificación en el SSP. Identifica qué controles son **comunes (heredados)**, **específicos del sistema** o **híbridos**.

### 4. Implementar
Despliega los controles seleccionados y **documenta cómo se implementa cada uno** en el SSP — la declaración de implementación, no solo "sí". Este es el artefacto que leen primero los evaluadores; las declaraciones vagas generan hallazgos.

### 5. Evaluar (SP 800-53A Rev 5)
Un evaluador independiente evalúa los controles usando los métodos **examinar / entrevistar / probar** contra los objetivos de evaluación. Los hallazgos "distintos de satisfecho" se convierten en debilidades. El resultado es el **Security Assessment Report (SAR)**. Remedia lo que puedas antes de la autorización; el resto pasa al POA&M.

### 6. Autorizar
Reúne el **paquete de autorización**: SSP + SAR + POA&M (más artefactos de apoyo). El AO revisa el **riesgo residual** y emite una decisión:
- **ATO** — autorizado, normalmente con un plazo definido y expectativa de ConMon.
- **Condicional / cATO** — autorizado sujeto a condiciones o bajo un modelo aprobado de autorización continua.
- **Denegación / DATO** — el riesgo es demasiado alto; el sistema no puede operar.

La decisión y su justificación quedan registradas en el **documento de decisión de autorización**.

### 7. Monitorear (monitoreo continuo)
La autorización no es una puerta única. Mantén una postura continua: rastrea la efectividad de los controles, ingiere derivas de escaneo/configuración, actualiza el SSP ante cambios, cierra los elementos del POA&M, reporta según el plan ConMon y retroalimenta cambios significativos hacia una reevaluación. Los programas maduros pasan de re-ATO periódicos a **autorización continua**.

## Conceptos Clave

| Concepto | Definición |
|---|---|
| Límite de autorización | Conjunto de componentes, flujos de datos y servicios heredados cubiertos por la autorización. |
| Categorización FIPS 199 | Bajo/Moderado/Alto por C/I/D; general = marca más alta entre los tres. |
| Línea base de controles | Conjunto inicial de controles SP 800-53B para la categorización, antes de adaptar. |
| Adaptación (Tailoring) | Ajustar la línea base mediante alcance, controles compensatorios y valores de parámetros. |
| Control común / heredado | Control proporcionado por otra entidad (p. ej., la plataforma) y heredado por el sistema. |
| SSP | System Security Plan — describe el sistema, el límite y cómo se implementa cada control. |
| SAR | Security Assessment Report — hallazgos del evaluador sobre la efectividad de los controles. |
| POA&M | Plan of Action & Milestones — debilidades rastreadas con responsables y fechas de remediación. |
| ATO / cATO / DATO | Autorizar / condicional (continuo) / denegación de autorización para operar. |
| Oficial Autorizador (AO) | El funcionario sénior que acepta el riesgo residual y firma la autorización. |
| ConMon | Monitoreo continuo — seguimiento continuo de efectividad de controles y riesgo post-ATO. |

## Herramientas y Sistemas

- **NIST SP 800-37 Rev 2** — el proceso RMF (7 pasos).
- **FIPS 199 / FIPS 200 / SP 800-60** — categorización y requisitos mínimos.
- **NIST SP 800-53 Rev 5 / 800-53B** — catálogo y líneas base de controles.
- **NIST SP 800-53A Rev 5** — procedimientos de evaluación (examinar/entrevistar/probar).
- **OSCAL** — SSP/SAR/POA&M legibles por máquina (formato de documento de autorización de NIST).
- Plantillas **eMASS** (DoD) / **FedRAMP** — gestión y envío de paquetes.
- **Plataformas GRC** — Xacta, ServiceNow, RegScale, etc., para gestionar el paquete y ConMon.
- **NIST CSF 2.0** — equivalencias para comunicar la postura RMF en términos del marco.

## Escenarios Comunes

- **Sistema nuevo previo al lanzamiento.** Ejecutar Categorizar → Autorizar antes de salir en vivo; ATO es la puerta a producción.
- **Servicio en la nube (FedRAMP).** Heredar los controles de la plataforma, documentar la división CRM y autorizar el delta responsabilidad del cliente.
- **Reautorización.** Disparada por vencimiento de plazo o cambio significativo; actualizar SSP/SAR/POA&M y volver a decidir.
- **cATO / autorización continua.** Reemplazar re-ATO periódicos con evidencia continua y un modelo ConMon aprobado.
- **Revisión de POA&M.** Clasificar debilidades abiertas por riesgo, asignar responsables y fechas e informar la tendencia de cierre al AO.

## Formato de Salida

Genera un **resumen del Paquete de Autorización** usando `assets/template.md`, que contenga:

1. **Sistema y límite** — descripción, componentes, flujos de datos, servicios heredados.
2. **Categorización** — FIPS 199 C/I/D e impacto general, con justificación por tipo de información.
3. **Línea base y adaptación de controles** — línea base seleccionada, decisiones de adaptación, comunes vs específicos del sistema.
4. **Estado de implementación** — resumen de implementación por familia (desde el SSP).
5. **Resultados de evaluación (SAR)** — hallazgos por severidad; qué está satisfecho vs distinto de satisfecho.
6. **POA&M** — debilidades abiertas, riesgo, responsable, fechas de hitos.
7. **Decisión de autorización** — ATO/cATO/DATO, plazo, condiciones, declaración de riesgo residual, AO.
8. **Plan ConMon** — qué se monitorea, con qué frecuencia, cadencia de informes y disparadores de reevaluación.

Usa `scripts/process.py` para seleccionar la línea base SP 800-53B adecuada desde una categorización FIPS 199, resumir el estado de implementación de controles y generar una tabla POA&M a partir de un JSON de hallazgos.
