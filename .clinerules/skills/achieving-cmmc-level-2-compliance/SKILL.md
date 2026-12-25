---
name: lograr-el-cumplimiento-de-nivel-2-de-cmmc
description: >-
  Prepare un entorno de contratista defensivo para la certificación de CMMC Nivel 2: alcance CUI y FCI, implemente los 110 requisitos de seguridad de NIST SP 800-171 Rev 2 en 14 familias, calcule la puntuación SPRS con la Metodología de Evaluación del Departamento de Defensa, gestione un POA&M conforme, y prepare a la organización para una evaluación C3PAO. Use cuando una organización maneja Información No Clasificada Controlada (CUI) bajo un contrato del Departamento de Defensa, cuando el contrato incluye cláusulas DFARS 252.204-7012/7019/7020/7021, al prepararse o responder a una evaluación CMMC, al calcular o mejorar una puntuación SPRS, al crear un Plan de Seguridad del Sistema (SSP) y POA&M para 800-171, o al determinar qué sistemas están dentro del límite CUI. Palabras clave: CMMC, Nivel 2 de CMMC, NIST 800-171, SP 800-171 Rev 2, CUI, FCI, SPRS, DFARS 7012, C3PAO, POA&M, Plan de Seguridad del Sistema, Metodología de Evaluación DoD, 110 controles, Base Industrial de Defensa, DIB, equivalencia FedRAMP.
domain: ciberseguridad
subdomain: cumplimiento-gobierno
tags:
- cmmc
- nist-800-171
- cui
- sprs
- dfars
- c3pao
- poam
- cumplimiento
- gobierno
- base-industrial-defensa
nist_csf:
- GV.OC-03
- GV.SC-01
- ID.AM-08
- ID.RA-05
- PR.AA-01
- PR.DS-01
mitre_attack:
- T1078
- T1190
- T1041
- T1048
- T1567
---
# Lograr el cumplimiento de nivel 2 de CMMC

## Cuándo utilizar

- Cuando una organización en la **Base Industrial de Defensa (DIB)** almacena, procesa o transmite **Información No Clasificada Controlada (CUI)** bajo un contrato del Departamento de Defensa.
- Cuando un contrato incluye **DFARS 252.204-7012** (salvaguarda/reporte de incidentes), **-7019/-7020** (autoevaluación NIST 800-171 + SPRS), o el nuevo **-7021** (requisito CMMC).
- Al prepararse para una evaluación de terceros **C3PAO** o una evaluación dirigida por el Departamento de Defensa.
- Cuando debe **calcular, publicar o mejorar una puntuación SPRS** según la metodología de evaluación NIST SP 800-171 DoD.
- Al crear o corregir un **Plan de seguridad del sistema (SSP)** y **POA&M** para los requisitos 110.
- Al **determinar el alcance** qué activos se encuentran dentro del límite CUI/FCI (activos CUI, activos de protección de seguridad, activos gestionados por riesgos del contratista, fuera del alcance).

## Requisitos previos

- Conocimiento de **qué contratos llevan CUI** y las categorías CUI involucradas (consulte el contrato y el Registro DoD CUI).
- Un inventario de activos y un diagrama de red para que pueda definir el **alcance de la evaluación CMMC** antes de evaluar los controles.
- Los requisitos de **NIST SP 800-171 Rev 2** y las ponderaciones de puntuación de la **Metodología de evaluación del Departamento de Defensa**.
- Un **SSP** documentado (su ausencia es en sí misma un requisito fallido — 3.12.4).
- Identificación de cualquier **Proveedor de Servicios Externos (ESP)**/servicios en la nube relacionados con CUI, y si cumplen con **FedRAMP Moderado (o equivalente)**.

## Flujo de trabajo

### 1. Determinar la aplicabilidad y las categorías CUI
Confirme que el contrato requiere CMMC Nivel 2 (CUI presente, no solo FCI). Los contratos solo FCI- son **Nivel 1** (los 15 requisitos FAR 52.204-21). Identifique las categorías CUI del contrato y del Registro DoD CUI.

### 2. Alcance del medio ambiente
Clasifique cada activo en una de las categorías de alcance CMMC:
- **Activos CUI**: procesar/almacenar/transmitir CUI (en alcance, evaluado con respecto a todos los controles aplicables).
- **Activos de protección de seguridad**: proporciona seguridad al entorno CUI (dentro del alcance).
- **Activos gestionados por riesgo del contratista**: podrían manejar CUI, pero no están destinados a ello; gestionado por la política.
- **Activos especializados** (IoT/OT, GFE, equipos de prueba): evaluación documentada y limitada.
- **Fuera de alcance**: aislado física/lógicamente de CUI.

Minimice el alcance deliberadamente: un enclave CUI más pequeño y bien segmentado es mucho más económico de certificar que una red plana.

### 3. Implementar los requisitos 110 (NIST SP 800-171 Rev 2)
Trabaja las **14 familias** (3.1–3.14). Para cada requisito, implemente y luego escriba el **cómo** en el SSP. Victorias tempranas de alto apalancamiento: MFA (3.5.3), criptografía validada FIPS- (3.13.11), registro de auditoría (3.3.x), control de acceso + privilegio mínimo (3.1.x) y respuesta a incidentes (3.6.x).

### 4. Puntuación con la Metodología de Evaluación del Departamento de Defensa (SPRS)
Comience en **110** y reste el valor ponderado (**1, 3 o 5 puntos**) de cada requisito **incumplido**; El crédito parcial se aplica a una pequeña cantidad de controles (por ejemplo, criptografía MFA, FIPS). El resultado es la **puntuación SPRS** (máximo 110; el mínimo de la metodología es −203). Publique la puntuación, la fecha SSP y el alcance de la evaluación en **SPRS** (o eMASS para evaluaciones superiores).

### 5. Cree un POA&M compatible
Documente cada requisito no cumplido con el propietario, la corrección y el hito. **Restricciones según la regla CMMC:** un estado **Condicional** requiere una puntuación de al menos **80 %** (≥ 88 de 110), solo los requisitos elegibles para **POA&M** pueden diferirse (los requisitos de seguridad con mayor ponderación deben cumplirse en su totalidad; verifique la elegibilidad con 32 CFR Parte 170), y todos los POA&M Los elementos deben **cerrarse dentro de los 180 días** para convertir Condicional → **Final**.

### 6. Evaluar (auto o C3PAO)
- **Nivel 1** y un subconjunto del Nivel 2 = **autoevaluación** anual con una afirmación en SPRS.
- **Nivel 2 (la mayoría de los contratos CUI)** = evaluación de certificación trienal **C3PAO**.
- **Nivel 3** = Evaluación del Departamento de Defensa (DIBCAC) además del Nivel 2, agregando requisitos mejorados de SP 800-172.
Los evaluadores evalúan cada objetivo como **MET / NOT MET / N/A** con evidencia (examinar/entrevista/prueba). Un alto funcionario presenta la **afirmación anual** de cumplimiento continuo.

### 7. Mantener la certificación
La certificación es válida **tres años** con **afirmaciones anuales**. Mantenga el SSP, vuelva a calificar los cambios, mantenga la evidencia actualizada e introduzca los cambios significativos en la evaluación.

## Conceptos clave

| Concepto | Definición |
|---|---|
| FCI | Información del contrato federal: el nivel 1 lo protege (FAR 52.204-21). |
| CUI | Información no clasificada controlada: el nivel 2 la protege (NIST 800-171). |
| 110 requisitos | Los requisitos de seguridad SP 800-171 Rev 2 en 14 familias. |
| SPRS | Sistema de riesgo de desempeño de proveedores: donde se publica la puntuación 800-171. |
| Metodología de evaluación del Departamento de Defensa | La ponderación de 1/3/5 puntos utilizada para calcular la puntuación a partir de 110. |
| C3PAO | Organización de evaluación de terceros CMMC: realiza la certificación de nivel 2. |
| POA&M | Plan de acción e hitos: limitado, debe cerrarse en 180 días para obtener el estado final. |
| Condicional vs Final | Condicional = abierto POA&M (puntaje ≥ 80%); Final = se cumplieron todos los controles. |
| ESP | Proveedor de servicios externo: debe cumplir con FedRAMP Moderado/equivalencia para CUI. |
| Categorías de alcance | CUI / Protección de seguridad / Gestión de riesgos del contratista / Especializado / Fuera de alcance. |

## Herramientas y sistemas

- **NIST SP 800-171 Rev 2**: los 110 requisitos (y 800-171A para los objetivos de evaluación).
- **Metodología de evaluación DoD NIST SP 800-171**: las ponderaciones de puntuación.
- **32 CFR Parte 170** (regla del programa CMMC) y **48 CFR / DFARS 252.204-7021** (regla de adquisición).
- **SPRS** — publicación de puntuaciones; **SAM.gov** para registrarse.
- **SP 800-172 / 800-172A**: requisitos mejorados para el nivel 3.
- **GRC/herramientas de cumplimiento**: para administrar SSP, POA&M y evidencia (por ejemplo, rastreadores de estilo Xacta, RegScale y FutureFeed).

## Escenarios comunes

- **Prime fluye CUI a un sub.** El sub necesita su propio alcance de nivel 2, puntuación SSP, SPRS y (muy probablemente) certificación C3PAO.
- **La puntuación es inferior a 88.** Priorice los requisitos no cumplidos con mayor ponderación (5 puntos, luego 3 puntos) para borrar el umbral condicional y reducir el POA&M.
- **La nube contiene CUI.** Confirme que el servicio está autorizado por FedRAMP Moderado o cumple con la equivalencia; documentar la división de responsabilidades.
- **Red plana.** Reajuste el alcance en un enclave CUI segmentado para reducir la superficie de evaluación antes de gastar en controles.
- **Afirmación anual pendiente.** Un alto funcionario afirma cumplimiento continuo en SPRS; déjelo caducar y correrá el riesgo de ser elegible para el contrato.

## Formato de salida

Produzca un **Informe de preparación de nivel 2 CMMC** utilizando ` assets/template.md `, que contenga:

1. **Categorías de aplicabilidad y CUI**: por qué se aplica el nivel 2.
2. **Alcance**: activos por categoría de alcance y referencia del diagrama de límites CUI.
3. **Estado de control por familia**: cumplido/no cumplido/N/A en las 14 familias.
4. **Puntuación SPRS**: puntuación calculada, deducciones y la diferencia entre 110 y el umbral de 88.
5. **POA&M**: requisitos no cumplidos, verificación de elegibilidad, propietarios, hitos de 180 días.
6. **Ruta de evaluación**: yo frente a C3PAO, fecha objetivo, propietario de la afirmación.
7. **Hoja de ruta de remediación**: secuenciada por valor de puntos y esfuerzo.

Utilice ` scripts/process.py ` para calcular la puntuación SPRS a partir de un estado de control JSON, marcar inquietudes de elegibilidad de POA&M e informar la brecha hasta el umbral de certificación condicional.