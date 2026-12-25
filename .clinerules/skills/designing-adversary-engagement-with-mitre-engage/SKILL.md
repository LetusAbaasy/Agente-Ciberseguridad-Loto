---
name: diseno-de-participacion-de-adversarios-con-mitre-engage
description: >-
  Planifica, ejecuta y mide una operación de participación de adversarios utilizando el
  framework MITRE Engage para que el engaño desplegado sea impulsado por estrategia en lugar
  de desplegarse de manera improvisada. Cubre la Matriz Engage (Prepare, Expose, Affect,
  Elicit, Understand), el Proceso Operativo de 10 Pasos, el mapeo de Actividades de
  participación a las técnicas de ATT&CK que exponen y la definición de Metas y Objetivos
  Operativos medibles. Úsala cuando un equipo tenga honeypots, honeytokens o tokens canario
  sin una estrategia coordinadora, cuando la dirección pregunte si debemos involucrar a los
  atacantes y cómo, al construir un programa de engaño/negación, al redactar un plan de
  operación de participación de adversarios o al decidir qué Actividades de engaño desplegar
  contra un actor de amenazas específico.
domain: ciberseguridad
subdomain: tecnologia-de-engano
tags:
- mitre-engage
- participacion-de-adversarios
- engano
- negacion-y-engano
- matriz-engage
- ciberengano
- inteligencia-de-amenazas
- ingenieria-de-deteccion
nist_csf:
- GV.RM-01
- ID.RA-01
- ID.IM-02
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1078
- T1083
- T1021
- T1552
- T1046
---

# Diseño de Participación de Adversarios con MITRE Engage

## Cuándo Usar

- Cuando una organización posee herramientas de engaño (honeypots, honeytokens, tokens canario, archivos señuelo) pero las despliega tácticamente sin una estrategia unificadora ni resultados medibles.
- Cuando la dirección pregunta si la organización *debe* involucrar a los adversarios y cuáles son las implicaciones legales, operativas y de recursos.
- Al redactar un plan formal de operación de participación de adversarios que debe justificar cada artefacto engañoso desplegado frente a una meta estratégica.
- Al seleccionar qué Actividades específicas de engaño desplegar contra un actor de amenazas conocido o sospechado según las TTP de ATT&CK de dicho actor.
- Al construir un programa de negación, engaño y participación de adversarios (DD&AE) que debe integrarse con las funciones existentes de SOC, inteligencia de amenazas y respuesta a incidentes.
- Cuando un despliegue de engaño genera alertas sobre las que nadie sabe cómo actuar, porque Expose nunca se conectó con las metas Affect o Elicit.

Esta habilidad es la **capa de estrategia y operaciones** que se ubica por encima de las habilidades tácticas de despliegue (honeypots, honeytokens, tokens canario y archivos señuelo). Usa esas habilidades para *implementar* las Actividades que esta habilidad selecciona y secuencia.

## Prerrequisitos

- Familiaridad con MITRE ATT&CK (tácticas, técnicas y cómo leer una página de técnica), ya que las Actividades de Participación se mapean a las técnicas de ATT&CK que exponen.
- Un conjunto documentado de activos críticos y comprensión de qué adversarios probablemente los atacan (un modelo de amenazas o una lista priorizada de actores de amenazas).
- Patrocinio ejecutivo y una revisión legal por escrito. Las operaciones de participación interactúan con adversarios en vivo y plantean cuestiones de incitación, manejo de evidencia y responsabilidad; **nunca ejecutes una operación de participación sin aprobación legal.**
- Una capacidad existente de detección y respuesta. Engage es una estrategia aditiva, no un reemplazo de la defensa en profundidad; si un control de defensa en profundidad falla, la participación te mantiene en control en lugar de a ciegas.
- Acceso a la matriz en vivo en https://engage.mitre.org/matrix/ para nombres e IDs canónicos de Actividades.

## Flujo de Trabajo

Las operaciones de Engage siguen el **Proceso Operativo de 10 Pasos**. La matriz es lineal al leerla pero cíclica al ejecutarla: realineas continuamente las Actividades hacia tus Metas a medida que el adversario reacciona.

### 1. Confirmar el ajuste estratégico (Prepare)
Decide dónde encajan la negación, el engaño y la participación de adversarios en la estrategia cibernética existente. La meta `Prepare` (un extremo estratégico, junto con `Understand`) define las entradas de la operación. Documenta la meta estratégica en lenguaje sencillo, p. ej., "reducir el tiempo de permanencia de amenazas internas alrededor del repositorio de código fuente" o "generar CTI de primera mano sobre el actor que ataca nuestra VPN".

### 2. Definir Metas de Participación y Objetivos Operativos
Selecciona entre las tres Metas de Participación. Las metas marcan la dirección; los **Objetivos Operativos** dan pasos medibles en esa dirección.

| Meta de Participación (EGO) | Qué hace | Ejemplo de Objetivo Operativo |
|---|---|---|
| Expose | Revelar la presencia del adversario con alertas de alta fidelidad y bajos falsos positivos | "Alertar dentro de los 5 minutos de cualquier interacción con una credencial señuelo" |
| Affect | Cambiar negativamente el cálculo costo-beneficio del adversario (solo en la red del defensor) | "Redirigir al adversario lejos de 3 hosts heredados sin parches" |
| Elicit | Observar al adversario para aprender TTP y producir CTI | "Obtener una muestra de malware de segunda etapa" o "identificar >= 10 nuevos indicadores" |

Escribe los objetivos como afirmaciones falsables y con límite de tiempo. Una meta sin objetivo no es medible.

### 3. Construir el modelo de amenazas y seleccionar Enfoques
Para cada Meta, elige los Enfoques de Participación (EAP) que se ajusten al adversario que modelaste:

- **Expose** → Recolección (Collection), Detección (Detection)
- **Affect** → Prevención (Prevention), Dirección (Direction), Disrupción (Disruption)
- **Elicit** → Tranquilización (Reassurance), Motivación (Motivation)

### 4. Mapear técnicas de ATT&CK a Actividades de Participación
Para cada técnica que utiliza tu adversario objetivo, encuentra la Actividad de Engage que expone la debilidad que esa técnica crea. Ejemplos de mapeos:

| Técnica del adversario (ATT&CK) | Debilidad expuesta | Actividad de Engage (EAC) |
|---|---|---|
| T1078 Valid Accounts | Debe probar credenciales | Decoy Credentials, Lures |
| T1083 File & Directory Discovery | Debe enumerar archivos | Decoy Content, Pocket Litter |
| T1046 Network Service Discovery | Debe escanear la red | Network Diversity, Decoy Systems |
| T1021 Remote Services | Debe moverse lateralmente | Decoy Systems, Network Manipulation |
| T1552 Unsecured Credentials | Recolecta secretos | Decoy Credentials, Artifact Diversity |

Obtén la lista autorizada de Actividades e IDs de la matriz en vivo; los IDs de Engage usan los prefijos **SGO/EGO** (Metas), **SAP/EAP** (Enfoques) y **SAC/EAC** (Actividades).

### 5. Diseñar el entorno de participación
Decide el realismo y el aislamiento. Elige entre entornos señuelo independientes, conectados o integrados (consulta los tipos de honeynet D3FEND en `references/standards.md`). Pueblalo con artefactos diversos y creíbles — Persona Creation, Pocket Litter, Artifact Diversity, Application Diversity — para que el entorno resista el escrutinio del adversario.

### 6. Definir criterios de control y reglas de enfrentamiento
Documenta, antes del despliegue: qué tiene permitido alcanzar el adversario, el radio máximo de impacto, el disparador de desmontaje o transferencia a IR, los pasos de preservación de evidencia y quién tiene autoridad para escalar. **Las Actividades Affect se limitan a la propia red del defensor**: nunca actúes sobre infraestructura que no sea de tu propiedad.

### 7. Desplegar las Actividades
Implementa las Actividades seleccionadas usando las habilidades tácticas de despliegue (honeypots, honeytokens, tokens canario, archivos señuelo). Instrumenta cada artefacto para que cualquier interacción produzca telemetría enrutada al SOC.

### 8. Operar y observar
Ejecuta la operación. Clasifica las alertas de Expose como de alta fidelidad (tocar un señuelo casi siempre significa actividad maliciosa o no autorizada). Retroalimenta las observaciones a la selección de Enfoques: realinea las Actividades Affect/Elicit según el comportamiento del adversario.

### 9. Analizar (Understand)
La meta `Understand` (el extremo de salida) convierte las observaciones en decisiones: nuevas detecciones para producción, CTI para compartir y suposiciones del modelo de amenazas validadas o invalidadas.

### 10. Revisión posterior y retroalimentación
Califica la operación frente a los Objetivos Operativos del Paso 2. Registra qué inteligencia se obtuvo, qué Actividades se activaron, el tiempo de permanencia y las lecciones aprendidas. Actualiza el modelo de amenazas y alimenta el siguiente ciclo.

## Conceptos Clave

| Concepto | Definición |
|---|---|
| Meta (SGO/EGO) | Resultado de alto nivel de la operación. Prepare/Understand son extremos estratégicos; Expose/Affect/Elicit son las metas de participación. |
| Enfoque (SAP/EAP) | Método utilizado para avanzar hacia una Meta (p. ej., Detección, Dirección, Motivación). |
| Actividad (SAC/EAC) | Acción concreta de negación/engaño desplegada (p. ej., Credenciales Señuelo, Manipulación de Red). |
| Operate | Vista predeterminada de la matriz = Expose + Affect + Elicit, las tres metas de participación. |
| Objetivo Operativo | Meta medible y con límite de tiempo que operativiza una Meta. |
| Criterios de Control (Gating) | Límites y disparadores predefinidos que restringen el radio de impacto de la operación. |
| Alerta de alta fidelidad | Alerta de un señuelo que los usuarios legítimos no tienen motivo para tocar, lo que produce casi cero falsos positivos. |
| Negación vs. Engaño | La negación bloquea el acceso del adversario a información real; el engaño suministra información falsa plausible. |

## Herramientas y Sistemas

- **MITRE Engage Matrix y Starter Kit** (https://engage.mitre.org) — Metas/Enfoques/Actividades canónicos, el Proceso de 10 Pasos y hojas de planificación de operaciones.
- **MITRE ATT&CK Navigator** — para trazar las técnicas del adversario objetivo y superponer las Actividades de Participación seleccionadas.
- **MITRE D3FEND** — la táctica `Deceive` proporciona nombres de contramedidas defensivas (Decoy Environment, Decoy Object, tipos de honeynet) que complementan a Engage.
- **Plataformas de engaño / herramientas abiertas** — OpenCanary, T-Pot, Cowrie (honeypots); Canarytokens, Thinkst Canary (honeytokens); para *implementar* las Actividades seleccionadas.
- **SIEM/SOAR** — para enrutar la telemetría de señuelos a detecciones de alta prioridad y automatizar la transferencia Expose → IR.
- **Plataforma CTI (MISP, OpenCTI)** — para almacenar y compartir la inteligencia de primera mano producida bajo la meta Elicit.

## Escenarios Comunes

- **"Tenemos honeypots pero no aportan valor."** Mapea los honeypots existentes a la meta Expose, define un Objetivo Operativo (latencia de alerta, reducción del tiempo de permanencia) y conecta las alertas a una transferencia a IR para que el despliegue produzca decisiones, no ruido.
- **"Somos objetivo de un actor específico."** Construye el conjunto de técnicas ATT&CK del actor, mapea cada una a la Actividad que la expone y prioriza el conjunto más pequeño de Actividades que cubra la cadena de ataque probable del actor.
- **"Proteger sistemas heredados sin parches."** Usa Actividades Affect (Direction, Network Manipulation, señuelos) para alejar a los adversarios de sistemas que no pueden remediarse.
- **"Cansados de perseguir CVEs."** Usa la meta Elicit para generar una fuente de CTI de primera mano para que la defensa esté impulsada por TTP observadas del adversario en lugar de la vulnerabilidad de la semana.
- **"Amenaza interna cerca de datos críticos."** Siembra Actividades Expose (Decoy Content, Decoy Credentials, Pocket Litter) alrededor del activo más valioso para una detección de alta fidelidad de accesos internos no autorizados.

## Formato de Salida

Produce un **Plan de Operación de Participación de Adversarios** utilizando `assets/template.md`, que contenga:

1. **Contexto estratégico** — dónde encaja DD&AE en la estrategia cibernética; patrocinador ejecutivo; referencia de aprobación legal.
2. **Metas de Participación + Objetivos Operativos** — cada objetivo falsable y con límite de tiempo.
3. **Modelo de amenazas** — adversario objetivo, técnicas ATT&CK priorizadas.
4. **Matriz de selección de actividades** — técnica → debilidad expuesta → Actividad Engage seleccionada (con IDs EAC) → responsable táctico del despliegue.
5. **Diseño del entorno de participación** — realismo, aislamiento/tipo de honeynet, plan de diversidad de artefactos.
6. **Criterios de control y reglas de enfrentamiento** — radio de impacto, disparadores de desmontaje, manejo de evidencia, autoridad de escalamiento.
7. **Plan de medición** — métricas por objetivo (latencia de alerta, tiempo de permanencia, indicadores obtenidos, muestras obtenidas).
8. **Informe posterior a la acción** — objetivos cumplidos/no cumplidos, inteligencia producida, detecciones promovidas a producción, actualizaciones del modelo de amenazas.

Usa `scripts/process.py` para validar la cobertura de técnica → Actividad y generar el esqueleto del plan de operación a partir de una entrada de modelo de amenazas.
