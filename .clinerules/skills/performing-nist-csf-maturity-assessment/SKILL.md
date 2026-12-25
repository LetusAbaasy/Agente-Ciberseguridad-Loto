---
name: realizacion-de-evaluacion-de-madurez-nist-csf
description: Realiza una evaluación de madurez del Marco de Ciberseguridad (CSF) 2.0 de NIST a lo largo de sus seis funciones principales (Govern, Identify, Protect, Detect, Respond, Recover), calificando la postura organizacional según los cuatro niveles de implementación (Parcial, Informado sobre riesgos, Repetible, Adaptativo) y generando una hoja de ruta de mejora. Úsalo al comparar la madurez del programa de ciberseguridad de una organización o al preparar un análisis de brechas y plan de remediación basado en CSF.
domain: cybersecurity
subdomain: compliance-governance
tags:
- cumplimiento
- gobernanza
- nist
- csf
- evaluacion-de-madurez
- gestion-de-riesgos
nist_csf:
- GV.OC-01
- GV.RM-01
- GV.PO-01
- ID.RA-01
- GV.OV-01
mitre_attack:
- T1078
- T1530
- T1685.002
---
# Realización de evaluación de madurez NIST CSF

## Descripción general
El Marco de Ciberseguridad (CSF) 2.0 de NIST, publicado en febrero de 2024, ofrece una taxonomía integral para gestionar el riesgo de ciberseguridad mediante seis funciones principales: Govern (Gobernar), Identify (Identificar), Protect (Proteger), Detect (Detectar), Respond (Responder) y Recover (Recuperar). Esta habilidad cubre la realización de una evaluación de madurez frente al CSF utilizando los cuatro niveles de implementación (Parcial, Informado sobre riesgos, Repetible y Adaptativo) para medir la postura organizacional de ciberseguridad y elaborar hojas de ruta de mejora.

## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren madurez frente a NIST CSF
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos
- Comprensión de los principios de gestión de riesgos de ciberseguridad
- Acceso a la documentación de NIST CSF 2.0 y a la herramienta de referencia
- Conocimiento del entorno TI/OT organizacional y sus controles de seguridad
- Acceso a las partes interesadas de las unidades de negocio para entrevistas de evaluación

## Conceptos clave

### Funciones de CSF 2.0 (6 funciones, 22 categorías)

| Función | Código | Categorías | Propósito |
|---------|--------|------------|-----------|
| **Govern** | GV | 6 | Establecer y monitorear la estrategia de gestión de riesgos de ciberseguridad |
| **Identify** | ID | 3 | Determinar el riesgo de ciberseguridad actual para la organización |
| **Protect** | PR | 5 | Implementar salvaguardas para prevenir o reducir el riesgo |
| **Detect** | DE | 2 | Encontrar y analizar posibles ataques de ciberseguridad |
| **Respond** | RS | 4 | Tomar medidas respecto a incidentes de ciberseguridad detectados |
| **Recover** | RC | 2 | Restaurar capacidades afectadas por incidentes de ciberseguridad |

### Función Govern (novedad en CSF 2.0)
- GV.OC: Contexto organizacional
- GV.RM: Estrategia de gestión de riesgos
- GV.RR: Roles, responsabilidades y autoridades
- GV.PO: Políticas
- GV.OV: Supervisión
- GV.SC: Gestión de riesgos de ciberseguridad en la cadena de suministro

### Niveles de implementación (Implementation Tiers)
| Nivel | Nombre | Descripción |
|-------|--------|-------------|
| Nivel 1 | Parcial | Ad hoc, reactivo; conciencia limitada del riesgo de ciberseguridad |
| Nivel 2 | Informado sobre riesgos | Consciente del riesgo, pero no a nivel de toda la organización; aprobado, aunque puede no ser política formal |
| Nivel 3 | Repetible | Políticas formales; implementación consistente; actualización periódica |
| Nivel 4 | Adaptativo | Mejora continua; respuesta al riesgo en tiempo real; lecciones aprendidas integradas |

## Flujo de trabajo

### Fase 1: Definición del alcance y preparación (Semanas 1-2)
1. Definir el alcance de la evaluación (toda la empresa frente a una unidad de negocio)
2. Identificar partes interesadas y programar entrevistas
3. Recopilar documentación existente (políticas, procedimientos, diagramas de arquitectura)
4. Personalizar el perfil CSF según el contexto organizacional
5. Seleccionar la metodología de evaluación (autoevaluación, facilitada o por terceros)

### Fase 2: Evaluación del estado actual (Semanas 3-6)
1. Evaluar cada categoría y subcategoría del CSF frente a los niveles de implementación
2. Para cada subcategoría, evaluar:
   - Madurez de políticas y documentación
   - Grado de implementación
   - Nivel de automatización
   - Medición y métricas
   - Evidencia de mejora continua
3. Calificar usando los criterios de nivel (escala 1-4)
4. Documentar la evidencia que respalda cada calificación de nivel
5. Identificar fortalezas, brechas y áreas de mejora

### Fase 3: Definición del estado objetivo (Semanas 7-8)
1. Definir el nivel objetivo para cada función considerando:
   - Apetito y tolerancia al riesgo
   - Requisitos y referencias del sector
   - Obligaciones regulatorias
   - Recursos y presupuesto disponibles
2. Crear el Perfil Objetivo que documente el estado de madurez deseado
3. Validar el estado objetivo con la dirección ejecutiva

### Fase 4: Análisis de brechas y hoja de ruta (Semanas 9-12)
1. Comparar el Perfil Actual con el Perfil Objetivo
2. Priorizar brechas según su potencial de reducción de riesgo
3. Elaborar una hoja de ruta de mejora con:
   - Victorias rápidas a corto plazo (0-3 meses)
   - Mejoras a mediano plazo (3-12 meses)
   - Iniciativas estratégicas a largo plazo (12-24 meses)
4. Estimar los requisitos de recursos para cada iniciativa
5. Asignar responsables y plazos

### Fase 5: Implementación y reevaluación (Continuo)
1. Ejecutar las iniciativas de la hoja de ruta de mejora
2. Dar seguimiento al avance frente a los hitos
3. Realizar reevaluaciones periódicas (se recomienda anualmente)
4. Informar el progreso de madurez a la dirección
5. Ajustar la hoja de ruta ante la evolución de las amenazas y cambios del negocio

## Entregables clave
- Perfil Actual CSF (por función/categoría/subcategoría)
- Perfil Objetivo CSF
- Informe de análisis de brechas
- Cuadro de mando de evaluación de madurez
- Hoja de ruta de mejora con prioridades
- Resumen ejecutivo y tablero

## Errores comunes
- Evaluar únicamente la tecnología sin considerar gobernanza y personas
- Fijar niveles objetivo poco realistas sin compromiso de recursos
- Tratar la evaluación como una actividad única en lugar de un proceso continuo
- Ignorar la nueva función Govern en CSF 2.0
- No alinear la evaluación CSF con requisitos de cumplimiento existentes (ISO 27001, SOC 2)

## Referencias
- NIST CSF 2.0: https://csf.tools/reference/nist-cybersecurity-framework/v2-0/
- NIST SP 800-53 Rev 5 (control catalog that maps to CSF)
- NIST CSF 2.0 Quick Start Guides
- CSF 2.0 Reference Tool: https://csrc.nist.gov/projects/cybersecurity-framework