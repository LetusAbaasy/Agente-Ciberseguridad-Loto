---
name: realizar-revision-y-certificacion-de-accesos
description: Diseña y ejecuta campañas de revisión y certificación de accesos —alcance,
  selección de revisores, priorización basada en riesgos, microcertificación y seguimiento
  de la remediación— para verificar que el acceso de los usuarios coincida con sus
  roles laborales y cumplir con SOX, HIPAA y PCI DSS. Úsalo al planificar o ejecutar
  recertificaciones periódicas de accesos o preparar evidencia para una auditoría
  de cumplimiento de IAM.
domain: cybersecurity
subdomain: identity-access-management
tags:
- iam
- identidad
- control-de-acceso
- revision-de-accesos
- certificacion
- cumplimiento
- gobernanza
nist_csf:
- PR.AA-01
- PR.AA-02
- PR.AA-05
- PR.AA-06
mitre_attack:
- T1078
- T1110
- T1556
- T1098
---

# Revisión y certificación de accesos

## Descripción general

Realiza revisiones y certificaciones sistemáticas de accesos para garantizar que los usuarios tengan derechos de acceso apropiados alineados con sus roles. Esta habilidad cubre el diseño de campañas de revisión, selección de revisores, priorización basada en riesgos, estrategias de microcertificación y seguimiento de la remediación para el cumplimiento de los requisitos de SOX, HIPAA y PCI DSS.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren revisión y certificación de accesos
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de gestión de identidades y accesos (IAM)
- Acceso a un entorno de prueba o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Diseñar y ejecutar campañas de revisión de accesos en aplicaciones empresariales
- Implementar priorización basada en riesgos para el alcance de la revisión
- Configurar la selección de revisores (gerente, propietario de aplicación, modelo híbrido)
- Automatizar la recopilación y presentación de datos de derechos de acceso (entitlements)
- Hacer seguimiento a la remediación de hallazgos de acceso inapropiado
- Generar evidencia de cumplimiento para auditores

## Conceptos clave

### Tipos de revisión de accesos

1. **Revisión de acceso de usuario**: El gerente certifica todos los derechos de acceso de sus subordinados directos
2. **Revisión de derechos (entitlements)**: El propietario de la aplicación certifica a todos los usuarios con un derecho específico
3. **Revisión de roles**: El propietario del rol certifica la membresía y los permisos del rol
4. **Revisión de acceso privilegiado**: El equipo de seguridad revisa los accesos privilegiados o de alto riesgo
5. **Revisión de SoD**: Verifica que ningún usuario tenga conflictos de segregación de funciones (Separation of Duties)

### Priorización basada en riesgos

- **Riesgo alto**: Acceso privilegiado, sistemas financieros, sistemas con PII/PHI, aplicaciones expuestas externamente
- **Riesgo medio**: Aplicaciones empresariales internas, unidades compartidas, herramientas de colaboración
- **Riesgo bajo**: Herramientas estándar de empleados, acceso de solo lectura, sistemas de información pública

### Ciclo de vida de la campaña de revisión

1. **Planificación**: Definir alcance, revisores, cronograma y escalamiento
2. **Recopilación de datos**: Agregar derechos de acceso desde todas las fuentes de identidad
3. **Distribución**: Asignar elementos de revisión a los certificadores adecuados
4. **Certificación**: Los revisores aprueban o revocan cada derecho de acceso
5. **Remediación**: Revocar accesos inapropiados y cumplir el cronograma
6. **Elaboración de informes**: Generar evidencia de cumplimiento y métricas
7. **Cierre**: Archivar la campaña e incorporar los hallazgos al siguiente ciclo

## Flujo de trabajo

### Paso 1: Definir alcance y calendario de revisión

- Identifica las aplicaciones y sistemas dentro del alcance
- Determina la frecuencia de revisión: trimestral (SOX), semestral o anual
- Define el cronograma de la campaña: periodo de revisión, fechas de escalamiento y cierre definitivo
- Establece una cadena de escalamiento para revisores que no respondan

### Paso 2: Recopilación y agregación de datos

- Extrae las asignaciones de usuario y derechos de acceso de cada aplicación
- Correlaciona con datos de RR. HH. (empleados activos, rol, departamento, gerente)
- Identifica usuarios desvinculados o transferidos que aún conserven acceso
- Marca derechos de alto riesgo (administrador, DBA, sistema, privilegiados)
- Calcula puntuaciones de riesgo según la sensibilidad del derecho y el rol del usuario

### Paso 3: Asignación de revisores

- **Revisiones por gerente**: El gerente directo certifica el acceso de sus subordinados
- **Revisiones por propietario de aplicación**: El propietario de la app certifica a todos los usuarios de su aplicación
- **Modelo híbrido**: El gerente revisa el acceso estándar; el propietario de la app revisa el acceso privilegiado
- **Gestión de delegaciones**: Permite que los revisores deleguen con registro de auditoría

### Paso 4: Ejecutar la campaña de certificación

- Envía notificaciones a los revisores con instrucciones claras
- Presenta los derechos con contexto (fecha de último uso, nivel de riesgo, justificación del rol)
- Exige que los revisores aprueben o revoquen explícitamente cada elemento
- Haz seguimiento al porcentaje de finalización y envía recordatorios
- Escala a la gerencia una vez vencido el plazo

### Paso 5: Remediación y seguimiento

- Genera tickets automáticos de revocación para operaciones de TI
- Define SLA para la ejecución de revocaciones (24-48 horas para riesgo alto)
- Verifica que la revocación se haya completado (vuelve a comprobar el derecho)
- Gestión de excepciones para desviaciones justificadas por el negocio
- Documenta todas las excepciones con fechas de vencimiento

### Paso 6: Informes y evidencia

- Genera métricas de finalización de la campaña
- Produce informes de cumplimiento por aplicación
- Crea paquetes de evidencia listos para auditoría
- Analiza tendencias entre ciclos de revisión
- Incorpora los hallazgos al proceso de evaluación de riesgos

## Controles de seguridad

| Control | NIST 800-53 | Descripción |
|---------|-------------|-------------|
| Revisión de accesos | AC-2(3) | Revisión periódica de privilegios de cuentas |
| Gestión de cuentas | AC-2 | Gestión del ciclo de vida de cuentas |
| Privilegio mínimo | AC-6 | Aplicación del acceso mínimo necesario |
| Segregación de funciones | AC-5 | Identificación de conflictos de SoD |
| Registro de auditoría | AU-6 | Revisión de registros de auditoría de acceso |

## Errores comunes

- Aprobación automática ("rubber-stamping"): revisores que aprueban todos los accesos sin examinarlos
- Alcance incompleto: omitir aplicaciones críticas en las campañas de revisión
- Falta de seguimiento de la remediación: revocar accesos en papel pero no en los sistemas reales
- Asignación inconsistente de revisores que genera brechas de cobertura
- No incluir cuentas de servicio ni identidades no humanas

## Verificación

- [ ] Todas las aplicaciones dentro del alcance incluidas en la campaña
- [ ] Revisores asignados para el 100% de los derechos de acceso
- [ ] Tasa de finalización de la campaña superior al 95%
- [ ] Revocaciones ejecutadas dentro del SLA
- [ ] Paquete de evidencia de auditoría completo y archivado
- [ ] Violaciones de SoD identificadas y documentadas
- [ ] Excepciones documentadas con justificación comercial y fecha de vencimiento
