---
name: implementacion-de-controles-de-cumplimiento-pci-dss
description: Implementa los 12 requisitos de PCI DSS 4.0.1 distribuidos en 6 objetivos de control
  para organizaciones que almacenan, procesan o transmiten datos de titulares de tarjetas, incluidos
  el enfoque de validación personalizado, la autenticación mejorada y los controles de monitoreo continuo
  introducidos por los 51 requisitos obligatorios desde marzo de 2025. Usar al delimitar el alcance de un
  entorno de datos de titulares de tarjetas, construir controles de cumplimiento de PCI DSS 4.0.1 o
  prepararse para una evaluación PCI.
domain: cybersecurity
subdomain: compliance-governance
tags:
- cumplimiento
- gobernanza
- pci-dss
- seguridad-de-pagos
- datos-de-titulares-de-tarjetas
nist_csf:
- GV.PO-01
- PR.DS-01
- PR.AA-01
- DE.CM-01
- ID.RA-01
mitre_attack:
- T1078
- T1530
- T1685.002
---
# Implementación de controles de cumplimiento PCI DSS

## Descripción general
PCI DSS 4.0.1 establece 12 requisitos distribuidos en 6 objetivos de control para organizaciones que almacenan, procesan o transmiten datos de titulares de tarjetas. Con el retiro de PCI DSS 3.2.1 en abril de 2024 y la entrada en vigor obligatoria de 51 nuevos requisitos el 31 de marzo de 2025, esta habilidad cubre la implementación de todos los requisitos, incluidos el nuevo enfoque de validación personalizado, la autenticación mejorada y los controles de monitoreo continuo.

## Cuándo usarlo

- Al implementar o configurar controles de cumplimiento PCI DSS en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos
- Comprensión de los flujos de procesamiento de tarjetas de pago y del entorno de datos de titulares de tarjetas (CDE)
- Conocimiento de segmentación de red y arquitectura de seguridad
- Acceso a un entorno de datos de titulares de tarjetas para la delimitación del alcance
- Comprensión de los niveles de validación de cumplimiento PCI (niveles 1-4 para comercios, niveles 1-2 para proveedores de servicios)

## Conceptos clave

### 12 requisitos de PCI DSS por objetivo de control

**Construir y mantener una red y sistemas seguros**
1. Instalar y mantener controles de seguridad de red (firewalls, NSC)
2. Aplicar configuraciones seguras a todos los componentes del sistema

**Proteger los datos de la cuenta**
3. Proteger los datos de cuenta almacenados (cifrado, tokenización, truncamiento)
4. Proteger los datos de titulares de tarjetas con criptografía robusta durante la transmisión

**Mantener un programa de gestión de vulnerabilidades**
5. Proteger todos los sistemas y redes contra software malicioso
6. Desarrollar y mantener sistemas y software seguros

**Implementar medidas sólidas de control de acceso**
7. Restringir el acceso a los componentes del sistema y datos de titulares de tarjetas según la necesidad empresarial de conocer
8. Identificar a los usuarios y autenticar el acceso a los componentes del sistema
9. Restringir el acceso físico a los datos de titulares de tarjetas

**Monitorear y probar redes regularmente**
10. Registrar y monitorear todo acceso a los componentes del sistema y datos de titulares de tarjetas
11. Probar la seguridad de los sistemas y redes con regularidad

**Mantener una política de seguridad de la información**
12. Respaldar la seguridad de la información con políticas y programas organizacionales

### Cambios clave de PCI DSS 4.0
- **Enfoque personalizado (Customized Approach)**: Alternativa al enfoque definido, que permite diseñar controles personalizados con validación basada en objetivos
- **MFA para todo acceso al CDE**: Extendido más allá de administradores a todo acceso a datos de titulares de tarjetas (Req 8.4.2)
- **Análisis de riesgo específico (Targeted Risk Analysis)**: Las organizaciones realizan su propio análisis de riesgo para requisitos flexibles
- **Escaneo de vulnerabilidades autenticado**: Los escaneos internos deben utilizar escaneo autenticado (Req 11.3.1.1)
- **Mecanismos antiphishing**: Controles técnicos para detectar y proteger contra el phishing (Req 5.4.1)
- **Revisión automatizada de registros**: Mecanismos automatizados para la revisión de registros de auditoría (Req 10.4.1.1)

## Flujo de trabajo

### Fase 1: Delimitación del alcance y evaluación (Semanas 1-4)
1. Identificar todos los flujos de datos de titulares de tarjetas (tarjeta presente, tarjeta no presente, almacenamiento)
2. Definir los límites del entorno de datos de titulares de tarjetas (CDE)
3. Validar la eficacia de la segmentación de red
4. Determinar el nivel de validación de cumplimiento
5. Realizar una evaluación de brechas de PCI DSS frente a los 12 requisitos

### Fase 2: Seguridad de red y sistemas (Semanas 5-12)
1. Desplegar y configurar controles de seguridad de red (Req 1)
2. Implementar segmentación de red para minimizar el alcance del CDE
3. Endurecer las configuraciones de sistemas usando CIS Benchmarks (Req 2)
4. Implementar WAF para aplicaciones web expuestas públicamente (Req 6.4.1)
5. Desplegar antimalware en todos los sistemas dentro del alcance (Req 5)

### Fase 3: Protección de datos (Semanas 13-20)
1. Implementar cifrado para datos almacenados de titulares de tarjetas (Req 3)
2. Desplegar tokenización cuando sea posible para reducir el alcance
3. Exigir TLS 1.2+ para toda transmisión de datos de titulares de tarjetas (Req 4)
4. Implementar procedimientos de gestión de claves
5. Desplegar herramientas de descubrimiento de datos para localizar datos de titulares de tarjetas sin cifrar

### Fase 4: Controles de acceso (Semanas 21-28)
1. Implementar RBAC basado en la necesidad empresarial de conocer (Req 7)
2. Desplegar MFA para todo acceso al CDE (Req 8)
3. Implementar identificadores únicos para todos los usuarios
4. Aplicar políticas de contraseñas que cumplan los requisitos de PCI DSS 4.0
5. Implementar controles de acceso físico para las instalaciones del CDE (Req 9)

### Fase 5: Monitoreo y pruebas (Semanas 29-36)
1. Desplegar registro centralizado para todos los componentes del CDE (Req 10)
2. Implementar mecanismos automatizados de revisión de registros
3. Realizar escaneos de vulnerabilidades internos y externos (Req 11)
4. Realizar pruebas de penetración (internas y externas)
5. Implementar monitoreo de integridad de archivos (FIM) para archivos críticos

### Fase 6: Política y gobernanza (Semanas 37-42)
1. Desarrollar una política integral de seguridad de la información (Req 12)
2. Implementar capacitación de concientización de seguridad que incluya antiphishing
3. Establecer un plan de respuesta a incidentes específico para datos de titulares de tarjetas
4. Realizar análisis de riesgo específicos para requisitos flexibles
5. Documentar y validar todos los controles para la evaluación

## Artefactos clave
- Documentación del alcance del CDE y diagramas de red
- Cuestionario de autoevaluación (SAQ) o informe de cumplimiento (ROC)
- Certificación de cumplimiento (AOC)
- Informes trimestrales de escaneo ASV
- Informe anual de pruebas de penetración
- Documentación de evaluación de riesgos
- Políticas y procedimientos de seguridad

## Errores comunes
- Ampliación del alcance debido a una segmentación de red inadecuada
- Almacenar datos prohibidos (CVV, datos completos de pista) después de la autorización
- Incumplir la fecha límite de marzo de 2025 para los nuevos requisitos obligatorios
- Tratar PCI DSS como un cumplimiento anual en lugar de seguridad continua
- No incluir entornos en la nube y contenedores en el alcance del CDE

## Referencias
- PCI DSS v4.0.1: https://www.pcisecuritystandards.org/document_library/
- Guía de referencia rápida de PCI SSC
- Resumen de cambios de PCI DSS 4.0
- Guía de UpGuard sobre PCI DSS 4.0: https://www.upguard.com/blog/pci-compliance
