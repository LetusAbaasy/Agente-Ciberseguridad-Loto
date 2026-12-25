---
name: implementing-anti-phishing-training-program
description: Guía el diseño, despliegue y medición de un programa de concientización de seguridad anti-phishing; simulaciones base de phishing, módulos interactivos de capacitación, aprendizaje justo a tiempo y seguimiento de métricas mediante plataformas como KnowBe4, Proofpoint Security Awareness o Cofense. Úsalo al crear o madurar un programa de concientización sobre phishing, establecer controles de capacitación para cumplimiento o medir la susceptibilidad y tasas de reporte de phishing a lo largo del tiempo.
domain: cybersecurity
subdomain: phishing-defense
tags:
- phishing
- email-security
- social-engineering
- dmarc
- awareness
- training
- security-culture
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
mitre_attack:
- T1566
- T1598
- T1534
- T1036
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  - stealth
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1672
    name: Email Spoofing
    tactic: stealth
    source: attack
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
  - id: F1031
    name: Impersonate Account Holder
    tactic: initial-access
    source: f3
---
# Implementación de Programa de Capacitación Anti-Phishing

## Descripción General
La capacitación de concientización en seguridad es la capa humana de la defensa contra el phishing. Un programa eficaz de capacitación anti-phishing combina simulaciones periódicas, módulos interactivos de aprendizaje, seguimiento de métricas y refuerzo positivo para construir una cultura consciente de la seguridad. Esta habilidad cubre el diseño, despliegue y medición de un programa integral de concientización sobre phishing usando plataformas como KnowBe4, Proofpoint Security Awareness y alternativas de código abierto.


## Cuándo Usar

- Al desplegar o configurar capacidades de programas de capacitación anti-phishing en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Prerrequisitos
- Respaldo de la dirección y aprobación presupuestaria
- Plataforma de capacitación de concientización en seguridad (KnowBe4, Proofpoint SAT, Cofense)
- Lista de correos electrónicos de empleados y estructura organizacional
- Datos base de susceptibilidad al phishing (de una simulación inicial)
- Capacidad de integración con el sistema de gestión de aprendizaje (LMS)

## Conceptos Clave

### Pilares del Programa de Capacitación
1. **Evaluación Base**: Simulación inicial de phishing para medir la susceptibilidad actual
2. **Capacitación Interactiva**: Módulos por rol que cubren la identificación de phishing
3. **Simulaciones Periódicas**: Pruebas mensuales/trimestrales de phishing con dificultad progresiva
4. **Aprendizaje Justo a Tiempo**: Capacitación inmediata después de que un usuario falla una simulación
5. **Refuerzo Positivo**: Reconocimiento por reportar phishing correctamente
6. **Métricas e Informes**: Seguimiento de la mejora en el tiempo por departamento y rol

### Modelo de Madurez de Concientización de Seguridad de SANS
- **Nivel 1**: Inexistente - Sin programa
- **Nivel 2**: Enfocado en cumplimiento - Capacitación anual de trámite
- **Nivel 3**: Promoción de concientización - Contenido atractivo y regular
- **Nivel 4**: Sostenimiento a largo plazo - Programa continuo con cambio cultural
- **Nivel 5**: Marco de métricas - Medición y optimización basadas en riesgo

## Flujo de Trabajo

### Paso 1: Establecer Línea Base
- Ejecuta una simulación inicial de phishing en todos los departamentos
- Mide la tasa de clics, la tasa de envío de datos y la tasa de reporte
- Identifica departamentos y roles de alto riesgo

### Paso 2: Diseñar el Plan de Estudios
- **Concientización general**: Fundamentos de identificación de phishing para todos los empleados
- **Específico por rol**: Finanzas (BEC/fraude electrónico), TI (phishing de credenciales), Ejecutivos (whaling)
- **Dificultad progresiva**: Módulos principiante, intermedio y avanzado
- **Microaprendizaje**: Sesiones cortas y frecuentes (3-5 minutos) frente a una maratón anual

### Paso 3: Desplegar la Plataforma de Capacitación
- Configura KnowBe4/Proofpoint SAT con grupos organizacionales
- Configura flujos automatizados de inscripción
- Integra con el LMS para seguimiento de finalización
- Configura paneles de informes

### Paso 4: Ejecutar Simulaciones Continuas
- Simulaciones mensuales con escenarios variados
- Aumenta la dificultad según el desempeño organizacional
- Incluye diversos tipos de ataque: enlaces, archivos adjuntos, códigos QR, BEC

### Paso 5: Medir y Optimizar
Usa `scripts/process.py` para analizar la finalización de la capacitación, los resultados de las simulaciones y la eficacia del programa a lo largo del tiempo.

## Herramientas y Recursos
- **KnowBe4**: https://www.knowbe4.com/
- **Proofpoint Security Awareness**: https://www.proofpoint.com/us/products/security-awareness-training
- **Cofense PhishMe**: https://cofense.com/
- **SANS Security Awareness**: https://www.sans.org/security-awareness-training/
- **Terranova Security**: https://terranovasecurity.com/

## Validación
- Tasa de finalización de capacitación superior al 90% en toda la organización
- Reducción medible en la tasa de clics de phishing durante 6 meses
- Aumento en la tasa de reporte de phishing por parte de los usuarios
- Seguimiento de mejoras a nivel departamental
