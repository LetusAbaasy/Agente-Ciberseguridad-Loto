---
name: deteccion-de-compromiso-de-correo-empresarial
description: Detecta fraude de compromiso de correo empresarial (BEC), donde los atacantes suplantan
  a ejecutivos o proveedores para engañar a empleados y lograr transferencias bancarias o divulgación
  de datos sin enlaces maliciosos, utilizando reglas de pasarela de correo, analítica conductual y
  controles de procesos financieros. Úsese al investigar un correo sospechoso de suplantación de
  ejecutivo/proveedor o al crear reglas de detección para fraude de transferencia por ingeniería social.
domain: ciberseguridad
subdomain: defensa-contra-phishing
tags:
- phishing
- seguridad-de-correo
- ingenieria-social
- dmarc
- concientizacion
- bec
- fraude
atlas_techniques:
- AML.T0052
- AML.T0088
nist_ai_rmf:
- GOVERN-6.2
- MAP-5.2
d3fend_techniques:
- Restore Object
- Restore Configuration
- Application Configuration Hardening
- Application Hardening
- Disable Remote Access
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
mitre_attack:
- T1566.002
- T1534
- T1114.002
- T1657
- T1078.004
mitre_f3:
  tactics:
  - initial-access
  - positioning
  - monetization
  - stealth
  techniques:
  - id: T1672
    name: Email Spoofing
    tactic: stealth
    source: attack
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
  - id: F1036
    name: New Vendor Setup
    tactic: positioning
    source: f3
  - id: F1005.006
    name: 'Account Manipulation: Change of Payment Details'
    tactic: positioning
    source: f3
  - id: F1025.003
    name: 'Electronic Funds Transfer: Wire Transfer'
    tactic: monetization
    source: f3
  - id: F1022
    name: Delete Relevant Emails
    tactic: stealth
    source: f3
---
# Detección de compromiso de correo empresarial

## Descripción general
El compromiso de correo empresarial (BEC) es un esquema de fraude sofisticado en el que los atacantes suplantan a ejecutivos, proveedores o socios de confianza para engañar a los empleados y lograr transferencias de fondos, intercambio de datos confidenciales o cambio de detalles de pago. A diferencia del phishing tradicional, el BEC a menudo no contiene enlaces ni archivos adjuntos maliciosos, basándose puramente en ingeniería social. Esta habilidad abarca técnicas de detección utilizando reglas de pasarela de correo, analítica conductual y controles de procesos financieros.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar compromiso de correo empresarial
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos
- Pasarela de seguridad de correo con capacidades de detección de BEC
- Comprensión de los procesos financieros y cadenas de aprobación organizacionales
- Acceso a registros de correo electrónico y plataforma SIEM
- Conocimiento de tácticas de ingeniería social

## Conceptos clave

### Tipos de ataque BEC (Clasificación FBI IC3)
1. **Fraude del CEO**: El atacante suplanta al CEO y solicita una transferencia bancaria urgente
2. **Compromiso de cuenta**: El correo de un empleado se compromete y se usa para solicitar pagos a proveedores
3. **Esquema de factura falsa**: Facturas falsas de un "proveedor" con datos bancarios modificados
4. **Suplantación de abogado**: Suplanta a asesoría legal para transferencias confidenciales urgentes
5. **Robo de datos**: Solicita formularios W-2, fiscales o PII a RR. HH.

### Indicadores de detección
- Lenguaje de urgencia y secreto ("confidencial", "no hablar con otros")
- Instrucciones de pago nuevas o modificadas
- Comunicación ejecutiva fuera de patrones normales
- El nombre visible coincide con el ejecutivo pero el dominio del correo difiere
- La dirección `Reply-To` difiere de la dirección `From`
- Patrón de primera comunicación entre remitente y destinatario
- Solicitud de tarjetas de regalo o criptomonedas

## Flujo de trabajo

### Paso 1: Configurar reglas de correo específicas para BEC
- Marcar correos con nombres visibles VIP provenientes de dominios externos
- Detectar palabras clave financieras combinadas con lenguaje de urgencia
- Alertar sobre remitentes por primera vez dirigidos al personal de finanzas/contabilidad
- Verificar discrepancia en el dominio de `Reply-To`

### Paso 2: Desplegar analítica conductual
- Establecer línea base de patrones normales de comunicación por usuario
- Detectar solicitudes anómalas (destinatario inusual, hora inusual, tipo de solicitud inusual)
- Monitorear cambios en reglas de reenvío de correo (T1114.003)

### Paso 3: Implementar controles financieros
- Doble autorización para transferencias bancarias por encima del umbral
- Verificación fuera de banda para cambios de detalles de pago (devolución de llamada telefónica)
- Proceso de verificación de cambio de pago de proveedores
- Capacitación del equipo de finanzas sobre señales de alerta de BEC

### Paso 4: Monitorear compromiso de cuentas
- Detectar viajes imposibles en ubicaciones de inicio de sesión de correo
- Alertar sobre la creación de reglas de reenvío de correo
- Monitorear cambios en la delegación de buzones
- Verificar reglas de bandeja de entrada que oculten correos relacionados con BEC

## Herramientas y recursos
- **Microsoft Defender for O365 Anti-BEC**: Detección de BEC integrada
- **Proofpoint Email Fraud Defense**: Solución específica para BEC
- **Abnormal Security**: Detección de BEC impulsada por IA
- **FBI IC3 BEC Advisory**: https://www.ic3.gov/
- **FinCEN BEC Advisory**: Guía para instituciones financieras

## Validación
- Las reglas de detección de BEC se activan en escenarios de prueba
- Los controles financieros previenen transferencias no autorizadas en simulacros
- La detección de compromiso de cuentas detecta ataques simulados
- Reducción de la susceptibilidad a BEC en evaluaciones de concientización
