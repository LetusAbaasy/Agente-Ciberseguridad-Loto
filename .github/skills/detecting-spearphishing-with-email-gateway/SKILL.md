---
name: deteccion-de-spearphishing-con-puerta-de-enlace-de-correo
description: Detecta y bloquea correos de spearphishing que utilizan contenido personalizado e investigado para evadir filtros genéricos de spam, configurando protección contra suplantación, reescritura de URL, sandboxing de adjuntos y reglas de detección personalizadas en Microsoft Defender for Office 365, Proofpoint, Mimecast o Barracuda. Úsalo al endurecer una puerta de enlace de correo frente a phishing dirigido o al investigar una sospecha de campaña de spearphishing.
domain: ciberseguridad
subdomain: defensa-contra-phishing
tags:
- phishing
- seguridad-de-correo
- ingenieria-social
- dmarc
- concientizacion
- spearphishing
- puerta-de-enlace-de-correo
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
mitre_attack:
- T1566.001
- T1566.002
- T1204.001
- T1204.002
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  - stealth
  - resource-development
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
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
---
# Detección de Spearphishing con Puerta de Enlace de Correo

## Visión General
El spearphishing apunta a individuos específicos usando contenido personalizado e investigado que evade los filtros genéricos de spam. Las puertas de enlace seguras de correo electrónico (SEG) como Microsoft Defender for Office 365, Proofpoint, Mimecast y Barracuda ofrecen capacidades avanzadas de detección que incluyen análisis conductual, detonación de URL, sandboxing de adjuntos y detección de suplantación. Esta habilidad cubre la configuración de estas puertas de enlace para detectar y bloquear ataques de phishing dirigidos.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran detectar spearphishing con puerta de enlace de correo
- Al construir reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesitan procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos
- Acceso a la consola de administración de la puerta de enlace segura de correo
- Comprensión de la arquitectura de flujo de correo (registros MX, reglas de transporte)
- Familiaridad con autenticación SPF/DKIM/DMARC
- Conocimiento de técnicas y pretextos comunes de spearphishing

## Conceptos Clave

### Características del Spearphishing
- **Destinatarios dirigidos**: Individuos específicos, a menudo ejecutivos o personal financiero
- **Pretextos investigados**: Referencias a proyectos, colegas o eventos reales
- **Suplantación**: Falsifica remitentes de confianza (CEO, proveedor, socio)
- **Bajo volumen**: Pocos correos para evitar detección basada en patrones
- **Tono urgente**: Crea presión para actuar con rapidez

### Capas de Detección de la Puerta de Enlace
1. **Filtrado de reputación**: Puntuación de reputación de IP/dominio/URL
2. **Comprobaciones de autenticación**: Validación SPF, DKIM y DMARC
3. **Análisis de contenido**: Análisis basado en PLN del cuerpo del correo
4. **Detección de suplantación**: Coincidencia por similitud de nombre para mostrar y dominio
5. **Análisis de URL**: Detonación de URL en tiempo real y seguimiento de redirecciones
6. **Sandboxing de adjuntos**: Análisis conductual de adjuntos en entornos aislados
7. **Analítica conductual**: Detección de anomalías en patrones de comunicación

## Flujo de Trabajo

### Paso 1: Configurar Protección contra Suplantación
```
Microsoft Defender for Office 365:
  Security > Anti-phishing policies > Impersonation settings
  - Enable user impersonation protection for VIPs
  - Enable domain impersonation protection
  - Add protected users (CEO, CFO, HR Director)
  - Set action: Quarantine message

Proofpoint:
  Email Protection > Impostor Classifier
  - Enable display name spoofing detection
  - Configure lookalike domain detection
  - Set Impostor threshold sensitivity
```

### Paso 2: Configurar Protección de URL
- Habilitar Safe Links / reescritura de URL
- Habilitar detonación de URL al momento del clic
- Bloquear dominios recién registrados (< 30 días)
- Habilitar seguimiento de cadenas de redirección de URL

### Paso 3: Configurar Sandboxing de Adjuntos
- Habilitar Safe Attachments / sandboxing de adjuntos
- Configurar entrega dinámica (entregar cuerpo, retener adjuntos)
- Establecer el tiempo de espera de detonación en sandbox a 60+ segundos
- Bloquear documentos de Office con macros de remitentes externos

### Paso 4: Crear Reglas de Detección Personalizadas
Usa `scripts/process.py` para analizar los registros de la puerta de enlace de correo, identificar patrones de spearphishing y generar reglas de detección personalizadas.

### Paso 5: Configurar Acciones de Alerta y Respuesta
- Alertas en tiempo real para intentos de suplantación
- Cuarentena automática para detecciones de alta confianza
- Notificación al usuario con consejos de seguridad
- Integración con SIEM para correlación

## Herramientas y Recursos
- **Microsoft Defender for Office 365**: https://security.microsoft.com
- **Proofpoint Email Protection**: https://www.proofpoint.com/us/products/email-security
- **Mimecast Email Security**: https://www.mimecast.com/products/email-security/
- **Barracuda Email Protection**: https://www.barracuda.com/products/email-protection

## Validación
- La protección contra suplantación identifica correctamente nombres para mostrar VIP falsificados
- La detonación de URL captura enlaces maliciosos en correos de phishing de prueba
- El sandboxing de adjuntos detecta documentos maliciosos
- Las reglas personalizadas se disparan ante patrones conocidos de spearphishing
- La integración SIEM recibe las alertas de la puerta de enlace
