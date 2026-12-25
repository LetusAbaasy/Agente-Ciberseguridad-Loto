---
name: deteccion-de-compromiso-de-correo-empresarial-con-ia
description: Despliega sistemas de detección impulsados por IA y PLN para identificar ataques
  de compromiso de correo empresarial analizando el estilo de escritura, patrones conductuales
  y anomalías contextuales que evaden los filtros tradicionales basados en reglas.
domain: ciberseguridad
subdomain: defensa-contra-phishing
tags:
- bec
- ia
- pln
- aprendizaje-automatico
- seguridad-de-correo
- analitica-conductual
- suplantacion
- deteccion-de-fraude
atlas_techniques:
- AML.T0073
- AML.T0052
- AML.T0088
nist_ai_rmf:
- GOVERN-6.2
- MAP-5.2
- GOVERN-6.1
- MEASURE-2.7
- MEASURE-2.5
d3fend_techniques:
- Sender MTA Reputation Analysis
- Email Filtering
- Sender Reputation Analysis
- Homoglyph Detection
- Message Analysis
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
  - stealth
  - positioning
  - monetization
  techniques:
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1672
    name: Email Spoofing
    tactic: stealth
    source: attack
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
  - id: F1005.006
    name: 'Account Manipulation: Change of Payment Details'
    tactic: positioning
    source: f3
  - id: F1022
    name: Delete Relevant Emails
    tactic: stealth
    source: f3
  - id: F1025.003
    name: 'Electronic Funds Transfer: Wire Transfer'
    tactic: monetization
    source: f3
---
# Detección de compromiso de correo empresarial con IA

## Descripción general
La detección de BEC impulsada por IA utiliza aprendizaje automático, PLN y analítica conductual para identificar ataques sofisticados de suplantación que no contienen enlaces ni archivos adjuntos maliciosos. Los filtros tradicionales basados en reglas pasan por alto estos ataques porque el BEC se basa únicamente en ingeniería social. Los enfoques modernos de IA analizan el estilo de escritura, el tono, el vocabulario, los patrones gramaticales y el contexto conductual para determinar si un correo proviene realmente del remitente declarado. Los modelos basados en BERT alcanzan una precisión del 98.65% en la detección de BEC y las plataformas mejoradas con IA muestran un aumento del 25% en la identificación de phishing frente a las reglas basadas en palabras clave.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar compromiso de correo empresarial con IA
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos
- Plataforma de seguridad de correo impulsada por IA (Abnormal Security, Tessian, Microsoft Defender)
- Datos históricos de correo para entrenamiento de línea base (mínimo 30 días)
- Integración con plataforma de correo (Microsoft 365 o Google Workspace)
- SIEM para correlación e investigación de alertas
- Comprensión de los tipos de ataque BEC (clasificación FBI IC3)

## Flujo de trabajo

### Paso 1: Desplegar plataforma de seguridad de correo con IA
- Seleccione una solución basada en API (Abnormal Security, Tessian, Ironscales) o mejore el SEG existente
- Conéctese a Microsoft Graph API o Google Workspace API
- Permita un período de aprendizaje de línea base de 48 horas con datos históricos de correo
- Configure la integración para escanear correo entrante, saliente e interno
- Verifique los permisos de API para acceso y remediación de mensajes

### Paso 2: Configurar líneas base conductuales
- La IA aprende patrones normales de comunicación: quién escribe a quién, frecuencia y tono
- Establezca perfiles de estilo de escritura para cada usuario (vocabulario, estructura de oraciones)
- Mapee tipos de solicitudes típicas por rol (finanzas procesa pagos, RR. HH. maneja PII)
- Establezca línea base de metadatos de correo: horarios habituales de envío, dispositivos y ubicaciones
- Marque las desviaciones de las líneas base establecidas como anómalas

### Paso 3: Entrenar modelos de PLN para detección de BEC
- Despliegue modelos basados en transformadores (BERT, GPT) para análisis de contenido de correo
- Detecte patrones de lenguaje de urgencia y manipulación
- Identifique discrepancias entre la identidad del remitente y el estilo de escritura
- Analice cambios de sentimiento que indiquen presión de ingeniería social
- Clasifique la intención del correo: solicitud de información, solicitud de pago, solicitud de credenciales

### Paso 4: Configurar políticas de detección
- Suplantación VIP: la IA compara el correo nuevo con patrones de comunicación ejecutiva conocidos
- Suplantación de proveedores: detectar solicitudes de cambio de pago desde dominios similares a proveedores
- Compromiso de cuenta: detectar cambios repentinos en el comportamiento de correo de un empleado
- BEC en la cadena de suministro: monitorear suplantación de socios de confianza
- Configurar umbrales de confianza para bloqueo automático vs. banner de advertencia vs. revisión de analista

### Paso 5: Integrar con el flujo de trabajo de respuesta
- Poner en cuarentena automática las detecciones de BEC de alta confianza
- Añadir banners de advertencia para detecciones de confianza moderada
- Enrutar correos sospechosos a la cola de analistas del SOC para revisión
- Integrar con SOAR para playbooks de respuesta automatizada
- Retroalimentar los veredictos de BEC en los datos de entrenamiento para mejorar el modelo

## Herramientas y recursos
- **Abnormal Security**: Seguridad de correo con IA basada en API y análisis conductual
- **Microsoft Defender for O365**: Anti-BEC con IA integrada y clasificador de impostores
- **Tessian (Proofpoint)**: Seguridad de correo impulsada por IA con protección de capa humana
- **Ironscales**: Detección de BEC combinando IA y participación humana (human-in-the-loop)
- **Darktrace Email**: IA de autoaprendizaje para detección de amenazas por correo electrónico

## Validación
- La IA detecta correos de prueba BEC sin indicadores maliciosos (ingeniería social pura)
- El análisis de estilo de escritura identifica suplantación de un ejecutivo conocido
- La línea base conductual marca una solicitud de pago inusual desde una cuenta comprometida
- El PLN clasifica correctamente la manipulación por urgencia en un escenario de prueba
- Tasa de falsos positivos inferior al 0.05% tras el entrenamiento de línea base
- La tasa de detección supera en más del 25% a los filtros tradicionales basados en reglas
