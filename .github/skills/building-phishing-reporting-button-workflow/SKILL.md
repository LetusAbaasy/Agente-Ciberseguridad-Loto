---`r`n---
name: building-phishing-reporting-button-workflow
description: Implementar un botón de reporte de phishing (botón integrado de Microsoft 365 o
  soluciones de terceros como KnowBe4/Cofense) en clientes de correo, con un flujo
  automatizado de clasificación basado en SOAR que clasifique los mensajes
  reportados, extraiga IOCs, ejecute acciones de remediación y proporcione
  retroalimentación a quienes reportan. Usar al desplegar la recepción de reportes
  de phishing de usuarios o automatizar la clasificación del buzón correspondiente.
domain: cybersecurity
subdomain: phishing-defense
tags:
- phishing-reporting
- email-security
- incident-response
- security-awareness
- outlook
- microsoft-365
- soar
mitre_attack:
- T1566.001
- T1566.002
- T1598.003
- T1204.001
- T1534
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  - stealth
  techniques:
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: T1672
    name: Email Spoofing
    tactic: stealth
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
nist_csf:
- PR.AT-01
- DE.CM-09
- RS.CO-02
- DE.AE-02
---`r`n# Construcción del flujo de trabajo del botón de reporte de phishing

## Descripción general
Un botón de reporte de phishing empodera a los usuarios para marcar correos electrónicos sospechosos directamente desde su cliente de correo, creando un crítico bucle de retroalimentación entre los usuarios finales y el centro de operaciones de seguridad. El botón integrado de Microsoft es ahora la opción recomendada, reemplazando a las extensiones descontinuadas Informar Message y Informar Phishing. Cuando se combina con un triaje automatizado mediante plataformas SOAR, los correos reportados pueden clasificarse, extraerse IOCs y ejecutarse acciones de remediación en minutos. Las organizaciones con programas efectivos de reporte de phishing observan tasas de reporte superiores al 70% en simulaciones de phishing.

## Cuándo usarlo

- Al desplegar o configurar las capacidades del flujo de trabajo del botón de reporte de phishing en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos
- Microsoft 365 o Google Workspace con acceso administrativo
- Plataforma SOAR o capacidad de automatización (Microsoft Sentinel, Splunk SOAR, Cortex XSOAR)
- Buzón dedicado para recepción de reportes de phishing
- Gateway de seguridad de correo con capacidad de retractación de mensajes
- Plataforma de capacitación en seguridad para el bucle de retroalimentación

## Flujo de trabajo

### Paso 1: Desplegar Botón de Reporte de Phishing
- Habilitar el botón integrado de Microsoft a través del Centro de Seguridad y Cumplimiento
- Configurar las opciones de reporte de usuarios: enrutar al buzón de reportes y Microsoft
- Para terceros: desplegar el botón de alerta de phishing de KnowBe4 o el reporter de Cofense
- Verificar que el botón aparezca en clientes de Outlook (desktop, web y móvil)
- Configurar opciones de reporte: Informar Phishing, Informar Spam, Informar No Spam

### Paso 2: Crear Pipeline de Triage Automatizado
- Configurar el buzón de reportes para ser monitoreado por la plataforma SOAR
- Extraer automáticamente IOCs desde los correos reportados: URLs, adjuntos, información del remitente, encabezados
- Enviar URLs a VirusTotal y URLScan.io para verificación de reputación
- Enviar adjuntos a un sandbox para análisis dinámico
- Verificar el remitente contra feeds conocidos de inteligencia de amenazas
- Clasificar automáticamente: phishing confirmado, spam, simulación, legítimo

### Paso 3: Implementar Acciones de Respuesta
- Phishing confirmado: retractar automáticamente desde todos los buzones, bloquear el dominio del remitente
- Spam confirmado: mover a la carpeta de spam para todos los destinatarios
- Correo electrónico de simulación: marcar como correctamente reportado y otorgar crédito al usuario
- Correo legítimo: devolver al buzón original, notificar al reportador
- Generar informe de IOCs para el equipo de inteligencia de amenazas

### Paso 4: Crear Bucle de Retroalimentación
- Enviar automáticamente una respuesta de agradecimiento al reportador en menos de 5 minutos
- Incluir el resultado de clasificación cuando el análisis termine
- Seguir métricas de precisión y engagement del reportador
- Reconocer a los mejores reportadores en la newsletter mensual de seguridad
- Integrar métricas de reportes en el programa de capacitación en seguridad

### Paso 5: Medir y Optimizar
- Seguir el tiempo promedio de triaje (objetivo: menos de 10 minutos automatizado)
- Supervisar tendencias del volumen de reportes y tasas de falsos positivos
- Medir la tasa de reporte de usuarios en simulaciones de phishing
- Informar sobre amenazas confirmadas capturadas por los reportes de usuario vs. el gateway
- Optimizar reglas de automatización según la precisión de clasificación

## Herramientas y Recursos
- **Botón de Reporte de Microsoft**: Reporte integrado de phishing en Outlook
- **Cofense Reporter + Triage**: Reporte empresarial de phishing con análisis automatizado
- **KnowBe4 Phish Alert Button**: Reporte integrado con plataforma de simulación
- **Microsoft Sentinel**: Automatización SOAR para el flujo de trabajo de triaje
- **Proofpoint CLEAR**: Análisis y respuesta cerrada en correo electrónico

## Validación
- Botón de reporte visible y funcional en todas las plataformas de Outlook
- Correos reportados llegan al buzón dedicado en menos de 60 segundos
- El triaje automatizado clasifica correctamente un correo de phishing de prueba
- La retractación automática elimina el phishing confirmado desde todos los buzones
- El reportador recibe una notificación de retroalimentación con la clasificación
- Panel de métricas muestra tendencias del volumen y precisión de los reportes