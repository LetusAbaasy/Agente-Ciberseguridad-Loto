---
name: deteccion-de-phishing-con-codigos-qr-y-seguridad-de-correo
description: Detecta y previene ataques de phishing con códigos QR (quishing) que
  incrustan URL maliciosas dentro de imágenes de códigos QR para evadir la seguridad
  de correo basada en enlaces, mediante detección de amenazas basada en imágenes,
  decodificación OCR/QR y escaneo del lado móvil (Microsoft Defender for O365, Proofpoint
  TAP, Barracuda Multimodal AI). Úsalo al configurar reglas de puerta de enlace contra
  phishing QR o al investigar correos electrónicos sospechosos que contengan códigos
  QR.
domain: ciberseguridad
subdomain: defensa-contra-phishing
tags:
- quishing
- codigo-qr
- phishing
- seguridad-de-correo
- analisis-de-imagenes
- ocr
- seguridad-movil
atlas_techniques:
- AML.T0052
- AML.T0024
- AML.T0035
nist_ai_rmf:
- MEASURE-2.8
- MAP-5.1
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
- T1027
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
  techniques:
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: T1660
    name: Phishing
    tactic: initial-access
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1583.001
    name: 'Acquire Infrastructure: Domains'
    tactic: resource-development
    source: attack
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
---
# Detección de phishing con códigos QR mediante seguridad de correo

## Descripción general
El phishing con códigos QR (quishing) es un vector de ataque en rápido crecimiento en el que se incrustan URL maliciosas en imágenes de códigos QR dentro de correos electrónicos de phishing. Los incidentes de quishing se quintuplicaron de 46,000 a 250,000 entre agosto y noviembre de 2025, con el phishing de credenciales representando el 89.3% de los incidentes detectados. Los filtros tradicionales de seguridad de correo electrónico tienen dificultades porque los códigos QR no pueden ser leídos por humanos ni por escáneres de URL estándar y, cuando se escanean, los usuarios suelen utilizar dispositivos móviles personales que carecen de controles de seguridad corporativos. Los atacantes han evolucionado para usar códigos QR divididos (dos imágenes separadas), códigos QR anidados y códigos QR basados en texto ASCII para evadir la detección.

## Cuándo usar

- Al investigar incidentes de seguridad que requieran detectar phishing con códigos QR mediante seguridad de correo electrónico
- Al crear reglas de detección o consultas de caza de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Prerrequisitos
- Puerta de enlace de seguridad de correo electrónico con capacidades de análisis de imágenes
- Comprensión de la estructura y codificación de códigos QR
- Gestión de dispositivos móviles (MDM) o solución de defensa contra amenazas móviles
- Programa de capacitación en concienciación de seguridad
- Plataforma SIEM para correlación y alertas

## Conceptos clave

### Por qué funciona el quishing
1. **Evade escáneres de URL**: Las puertas de enlace tradicionales escanean URL basadas en texto, pero no pueden decodificar URL incrustadas en imágenes
2. **Desplaza el riesgo a dispositivos no protegidos**: El correo corporativo llega a sistemas protegidos, pero el escaneo del QR ocurre en dispositivos móviles personales
3. **Confianza del usuario**: Los códigos QR están normalizados en la vida diaria (pagos, menús, estacionamientos)
4. **Baja tasa de detección**: Solo el 36% de los incidentes de quishing son identificados con precisión por los destinatarios

### Técnicas de evasión (2025)
- **Códigos QR divididos**: Código QR dividido en dos imágenes separadas que parecen benignas individualmente (kit PhaaS Gabagool)
- **Códigos QR anidados**: Código QR dentro de otro código QR, donde el primer escaneo lleva a una página intermedia
- **Códigos QR ASCII**: QR renderizado como caracteres de texto en lugar de imágenes, evadiendo el análisis de imágenes (12% de los ataques en enero de 2026)
- **Códigos QR estilizados/artísticos**: Códigos QR con diseño personalizado y logotipos que evaden la coincidencia de patrones
- **QR en adjunto PDF**: Código QR incrustado en un archivo PDF adjunto en lugar del cuerpo del correo electrónico

### Desafíos de detección
- La detección basada en patrones enfrenta una compensación: un ajuste agresivo causa falsos positivos y uno cauteloso causa omisiones
- Puntuación promedio de similitud de 0.209 entre correos electrónicos de quishing y QR legítimos
- Los códigos QR en archivos de imagen adjuntos requieren OCR y procesamiento profundo de imágenes

## Flujo de trabajo

### Paso 1: Habilitar la detección de amenazas basada en imágenes
- Configurar la puerta de enlace de correo electrónico para escanear imágenes incrustadas en busca de códigos QR
- Habilitar el procesamiento OCR en archivos de imagen adjuntos (PNG, JPG, GIF, BMP)
- Desplegar IA multimodal que combine procesamiento de imágenes, OCR y análisis NLP
- Configurar el escaneo de PDF para detectar códigos QR dentro de archivos adjuntos
- Configurar la detección para renderizado de códigos QR basados en texto/ASCII

### Paso 2: Configurar el análisis de URL de códigos QR
- Extraer las URL de los códigos QR detectados y enviarlas a servicios de reputación de URL
- Aplicar las mismas políticas de escaneo de URL a las URL extraídas de QR que a las URL basadas en texto
- Habilitar el análisis en sandbox en tiempo real para páginas de destino decodificadas de QR
- Configurar la protección al momento del clic (time-of-click) para URL extraídas de QR cuando sea posible
- Bloquear dominios de phishing conocidos extraídos de códigos QR

### Paso 3: Desplegar protección del lado móvil
- Implementar defensa contra amenazas móviles (MTD) con capacidad de escaneo de códigos QR
- Desplegar Palo Alto ALFA o una solución equivalente de escaneo QR seguro por diseño
- Configurar políticas MDM para advertir a los usuarios antes de abrir URL escaneadas
- Habilitar VPN corporativa/navegador seguro para destinos escaneados mediante QR
- Bloquear dominios conocidos de recolección de credenciales a nivel de proxy móvil

### Paso 4: Crear reglas de detección
- Alertar sobre correos electrónicos que contengan únicamente una imagen y texto mínimo (patrón común de quishing)
- Marcar correos con imágenes de códigos QR de remitentes externos por primera vez
- Detectar lenguaje de urgencia combinado con la presencia de códigos QR
- Alertar sobre correos que suplanten al equipo de TI/seguridad solicitando escanear un QR para configurar MFA
- Monitorear temas comunes de quishing: restablecimiento de MFA, firma de documentos, notificación de correo de voz

### Paso 5: Capacitar a los usuarios en el reconocimiento de quishing
- Actualizar el programa de concienciación de seguridad para incluir escenarios de phishing con códigos QR
- Realizar campañas de simulación de quishing utilizando códigos QR controlados
- Enseñar a los usuarios a verificar las URL de destino del QR antes de ingresar credenciales
- Establecer un proceso de reporte para correos sospechosos con códigos QR
- Distribuir guías sobre prácticas seguras de escaneo QR

## Herramientas y recursos
- **Barracuda Multimodal AI**: OCR + procesamiento profundo de imágenes para detección de QR
- **Palo Alto ALFA**: Evaluación de escaneo de códigos QR seguro por diseño
- **Microsoft Defender for O365**: Detección de códigos QR en imágenes de correo electrónico
- **Proofpoint TAP**: Análisis de amenazas basado en imágenes con decodificación QR
- **Lookout/Zimperium**: Defensa contra amenazas móviles con escaneo QR

## Validación
- Correos de phishing con códigos QR detectados en pruebas controladas
- Técnicas de evasión de código QR dividido y QR ASCII detectadas
- URL extraídas de QR enviadas a análisis en sandbox
- Dispositivos móviles alertan sobre destinos QR maliciosos
- Tasa de reporte de usuarios para simulaciones de quishing superior al 50%
- Tasa de falsos positivos para detección de QR inferior al 1%