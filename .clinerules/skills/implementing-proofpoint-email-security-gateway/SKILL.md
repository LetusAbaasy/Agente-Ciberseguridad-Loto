---
name: implementando-pasarela-de-seguridad-de-correo-proofpoint
description: Despliega y configura Proofpoint Email Protection como una pasarela segura de correo
  para detectar y bloquear phishing, malware, BEC y spam antes de que los mensajes lleguen a las
  bandejas de entrada de los usuarios.
domain: cybersecurity
subdomain: phishing-defense
tags:
- email-security
- proofpoint
- secure-email-gateway
- phishing
- anti-spam
- anti-malware
- bec
- email-filtering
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
  - initial-access
  - stealth
  - positioning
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
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
  - id: F1029
    name: Gather Customer Information
    tactic: reconnaissance
    source: f3
  - id: F1005.006
    name: 'Account Manipulation: Change of Payment Details'
    tactic: positioning
    source: f3
---
# Implementación de pasarela de seguridad de correo Proofpoint

## Descripción general
Proofpoint Email Protection es una pasarela segura de correo electrónico (SEG) nativa en la nube que actúa como un punto de control de seguridad por donde todo el tráfico de correo entrante y saliente pasa antes de llegar a las bandejas de entrada de los usuarios. Combina detección basada en firmas para malware conocido, algoritmos de aprendizaje automático para amenazas emergentes, fuentes de inteligencia de amenazas en tiempo real, reescritura de URL con sandboxing al momento del clic y análisis conductual para detectar BEC. Proofpoint procesa más de 2,800 millones de correos diarios y bloquea más de 1 millón de intentos de extorsión al día.


## Cuándo utilizarlo

- Al implementar o configurar capacidades de la pasarela de seguridad de correo Proofpoint en tu entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos
- Licencia de Proofpoint Email Protection (PPS local o Proofpoint on Demand en la nube)
- Acceso administrativo a la gestión DNS para cambios en registros MX
- Entorno de correo Microsoft 365 o Google Workspace
- Comprensión de la arquitectura de flujo de correo y SPF/DKIM/DMARC
- Reglas de firewall de red que permitan los rangos de IP de Proofpoint

## Conceptos clave

### Modelos de despliegue
1. **Pasarela basada en MX (SEG tradicional)**: Todo el correo pasa por Proofpoint mediante cambios en registros MX; intercepta amenazas antes de la entrega
2. **Integración basada en API**: Se conecta directamente a Microsoft 365 o Google Workspace mediante API; no requiere cambios de MX y puede estar operativa en 48 horas
3. **Despliegue híbrido**: Combina pasarela y API para protección en capas

### Tecnologías principales de detección
- **Impostor Classifier**: Modelo de ML que detecta BEC y suplantación sin URL ni archivos adjuntos maliciosos
- **URL Defense**: Reescribe las URL y realiza sandboxing en tiempo real al momento del clic
- **Attachment Defense**: Ejecuta archivos adjuntos sospechosos en entornos virtuales (sandbox)
- **Nexus Threat Graph**: Motor de correlación de inteligencia de amenazas entre clientes
- **Supplier Threat Detection**: Identifica cuentas de correo de proveedores comprometidas

### Capas de protección
| Capa | Tecnología | Tipo de amenaza |
|---|---|---|
| Conexión | Reputación de IP, limitación de velocidad | Botnets de spam |
| Autenticación | Aplicación de SPF, DKIM y DMARC | Suplantación (spoofing) |
| Contenido | Clasificadores ML, análisis NLP | BEC y phishing |
| URL | Reescritura + sandbox al momento del clic | Robo de credenciales |
| Adjuntos | Sandboxing estático y dinámico | Malware y ransomware |
| Post-entrega | TRAP (retracción automática) | Amenazas activadas tras la entrega |

## Flujo de trabajo

### Paso 1: Planificar la arquitectura del flujo de correo
- Documenta los registros MX actuales y la ruta del flujo de correo
- Identifica todas las fuentes legítimas de envío (plataformas de marketing, CRM, sistemas de tickets)
- Mapea conectores de entrada y reglas de transporte en Microsoft 365 o Google Workspace
- Planifica la lista de IP permitidas para las IP de salida de Proofpoint en la infraestructura receptora
- Configura el registro SPF para incluir Proofpoint: `v=spf1 include:spf.protection.outlook.com include:spf-a.proofpoint.com -all`

### Paso 2: Configurar políticas de Proofpoint
- Crea unidades organizativas acordes a la estructura empresarial
- Define políticas de correo entrante: anti-spam, antivirus y detección de impostores
- Configura la cuarentena Smart Search con notificaciones de resumen para el usuario final
- Configura Proofpoint Encryption para mensajes salientes sensibles
- Habilita Targeted Attack Protection (TAP) para sandboxing de URL y archivos adjuntos

### Paso 3: Desplegar autenticación de correo electrónico
- Configura la firma DKIM a través de Proofpoint para mensajes salientes
- Establece la política DMARC inicialmente en modo monitoreo: `v=DMARC1; p=none; rua=mailto:dmarc@company.com`
- Habilita la aplicación de DMARC entrante para rechazar mensajes suplantados
- Configura reglas anti-suplantación para proteger contra la suplantación de ejecutivos

### Paso 4: Habilitar protección avanzada contra amenazas
- Activa URL Defense con reescritura habilitada para todos los mensajes entrantes
- Configura políticas de sandbox de Attachment Defense (modo de adjunto seguro)
- Habilita Threat Response Auto-Pull (TRAP) para remediación posterior a la entrega
- Configura alertas en el panel TAP para campañas de ataques dirigidos
- Configura el monitoreo de riesgo de proveedores (Supplier Risk) para compromiso de correo de terceros

### Paso 5: Migrar registros MX
- Reduce el TTL del registro MX a 300 segundos 48 horas antes del cambio
- Actualiza los registros MX para apuntar a Proofpoint: `company-com.mail.protection.proofpoint.com`
- Configura restricciones de conectores en Microsoft 365 para aceptar correo únicamente desde IP de Proofpoint
- Supervisa el flujo de correo mediante Proofpoint Message Trace durante 48-72 horas
- Verifica que ningún correo legítimo sea bloqueado ni retrasado

### Paso 6: Ajustar y optimizar
- Revisa la cuarentena y las tasas de falsos positivos/negativos semanalmente durante el primer mes
- Ajusta los umbrales de spam según la tolerancia organizacional
- Agrega remitentes aprobados y listas seguras para correo masivo legítimo
- Configura reglas de prevención de pérdida de datos (DLP) para contenido sensible saliente
- Habilita banners de advertencia en correos para identificar remitentes externos

## Herramientas y recursos
- **Proofpoint TAP Dashboard**: Visibilidad de amenazas en tiempo real y seguimiento de campañas
- **Proofpoint TRAP**: Retracción automatizada de correos tras la entrega
- **Proofpoint SER (Spam/End-user Release)**: Gestión de cuarentena de autoservicio
- **Proofpoint Closed-Loop Email Analysis (CLEAR)**: Integración de botón de reporte de phishing
- **MX Toolbox**: Verificación de registros DNS y pruebas de flujo de correo

## Validación
- Todo el correo entrante pasa por Proofpoint (verificar registros MX y encabezados de mensajes)
- El panel TAP muestra detecciones de amenazas y campañas bloqueadas
- URL Defense reescribe enlaces en mensajes de prueba y los analiza en sandbox al hacer clic
- Attachment Defense detona muestras de prueba de malware en sandbox
- TRAP retira correctamente un mensaje de phishing de prueba de las bandejas tras su entrega
- Tasa de falsos positivos inferior al 0.1 % tras el periodo inicial de ajuste
- La autenticación DMARC/SPF/DKIM se aprueba para todo el correo saliente legítimo