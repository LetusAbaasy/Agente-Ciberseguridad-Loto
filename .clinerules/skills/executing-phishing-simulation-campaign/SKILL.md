---
name: ejecucion-de-campana-de-simulacion-de-phishing
description: 'Ejecuta campañas autorizadas de simulación de phishing para evaluar la susceptibilidad de una organización a ataques de ingeniería social basados en correo electrónico. El evaluador diseña escenarios realistas de phishing, construye infraestructura de recolección de credenciales, envía correos dirigidos y rastrea tasas de apertura, clics y envío de credenciales para medir la concientización en seguridad humana. Se activa para solicitudes que involucren simulación de phishing, evaluación de ingeniería social, pruebas de seguridad de correo electrónico o medición de concientización en seguridad.

  '
domain: ciberseguridad
subdomain: pruebas-de-penetracion
tags:
- simulacion-de-phishing
- ingenieria-social
- GoPhish
- seguridad-de-correo
- concientizacion-de-seguridad
nist_csf:
- ID.RA-01
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1003
mitre_f3:
  tactics:
  - reconnaissance
  - resource-development
  - initial-access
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
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1583.001
    name: 'Acquire Infrastructure: Domains'
    tactic: resource-development
    source: attack
  - id: T1557
    name: Adversary-in-the-Middle
    tactic: initial-access
    source: attack
  - id: F1004
    name: Access with Stolen Session Cookie
    tactic: initial-access
    source: f3
---
# Ejecución de Campaña de Simulación de Phishing

## Cuándo Usar

- Al medir la susceptibilidad de los empleados a ataques de phishing como parte de un programa de concientización en seguridad
- Al probar la efectividad de los controles de seguridad de correo electrónico (puerta de enlace segura de correo, DMARC, SPF, DKIM)
- Al ejecutar el componente de ingeniería social de un ejercicio de red team para obtener acceso inicial
- Al establecer una línea base de susceptibilidad al phishing antes de desplegar capacitación de concientización en seguridad
- Al validar que los procedimientos de respuesta a incidentes funcionen cuando los empleados reportan correos sospechosos

**No usar** sin autorización explícita por escrito de la dirección de la organización, para robo real de credenciales más allá del alcance autorizado, para atacar a individuos personalmente en lugar de profesionalmente, ni para enviar correos de phishing que puedan causar daño psicológico o responsabilidad legal.

## Requisitos Previos

- Autorización por escrito de la dirección ejecutiva especificando el alcance de la campaña, grupos objetivo y procedimientos de escalada
- Coordinación con el equipo de TI/seguridad para incluir en lista blanca la infraestructura de envío (o probar si evade controles, según el alcance)
- GoPhish o plataforma equivalente de phishing configurada con un dominio de envío, relay SMTP e infraestructura de página de destino
- Dominio de phishing registrado y configurado con registros SPF, DKIM y DMARC para maximizar la entregabilidad
- Lista de correos de empleados obtenida de RR. HH., organizada por departamento para campañas dirigidas
- Equipo de respuesta a incidentes informado sobre el cronograma de la campaña y procedimientos de escalada

## Flujo de Trabajo

### Paso 1: Planificación de la Campaña y Desarrollo de Pretextos

Diseña escenarios realistas de phishing basados en amenazas relevantes para la organización objetivo:

- **Selección de pretextos**: Elige escenarios que reflejen ataques reales:
  - Soporte de TI: Aviso de vencimiento de contraseña que requiere acción inmediata
  - Departamento de RR. HH.: Inscripción en beneficios, aceptación de políticas, documento fiscal W-2
  - Suplantación de ejecutivos: Solicitud urgente del CEO/CFO para revisar un documento
  - Proveedor: Factura pendiente de revisión, notificación de entrega
  - Servicios en la nube: Documento compartido de Microsoft 365, acceso a Google Drive, invitación a reunión de Zoom
- **Segmentación de objetivos**: Divide a los empleados en grupos por departamento, rol o nivel de acceso. Los objetivos de alto valor (finanzas, administradores de TI, ejecutivos) pueden recibir pretextos más sofisticados.
- **Temporalización**: Programa los envíos durante el horario laboral, preferiblemente de martes a jueves cuando la interacción con el correo es mayor. Evita días festivos, períodos de despidos masivos u otros momentos sensibles.
- **Métricas de éxito**: Define qué constituye el éxito de la campaña: tasa de apertura de correos, tasa de clics en enlaces, tasa de envío de credenciales, tasa de reporte (empleados que reportan el phishing a TI)

### Paso 2: Configuración de Infraestructura

Configura la infraestructura de phishing:

- **Registro de dominio**: Registra un dominio similar al dominio de la organización objetivo (typosquatting, homógrafos o adyacente a la marca). Ejemplos: `target-corp.com`, `targetcorp-portal.com`, `targetsupport.net`
- **Certificado SSL**: Obtén un certificado TLS para el dominio de phishing (Let's Encrypt) para mostrar el ícono del candado
- **Configuración de GoPhish**:
  - Configura el servidor GoPhish en un VPS con el dominio de phishing
  - Configura el perfil de envío SMTP con el servidor de correo del dominio de phishing
  - Crea la plantilla de correo electrónico con píxel de seguimiento y enlace a la página de destino
  - Construye la página de destino de recolección de credenciales que imite el portal de inicio de sesión del objetivo
  - Importa la lista de correos objetivo y crea grupos de usuarios
- **Autenticación de correo**: Configura registros SPF, DKIM y DMARC para el dominio de phishing para superar las verificaciones de autenticación de correo y mejorar las tasas de entrega
- **Prueba de entrega**: Envía correos de prueba a una bandeja de entrada controlada para verificar la renderización, el seguimiento de enlaces y el funcionamiento de la página de destino

### Paso 3: Ejecución de la Campaña

Lanza la campaña de phishing:

- Envía correos en lotes para evitar activar límites de tasa o filtros de spam (p. ej., 50 correos por hora)
- Monitorea el panel de GoPhish en tiempo real para fallos de entrega, rebotes e interacciones tempranas
- Registra las métricas a medida que llegan: correos enviados, correos abiertos (píxel de seguimiento activado), enlaces clicados, credenciales enviadas
- Si el equipo de seguridad de TI o SOC detecta la campaña (si es parte de la prueba), documenta el tiempo de detección y las acciones de respuesta
- Mantén un procedimiento de parada de emergencia: si un empleado se ve afectado emocionalmente o la campaña genera consecuencias no deseadas, pausa de inmediato
- Ejecuta la campaña durante 48-72 horas antes de cerrar la página de destino, ya que la mayoría de las interacciones ocurren dentro de las primeras 24 horas

### Paso 4: Captura de Credenciales y Demostración de Acceso

Procesa las credenciales capturadas para demostrar el impacto (si está autorizado):

- Revisa todas las credenciales capturadas en GoPhish. No pruebes credenciales contra sistemas reales a menos que esté explícitamente autorizado.
- Si está autorizado para explotación completa: prueba las credenciales capturadas contra el portal de inicio de sesión real de la organización (VPN, OWA, SSO)
- Documenta cualquier cuenta comprometida exitosamente, a qué datos podría acceder y si tenía MFA habilitado
- Si MFA bloquea el acceso, documenta que MFA previno el compromiso y recomienda mantener su cumplimiento
- Identifica patrones en el envío de credenciales: qué departamentos, roles o ubicaciones son más susceptibles

### Paso 5: Análisis e Informes

Analiza los resultados de la campaña y elabora el informe de evaluación:

- **Análisis de métricas**:
  - Tasa de entrega de correos: porcentaje de correos que llegaron a las bandejas de entrada
  - Tasa de apertura: porcentaje de destinatarios que abrieron el correo
  - Tasa de clics: porcentaje que hizo clic en el enlace de phishing
  - Tasa de envío: porcentaje que envió credenciales
  - Tasa de reporte: porcentaje que reportó el correo a seguridad de TI
- **Comparación por departamentos**: Compara tasas de susceptibilidad entre departamentos para identificar grupos que necesitan capacitación específica
- **Efectividad de la seguridad de correo**: Documenta si los correos de phishing evadieron la puerta de enlace segura, si DMARC/SPF impidieron la entrega y si las herramientas de escaneo de enlaces detectaron la URL de phishing
- **Recomendaciones**: Proporciona recomendaciones accionables que incluyan temas de capacitación en concientización de seguridad, mejoras de controles técnicos y cambios de políticas

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Pretexto** | El escenario fabricado y contexto social utilizados para persuadir al objetivo de realizar una acción deseada, como hacer clic en un enlace o ingresar credenciales |
| **Recolección de Credenciales** | Recopilación de nombres de usuario y contraseñas mediante páginas de inicio de sesión falsas que imitan servicios legítimos |
| **GoPhish** | Plataforma de simulación de phishing de código abierto que gestiona plantillas de correo, páginas de destino, grupos objetivo y seguimiento de campañas |
| **Spear Phishing** | Phishing dirigido a individuos específicos usando información personalizada obtenida mediante reconocimiento |
| **Typosquatting** | Registrar dominios visualmente similares a dominios legítimos mediante sustitución, adición u omisión de caracteres |
| **Concientización en Seguridad** | Programas de capacitación diseñados para educar a los empleados sobre amenazas de ingeniería social y procedimientos adecuados de reporte |
| **DMARC** | Domain-based Message Authentication, Reporting, and Conformance; protocolo de autenticación de correo que previene el uso no autorizado de un dominio para enviar correo |

## Herramientas y Sistemas

- **GoPhish**: Framework de simulación de phishing de código abierto que ofrece gestión de campañas, plantillas de correo, páginas de destino y analíticas detalladas
- **Evilginx2**: Framework avanzado de phishing capaz de capturar tokens de sesión y evadir autenticación multifactor mediante técnica de proxy inverso
- **King Phisher**: Toolkit de campañas de phishing con funciones avanzadas incluyendo pruebas de autenticación de dos factores y seguimiento de geolocalización
- **SET (Social Engineering Toolkit)**: Framework para ataques de ingeniería social que incluye phishing, recolección de credenciales y entrega de payloads

## Escenarios Comunes

### Escenario: Simulación de Phishing Empresarial para Línea Base de Concientización en Seguridad

**Contexto**: Una empresa de 2.000 empleados nunca ha realizado una simulación de phishing. El CISO desea establecer una tasa base de susceptibilidad antes de desplegar un nuevo programa de capacitación. La campaña debe probar a todos los empleados usando un pretexto realista pero no excesivamente sofisticado.

**Enfoque**:
1. Desarrollar un pretexto de vencimiento de contraseña de Microsoft 365: "Tu contraseña vence en 24 horas. Haz clic aquí para actualizarla."
2. Registrar `m365-targetcorp.com`, configurar GoPhish y construir una página de destino clonando el portal de inicio de sesión de Microsoft 365
3. Importar los 2.000 correos de empleados y programar envíos en lotes de 100 durante 20 horas
4. Resultados de la campaña tras 72 horas: 1.847 entregados (92,4%), 1.243 abiertos (67,3%), 487 hicieron clic (26,4%), 312 enviaron credenciales (16,9%), 23 reportaron a TI (1,2%)
5. El análisis revela que Finanzas (28% de envío) y Marketing (24% de envío) tienen la mayor susceptibilidad; el departamento de TI tiene la más baja (4%)
6. Recomendar capacitación específica para departamentos de alta susceptibilidad, despliegue de botón de reporte de phishing y cadencia trimestral de simulaciones

**Errores Comunes**:
- Usar pretextos demasiado agresivos o amenazantes que causen ansiedad en los empleados o problemas legales
- No coordinar con RR. HH. y el área legal antes de lanzar la campaña, arriesgando problemas de relaciones laborales
- Enviar todos los correos simultáneamente, saturando el servidor de correo o activando detección de envío masivo
- Enfocarse únicamente en tasas de clics y envío mientras se ignora la tasa críticamente baja de reporte (1,2%)

## Formato de Salida

```
## Phishing Simulation Campaign Report

**Campaign Name**: Q4 2025 Baseline Phishing Assessment
**Pretext**: Microsoft 365 Password Expiration Notice
**Campaign Duration**: November 15-18, 2025
**Target Population**: 2,000 employees (all departments)

### Campaign Metrics
| Metric | Count | Rate |
|--------|-------|------|
| Emails Sent | 2,000 | 100% |
| Emails Delivered | 1,847 | 92.4% |
| Emails Opened | 1,243 | 67.3% |
| Links Clicked | 487 | 26.4% |
| Credentials Submitted | 312 | 16.9% |
| Reported to IT | 23 | 1.2% |

### Department Breakdown
| Department | Employees | Clicked | Submitted | Reported |
|------------|-----------|---------|-----------|----------|
| Finance    | 120       | 38.3%   | 28.3%     | 0.8%     |
| Marketing  | 85        | 35.3%   | 24.7%     | 1.2%     |
| Engineering| 300       | 15.0%   | 8.3%      | 3.7%     |
| IT         | 45        | 8.9%    | 4.4%      | 11.1%    |

### Key Findings
1. Baseline credential submission rate of 16.9% exceeds industry average (12%)
2. Report rate of 1.2% indicates employees are not trained to report suspicious emails
3. Finance department is the highest-risk group with 28.3% credential submission rate
4. Email security gateway did not flag the phishing domain despite being registered 48 hours prior

### Recommendations
1. Deploy mandatory security awareness training with emphasis on phishing identification
2. Install a phishing report button in email clients and train all employees on its use
3. Implement DMARC enforcement (p=reject) and enhanced email filtering rules
4. Conduct targeted training for Finance and Marketing departments
5. Schedule quarterly phishing simulations to track improvement
```
