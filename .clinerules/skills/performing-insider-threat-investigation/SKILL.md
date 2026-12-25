---
name: realizacion-investigacion-amenazas-internas
description: 'Investiga incidentes de amenazas internas que involucran a empleados,
  contratistas o socios de confianza que abusan del acceso autorizado para robar datos,
  sabotear sistemas o infringir políticas de seguridad, combinando informática forense
  digital, análisis de comportamiento de usuarios y coordinación con RR. HH. y asesoría
  legal para construir un caso basado en evidencia. Úsalo cuando las alertas DLP
  marquen grandes transferencias de datos a almacenamiento personal en la nube o dispositivos
  USB, cuando UBA detecte patrones de acceso anómalos para una cuenta de usuario o
  al investigar robo de datos por empleados, abuso de privilegios o solicitudes de
  detección de amenazas internas.

  '
domain: cybersecurity
subdomain: incident-response
tags:
- amenaza-interna
- analisis-de-comportamiento-de-usuarios
- exfiltracion-de-datos
- abuso-de-privilegios
- DFIR
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1048
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---

# Realización de Investigación de Amenazas Internas

## Cuándo Usar

- Alertas de DLP (Prevención de Pérdida de Datos) por grandes transferencias de datos a almacenamiento personal en la nube o dispositivos USB
- El análisis de comportamiento de usuarios (UBA) detecta patrones de acceso anómalos para una cuenta de usuario
- RR. HH. informa de un empleado saliente sospechoso de llevarse información de propiedad exclusiva
- Se observa a un usuario privilegiado accediendo a sistemas fuera de sus funciones laborales
- Denuncia de un informante o compañero de trabajo que alega violaciones de políticas o robo de datos

**No usar** para investigaciones de atacantes externos en las que se utilizan credenciales comprometidas sin colusión interna; en su lugar, usa los procedimientos estándar de respuesta a incidentes.

## Requisitos Previos

- Aprobación del asesor legal antes de iniciar cualquier monitoreo o investigación sobre un empleado
- Colaboración con RR. HH. con procedimientos de investigación definidos y directrices de privacidad para empleados
- Plataforma DLP con inspección de contenido y aplicación de políticas (Symantec DLP, Microsoft Purview, Digital Guardian)
- Plataforma de análisis de comportamiento de usuarios (Microsoft Sentinel UEBA, Exabeam, Securonix)
- Capacidad de creación de imágenes forenses para el examen de endpoints
- Procedimientos de cadena de custodia para evidencia que pueda utilizarse en procesos legales
- Documentación clara de autoridad y alcance aprobada por legal y RR. HH.

## Flujo de Trabajo

### Paso 1: Recibir y Validar la Acusación

Documenta el informe inicial y valídalo antes de continuar:

- Registra la fuente de la acusación (alerta DLP, detección UBA, remisión de RR. HH., informe del gerente)
- Confirma con asesoría legal que la investigación está autorizada
- Define el alcance de la investigación: qué actividad se investiga, período de tiempo, sistemas involucrados
- Establece el equipo de investigación: seguridad, legal, RR. HH. (nunca investigues en solitario)
- Crea un expediente del caso restringido accesible únicamente para el equipo de investigación

```
Investigation Authorization:
━━━━━━━━━━━━━━━━━━━━━━━━━━━
Case ID:           INV-2025-042
Subject:           [Employee Name] - [Title] - [Department]
Allegation:        Unauthorized transfer of proprietary data to personal cloud storage
Reported By:       DLP system alert + manager concern
Legal Approval:    [Counsel Name] - 2025-11-15
HR Liaison:        [HR Name]
Scope:             File access and transfer activity from 2025-10-01 to present
Systems in Scope:  Workstation, email, cloud storage, VPN, DLP logs
```

### Paso 2: Recopilar Evidencia Encubiertamente

Reúne evidencia sin alertar al sujeto de la investigación:

**Evidencia Basada en Registros (no intrusiva):**
- Registros DLP: transferencias de archivos, violaciones de políticas, coincidencias de contenido
- Registros de acceso en la nube: actividad en SharePoint, OneDrive, Google Drive
- Registros de correo electrónico: mensajes a cuentas personales, archivos adjuntos grandes, reglas de reenvío
- Registros de VPN y autenticación: horarios de acceso, ubicaciones, dispositivos
- Registros de tarjetas de acceso: patrones de acceso físico
- Registros de impresión: grandes trabajos de impresión de documentos confidenciales
- Registros de conexión de dispositivos USB: tipo de dispositivo, número de serie, horas de conexión

**Monitoreo de Actividad del Usuario (requiere aprobación legal):**
- Captura de pantalla o grabación de sesión (solo si está legalmente autorizado y documentado)
- Registro de pulsaciones de teclas (dependiente de la jurisdicción, requiere aprobación legal explícita)
- Captura de tráfico de red para la estación de trabajo del sujeto

**Análisis Forense de Endpoints (si la evidencia lo justifica):**
- Crear imagen forense de la estación de trabajo del sujeto
- Analizar historial del navegador, historial de descargas y aplicaciones instaladas
- Examinar archivos eliminados y contenido de la Papelera de reciclaje
- Revisar registros de aplicaciones de sincronización en la nube (Dropbox, cliente de escritorio de Google Drive)

### Paso 3: Analizar Patrones de Comportamiento del Usuario

Construye un perfil de comportamiento comparando la actividad normal con la anómala:

```
Behavioral Analysis:
━━━━━━━━━━━━━━━━━━
Normal Baseline (6-month average):
- Login time: 08:30-09:00 weekdays
- Files accessed: 15-25 per day (marketing department files)
- Email volume: 45 sent, 80 received per day
- Data transferred: 50MB per day average
- USB usage: None

Investigation Period (last 30 days):
- Login time: 22:00-02:00 (after hours, multiple occasions)
- Files accessed: 200+ per day (finance, engineering, executive files)
- Email volume: 120 sent per day (30% to personal gmail)
- Data transferred: 2.5GB per day average
- USB usage: 3 unique devices connected (Kingston DataTraveler)
- Print jobs: 847 pages (competitor analysis, customer lists, source code)

Anomaly Score: 94/100 (Critical)
```

### Paso 4: Reconstruir la Línea de Tiempo de Actividad

Construye una línea de tiempo cronológica de las acciones del sujeto:

```
Timeline of Activity:
2025-10-15  Subject submits resignation (2-week notice)
2025-10-16  First after-hours login at 23:15, accessed engineering Git repository
2025-10-17  USB device (Kingston DT 64GB) first connected at 23:30
2025-10-18  DLP alert: 450 files copied to USB, including CAD drawings
2025-10-19  200+ emails forwarded to personal Gmail account
2025-10-20  Google Drive desktop client installed, syncing corporate SharePoint
2025-10-22  Accessed executive SharePoint site (not normally accessed)
2025-10-25  Second USB device connected, 2.1GB transferred
2025-10-28  Print job: 847 pages including customer contact database
```

### Paso 5: Evaluar el Impacto y Determinar la Respuesta

Evalúa la gravedad y coordina la respuesta con RR. HH. y asesoría legal:

**Evaluación de Impacto:**
- Qué datos fueron accedidos o exfiltrados (nivel de clasificación, impacto empresarial)
- Si los datos se compartieron externamente (competidores, público, almacenamiento personal)
- Implicaciones regulatorias (PII, PHI, datos financieros, sujetos a control de exportación)
- Implicaciones contractuales (violaciones de NDA, acuerdos de cesión de propiedad intelectual)
- Posible daño financiero para la organización

**Opciones de Respuesta (determinadas por legal y RR. HH.):**
- Confrontar al sujeto con la evidencia durante una entrevista (dirigida por RR. HH.)
- Rescindir el contrato laboral y revocar todo acceso inmediatamente
- Emprender acciones legales civiles por incumplimiento de NDA o robo de secretos comerciales
- Remitir a las fuerzas del orden para enjuiciamiento penal (robo de secretos comerciales, violación de CFAA)
- Negociar un acuerdo con devolución/destrucción de datos

### Paso 6: Preservar la Evidencia para Procesos Legales

Asegura que toda la evidencia cumpla con los estándares de admisibilidad legal:

- Mantener una cadena de custodia estricta para toda la evidencia física y digital
- Documentar en detalle todos los pasos del análisis (reproducible por otro examinador)
- Calcular el hash de todos los archivos de evidencia y mantener un registro de integridad
- Almacenar la evidencia en un repositorio seguro, con control de acceso y registro de auditoría
- Retener la evidencia según los requisitos de retención legal (*legal hold*) (no destruir durante la investigación o litigio activo)

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Amenaza Interna** | Riesgo planteado por individuos con acceso autorizado que intencional o no intencionalmente causan daño a la organización |
| **Análisis de Comportamiento de Usuarios (UBA)** | Tecnología que analiza patrones de actividad del usuario para detectar anomalías que indican posibles amenazas internas |
| **Prevención de Pérdida de Datos (DLP)** | Tecnología que monitorea, detecta y bloquea la transferencia no autorizada de datos sensibles fuera de la organización |
| **Retención Legal (*Legal Hold*)** | Directiva para preservar toda la evidencia relevante y suspender las políticas normales de destrucción de documentos durante una investigación |
| **Necesidad de Saber** | Principio de acceso a la información que restringe los detalles de la investigación de amenazas internas solo a miembros autorizados del equipo |
| **Vector de Exfiltración** | Método utilizado para sacar datos de la organización: USB, correo electrónico, almacenamiento en la nube, impresión, captura de pantalla, fotografía |

## Herramientas y Sistemas

- **Microsoft Purview (anteriormente Compliance Center)**: Gestión de riesgos internos, DLP, eDiscovery y búsqueda de contenido
- **Exabeam / Securonix**: Plataformas de análisis de comportamiento de usuarios y entidades (UEBA) para detección de anomalías
- **Digital Guardian**: Plataforma DLP y de detección de amenazas internas con agente en endpoint
- **Magnet AXIOM**: Plataforma de informática forense digital compatible con análisis de evidencia en endpoints, nube y dispositivos móviles
- **Relativity**: Plataforma de eDiscovery para revisión legal de la evidencia recopilada en casos de amenazas internas

## Escenarios Comunes

### Escenario: Ingeniero Saliente Exfiltrando Código Fuente

**Contexto**: Un ingeniero de software sénior con acceso a repositorios críticos presenta su aviso de renuncia con dos semanas de antelación. El gerente de ingeniería informa que el ingeniero ha trabajado en horarios inusuales y ha descargado grandes cantidades de código.

**Enfoque**:
1. Obtener autorización legal para investigar antes de tomar cualquier acción
2. Extraer registros de acceso a Git que muestren clonaciones y descargas de repositorios durante los últimos 60 días
3. Revisar registros DLP en busca de conexiones de dispositivos USB y transferencias de archivos grandes
4. Verificar la puerta de enlace de correo electrónico en busca de mensajes con archivos adjuntos de código enviados a cuentas personales
5. Analizar el historial del navegador en busca de cargas a almacenamiento personal en la nube
6. Crear una imagen forense de la estación de trabajo antes del último día del empleado
7. Presentar los hallazgos a legal y RR. HH. para determinar los siguientes pasos

**Errores Comunes**:
- Investigar sin autorización del asesor legal (puede violar los derechos de privacidad del empleado)
- Alertar al sujeto sobre la investigación antes de preservar la evidencia
- No preservar la estación de trabajo antes de la fecha de salida del empleado
- Asumir que todo acceso fuera de horario es malicioso sin compararlo con la línea base histórica del empleado
- No verificar dispositivos móviles personales que puedan haber accedido a servicios corporativos en la nube

## Formato de Salida

```
INSIDER THREAT INVESTIGATION REPORT
=====================================
Case ID:          INV-2025-042
Classification:   CONFIDENTIAL - Need to Know Only
Subject:          [Name Redacted] - Senior Engineer
Investigation Period: 2025-10-01 to 2025-10-28
Investigator:     [Name]
Legal Counsel:    [Name]
HR Liaison:       [Name]

ALLEGATION
Unauthorized exfiltration of proprietary source code and customer
data following resignation submission.

EVIDENCE SUMMARY
1. Git logs: 47 repositories cloned (vs. baseline of 3)
2. USB transfers: 4.6 GB across 3 unique devices over 12 sessions
3. Email: 200+ emails with attachments forwarded to personal Gmail
4. Cloud: Google Drive sync client installed, syncing corporate files
5. Print: 847 pages including customer contact database
6. Physical access: After-hours badge access on 8 of 12 workdays

BEHAVIORAL ANALYSIS
[Baseline vs. anomalous activity comparison]

IMPACT ASSESSMENT
Data Classification:  Confidential (source code, customer PII)
Estimated Volume:     7.2 GB exfiltrated
Regulatory Impact:    Potential GDPR notification (customer PII)
Business Impact:      Competitive advantage at risk

TIMELINE
[Chronological event listing]

RECOMMENDATIONS
1. [Legal/HR decision on employment action]
2. [Evidence preservation actions]
3. [Regulatory notification assessment]
4. [Access control improvements]
```
