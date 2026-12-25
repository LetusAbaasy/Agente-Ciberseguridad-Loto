---
name: conducting-social-engineering-pretext-call
description: Planificar y ejecutar llamadas de vishing (phishing por voz) autorizadas con pretexto para evaluar la susceptibilidad de los empleados ante ingeniería social y verificar el efecto de controles de conciencia de seguridad.
domain: cybersecurity
subdomain: red-teaming
tags:
- social-engineering
- vishing
- pretext-call
- security-awareness
- red-team
- phishing
- human-risk
atlas_techniques:
- AML.T0088
- AML.T0052
nist_ai_rmf:
- GOVERN-6.2
- MAP-5.2
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1598.004
- T1566.004
- T1589
- T1591
- T1598
mitre_f3:
  tactics:
  - reconnaissance
  - initial-access
  - stealth
  techniques:
  - id: T1598
    name: Phishing for Information
    tactic: reconnaissance
    source: attack
  - id: F1034
    name: Interactive Voice Response Mapping
    tactic: reconnaissance
    source: f3
  - id: F1029
    name: Gather Customer Information
    tactic: reconnaissance
    source: f3
  - id: F1032
    name: Impersonate Official
    tactic: initial-access
    source: f3
  - id: F1040
    name: Phone Number Spoofing
    tactic: stealth
    source: f3
  - id: F1040.002
    name: 'Phone Number Spoofing: Official Phone Number Spoofing'
    tactic: stealth
    source: f3
---

# Realizar Llamadas de Ingeniería Social con Pretexto

## Visión General

Una llamada de pretexto (vishing) es una técnica de ingeniería social en la que un atacante se disfraza de una figura autorizada para manipular a las víctimas y hacerlas revelar información sensible, realizar acciones o otorgar acceso. En operaciones de equipo rojo, estas llamadas evalúan el elemento humano de los controles de seguridad, midiendo el cumplimiento de procedimientos de verificación por parte del personal y la efectividad del entrenamiento en conciencia de seguridad. MITRE ATT&CK mapea esta técnica a T1566.004 (Phishing for Information: Voice) y T1598 (Phishing for Information).

## Cuándo Usar

- Cuando se realizan evaluaciones de seguridad que incluyen llamadas de ingeniería social con pretexto
- Cuando se siguen procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Cuando se realizan pruebas o auditorías de seguridad programadas
- Cuando se validan controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Autorización escrita que especifique el alcance y límites de la ingeniería social
- Lista de empleados autorizados como objetivos (generalmente proporcionada por el cliente)
- Investigación OSINT sobre los objetivos y organización
- Capacidad para falsificar identidad telefónica (autorizada para pruebas)
- Equipos de grabación de llamadas (con consentimiento legal requerido)
- Escenarios de pretexto aprobados por el cliente

## Mapeo MITRE ATT&CK

| ID Técnica | Nombre | Táctica |
|---|---|---|
| T1566.004 | Phishing: Voice | Initial Access |
| T1598 | Phishing for Information | Reconnaissance |
| T1598.003 | Phishing for Information: Spearphishing Voice | Reconnaissance |
| T1589 | Gather Victim Identity Information | Reconnaissance |
| T1591 | Gather Victim Org Information | Reconnaissance |

## Fase 1: Investigación OSINT y Análisis de Objetivos

```bash
# LinkedIn employee enumeration
theHarvester -d targetcorp.com -b linkedin -l 200

# Company org chart and employee roles
# Review LinkedIn, corporate website "About Us" / "Team" pages

# Technology stack identification
# Check job postings for technology references (VPN vendor, email, helpdesk tool)

# Phone system identification
# Call main line, note IVR options, department names, extension patterns
```

Información clave a recopilar:
- Número de teléfono del servicio de ayuda interna y procedimientos
- Nombres y personal del departamento IT
- Proveedor de VPN/remote access (Cisco AnyConnect, Fortinet, Pulse Secure)
- Formato de correo corporativo (first.last, flast, etc.)
- Eventos recientes (fusiones, mudanzas de oficinas, actualizaciones de sistemas)
- Nombres, títulos y departamentos de empleados

## Fase 2: Desarrollo del Pretexto

### Escenarios Comunes de Pretexto

**Impersonación de Servicio IT (Más Eficaz):**
> "Hola, soy [nombre] del Departamento de Servicios IT. Estamos migrando a todos al nuevo cliente VPN esta semana y veo que tu cuenta aún no ha sido actualizada. Necesito verificar tus credenciales actuales para asegurar una migración sin problemas. ¿Puedes confirmar tu nombre de usuario y contraseña actual?"

**Proveedor/Contratista:**
> "Hola, soy [nombre] de [proveedor conocido]. Estamos realizando una implementación urgente de parche para [producto] y necesito acceso remoto a tu sistema. ¿Podrías ayudarme a conectarme mediante TeamViewer?"

**Asistente Ejecutivo (Autoridad):**
> "Este es [nombre] llamando en nombre del [nombre del CFO]. Él/ella necesita un trasferencia urgente de dinero para una transacción que se cierra hoy. Te enviaré los detalles por correo, pero necesitamos completar esto dentro de la próxima hora."

**Edificio/Administración:**
> "Hola, soy [nombre] de administración de edificios. Estamos actualizando el sistema de acceso con badges este fin de semana. Necesito confirmar tu ID de empleado y número actual de badge para que no se interrumpa tu acceso."

### Checklist de Pretexto

- [ ] ¿El pretexto es creíble para esta organización?
- [ ] ¿Crea urgencia adecuada sin ser amenazante?
- [ ] ¿Coincide con hallazgos OSINT (departamentos reales, sistemas reales)?
- [ ] ¿Tiene una razón plausible para solicitar información?
- [ ] ¿Existe un plan de respaldo si el objetivo se resiste?
- [ ] ¿El cliente ha aprobado este pretexto específico?

## Fase 3: Ejecución de la Llamada

### Estructura de la Llamada

1. **Introducción** (10 segundos): Indicar nombre, departamento y motivo de llamada
2. **Construcción de confianza** (30 segundos): Referencia a algo real (evento reciente, contexto compartido)
3. **Establecimiento de autoridad** (20 segundos): Mencionar nombre del jefe, número de ticket, urgencia
4. **Solicitud de información** (30 segundos): Pedir la información al objetivo de forma natural
5. **Manejo de objeciones**: Si se cuestiona, responder con calma usando respuestas preparadas
6. **Cierre** (10 segundos): Agradecer y salir sin dejar sospechas

### Manejo de Objeciones

| Objetión | Respuesta |
|---|---|
| "¿Puedo llamarte más tarde?" | "Claro, llama al número principal del servicio de ayuda y pide a [nombre]. Pero esto debe hacerse antes del cierre del día." |
| "Necesito verificarlo" | "Absolutamente, aprecio tu diligencia. Puedes consultar con [nombre del jefe]." |
| "Me dijeron que nunca debía dar contraseñas" | "Tienes razón, y normalmente no lo haríamos. Este es un caso especial porque [razón]. Puedo hacer que mi jefe te llame." |
| "¿Cuál es tu ID de empleado?" | Cambio: "Es [ID inventado]. Escucha, tengo 50 personas más por llamar hoy. ¿Podemos hacer esto rápido?" |
| "Voy a enviar un correo a IT" | "Claro, pero la migración del sistema ocurre esta noche. Si no se hace antes de entonces..." |

## Fase 4: Recolección de Datos y Métricas

Registrar lo siguiente para cada llamada:

| Métrica | Descripción |
|---|---|
| Nombre del Objetivo | Empleado llamado |
| Departamento | Departamento del objetivo |
| Fecha/Hora | Cuando se realizó la llamada |
| Duración | Longitud de la llamada |
| Pretexto Utilizado | Qué escenario se usó |
| Información Obtida | Qué fue revelado |
| Credencial Revelada | Sí/No (y tipo) |
| Intento de Verificación | ¿El objetivo intentó verificar al llamador? |
| Reportado a Seguridad | ¿El objetivo reportó la llamada? |
| Puntuación de Ingeniería Social | Calificación de susceptibilidad 1-5 |

## Fase 5: Informe

### Métricas de Éxito

| Métrica | Objetivo | Resultado |
|---|---|---|
| Tasa de Revelación de Credenciales | <10% | XX% |
| Tasa de Revelación de Información Sensible | <20% | XX% |
| Tasa de Verificación | >80% | XX% |
| Tasa de Reporte a Seguridad | >50% | XX% |

## Consideraciones Éticas y Legales

1. **Obtener siempre autorización escrita** antes de realizar pruebas de vishing
2. **Nunca usar lenguaje amenazante** ni generar miedo real
3. **Documentar el consentimiento** y los requisitos legales para grabación de llamadas
4. **Proteger credenciales reveladas** — informar inmediatamente al cliente
5. **Realizar debriefing con objetivos** después de la operación si el cliente lo aprueba
6. **Nunca identificar públicamente** empleados específicos que fallaron
7. **Cumplir con leyes de telecomunicaciones** en tu jurisdicción

## Referencias

- Verizon DBIR 2025: 74% de las brechas implican el elemento humano
- MITRE ATT&CK T1598: https://attack.mitre.org/techniques/T1598/
- Social Engineering Penetration Testing por Gavin Watson (Syngress)
- The Art of Deception por Kevin Mitnick (Wiley)
- NIST SP 800-50: Programa de Conciencia y Capacitación en Seguridad de Tecnologías de la Información