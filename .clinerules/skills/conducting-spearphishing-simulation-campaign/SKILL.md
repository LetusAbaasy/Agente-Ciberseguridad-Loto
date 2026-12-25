---
name: campaña-de-simulación-de-phishing-especializado
description: Ejecutar una simulación de phishing especializado dirigido para obtener acceso inicial, desarrollando pretextos derivados de OSINT, creando payloads (envío HTML, documentos con macros, ISO/LNK, OneNote, códigos QR), estableciendo infraestructura de dominios similares con SPF/DKIM/DMARC mediante GoPhish y rastreando resultados. Utilizar en engaños autorizados para obtener acceso inicial mediante phishing personalizado contra individuos específicos, distinto de campañas amplias.
domain: cybersecurity
subdomain: red-teaming
tags:
- red-team
- adversary-simulation
- mitre-attack
- exploitation
- post-exploitation
- spearphishing
- social-engineering
d3fend_techniques:
- Validación de Consistencia de Metadatos de Archivos
- Análisis de Comandos de Protocolo de Aplicaciones
- Análisis de Identificadores
- Conversión de Formato de Contenido
- Análisis de Mensajes
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1566.001
- T1566.002
- T1598.003
- T1598.002
- T1204.002
- T1204.001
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
  - id: T1583.001
    name: 'Acquire Infrastructure: Domains'
    tactic: resource-development
    source: attack
  - id: F1020.002
    name: 'Create Fake Materials: Fake Website'
    tactic: resource-development
    source: f3
  - id: T1585
    name: Establish Accounts
    tactic: resource-development
    source: attack
  - id: F1006.002
    name: 'Account Takeover: Exposed Login Credential'
    tactic: initial-access
    source: f3
---
# Campaña de Simulación de Phishing Especializado


> **Aviso Legal:** Esta habilidad es para pruebas de seguridad autorizadas y fines educativos únicamente. Su uso no autorizado contra sistemas que no posee o no tenga permiso escrito para probarlos es ilegal y puede violar leyes sobre fraude informático.

## Visión General

La simulación de phishing especializado es un vector de ingeniería social dirigido utilizado por equipos rojos para obtener acceso inicial. A diferencia de campañas de phishing amplias, el phishing especializado utiliza inteligencia derivada de OSINT para crear mensajes altamente personalizados que apuntan a individuos específicos. Esta habilidad abarca el desarrollo de pretextos, la creación de payloads, la configuración de infraestructura de correo electrónico, la ejecución de la campaña y el seguimiento de resultados.


## Cuándo Usar

- Cuando se realicen evaluaciones de seguridad que incluyan una campaña de simulación de phishing especializado
- Cuando se sigan procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Cuando se realice pruebas o auditorías de seguridad programadas
- Cuando se validen controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Desarrollar pretextos convincentes adaptados a personal específico del objetivo
- Crear payloads maliciosos que evaden controles de seguridad de correo electrónico
- Configurar infraestructura de entrega de correo con configuración correcta de SPF/DKIM/DMARC
- Ejecutar campañas de phishing con seguimiento en tiempo real y métricas
- Documentar resultados para informes de engagement y mejora de conciencia de seguridad

## Mapeo MITRE ATT&CK

- **T1566.001** - Phishing: Anexo de Phishing Especializado
- **T1566.002** - Phishing: Enlace de Phishing Especializado
- **T1566.003** - Phishing: A través de un Servicio
- **T1598.003** - Phishing for Information: Enlace de Phishing Especializado
- **T1204.001** - User Execution: Enlace Malicioso
- **T1204.002** - User Execution: Archivo Malicioso
- **T1608.001** - Stage Capabilities: Subida de Malware
- **T1608.005** - Stage Capabilities: Objetivo del Enlace
- **T1583.001** - Acquire Infrastructure: Dominios
- **T1585.002** - Establish Accounts: Cuentas de Correo

## Flujo de Trabajo

### Fase 1: Desarrollo de Pretextos
1. Revisar hallazgos de OSINT para perfiles de personal objetivo
2. Identificar eventos organizacionales actuales (fusiones, proyectos, nuevos contrataciones)
3. Seleccionar tema de pretexto (soporte IT, beneficios HR, comunicación con proveedores, solicitud ejecutiva)
4. Crear plantillas de correo con urgencia y señales de autoridad apropiadas
5. Construir páginas de aterrizaje que imiten la marca del objetivo organizacional

### Fase 2: Desarrollo de Payloads
1. Seleccionar tipo de payload según controles de seguridad del objetivo:
   - Envío HTML para bypass de gateways de correo
   - Documentos con macros (si no están bloqueados)
   - Archivos ISO/IMG que contengan payloads LNK
   - Archivos OneNote con scripts incrustados
   - Códigos QR que enlacen a páginas de recolección de credenciales
2. Probar el payload contra la pila de seguridad conocida del objetivo
3. Implementar técnicas de obfuscar payloads
4. Configurar callback hacia infraestructura C2

### Fase 3: Configuración de Infraestructura
1. Registrar un dominio similar convincente
2. Envejecer el dominio y construir reputación (se recomienda mínimo 2 semanas)
3. Configurar registros SPF, DKIM y DMARC
4. Establecer relé SMTP con GoPhish o servidor de correo personalizado
5. Desplegar páginas de recolección de credenciales con certificados SSL
6. Configurar píxeles de seguimiento y rastreo de clics

### Fase 4: Ejecución de la Campaña
1. Enviar correos de prueba para verificar entrega y renderizado
2. Lanzar campaña en oleadas (evitar envío masivo)
3. Monitorear tasas de entrega y aperturas en tiempo real
4. Rastrear clics de enlaces y sumisiones de credenciales
5. Desplegar payloads a usuarios que interactúen con correos phishing
6. Capturar capturas de pantalla y evidencias para informes

### Fase 5: Análisis Post-Campaña
1. Calcular métricas de campaña (tasa de entrega, apertura, clics, captura de credenciales)
2. Identificar usuarios que reportaron phishing al SOC
3. Documentar bypass de controles de seguridad de correo
4. Mapear compromisos exitosos a MITRE ATT&CK
5. Compilar hallazgos para informe de engagement

## Herramientas y Recursos

| Herramienta | Propósito | Licencia |
|-------------|----------|----------|
| GoPhish     | Gestión de campañas de phishing | Código Abierto |
| Evilginx2   | Captura en tiempo real de credenciales con bypass de MFA | Código Abierto |
| King Phisher| Kit de herramientas para campañas de phishing | Código Abierto |
| SET (Social Engineering Toolkit) | Ingeniería social multi-vectorial | Código Abierto |
| Modlishka   | Proxy inverso para phishing | Código Abierto |
| CredSniper  | Marco de recolección de credenciales | Código Abierto |
| Fierce Phish| Marco de phishing | Código Abierto |