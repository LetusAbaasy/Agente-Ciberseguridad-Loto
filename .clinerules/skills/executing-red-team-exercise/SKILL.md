---
name: ejecucion-de-ejercicio-de-red-team
description: 'Ejecuta una emulación sigilosa de adversarios mapeada a MITRE ATT&CK contra las personas, procesos y tecnología de una organización, utilizando infraestructura C2 (Cobalt Strike, Sliver, Brute Ratel, Mythic) a lo largo de todo el ciclo de vida del ataque para probar la detección y respuesta del SOC en lugar de solo encontrar vulnerabilidades. Úsalo al ejecutar un ejercicio de red team de alcance completo, simulación/emulación de adversarios o un ejercicio regulatorio (TIBER-EU, CBEST, AASE, iCAST) con autorización ejecutiva y unas Reglas de Enfrentamiento firmadas ya vigentes.

  '
domain: ciberseguridad
subdomain: pruebas-de-penetracion
tags:
- red-team
- emulacion-de-adversarios
- MITRE-ATT&CK
- Cobalt-Strike
- evaluacion-de-deteccion
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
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
- T1592
---
# Ejecución de Ejercicio de Red Team

## Cuándo Usar

- Al evaluar la capacidad de una organización para detectar, responder y contener una operación realista de un adversario
- Al probar la efectividad del centro de operaciones de seguridad (SOC), equipo de respuesta a incidentes y capacidades de caza de amenazas
- Al validar inversiones en seguridad simulando ataques que encadenan múltiples vulnerabilidades y técnicas
- Al evaluar la postura de seguridad de la organización frente a actores de amenazas específicos (estados-nación, grupos de ransomware, amenazas internas)
- Al cumplir requisitos regulatorios de simulación de adversarios (TIBER-EU, CBEST, AASE, iCAST)

**No usar** sin autorización ejecutiva y un documento detallado de Reglas de Enfrentamiento, contra sistemas donde la interrupción pueda afectar la seguridad o las operaciones críticas, ni como reemplazo de la gestión básica de vulnerabilidades (corrige primero las vulnerabilidades conocidas).

## Requisitos Previos

- Autorización por escrito a nivel ejecutivo con objetivos, alcance y sistemas fuera de alcance claramente definidos
- Infraestructura de comando y control (C2) del red team: canales C2 primarios y de respaldo con domain fronting o redirectores
- Estaciones de trabajo de operadores con conjuntos de herramientas endurecidos por OPSEC (Cobalt Strike, Sliver, Brute Ratel o Mythic)
- Inteligencia de amenazas sobre grupos adversarios relevantes para la organización objetivo para la planificación de la emulación
- Agente de confianza (white cell) dentro de la organización objetivo que gestiona los límites del ejercicio sin alertar a los defensores
- Matriz MITRE ATT&CK para mapear las técnicas planificadas y ejecutadas


> **Aviso Legal:** Esta habilidad es únicamente para pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no posees o sobre los cuales no tienes permiso por escrito es ilegal y puede violar leyes de fraude informático.

## Flujo de Trabajo

### Paso 1: Planificación de Emulación de Adversarios

Desarrolla el plan de operación basado en un modelo de amenazas realista:

- **Selección del actor de amenazas**: Selecciona un grupo adversario relevante para la industria de la organización. Para servicios financieros, emula FIN7 o Lazarus Group. Para salud, emula APT41 o FIN12. Mapea las TTP conocidas del adversario seleccionado desde MITRE ATT&CK.
- **Definición de objetivos**: Define objetivos medibles como "Acceder a datos financieros de clientes desde el sistema bancario central" o "Demostrar la capacidad de desplegar ransomware en el dominio"
- **Desarrollo del plan de ataque**: Crea un plan de operación paso a paso mapeando cada fase a tácticas ATT&CK:
  1. Acceso Inicial (TA0001): Phishing, explotación de aplicaciones expuestas al público o compromiso de la cadena de suministro
  2. Ejecución (TA0002): PowerShell, scripting, explotación para ejecución en cliente
  3. Persistencia (TA0003): Tareas programadas, modificaciones del registro, despliegue de implantes
  4. Escalada de Privilegios (TA0004): Suplantación de tokens, explotación para escalada de privilegios
  5. Evasión de Defensas (TA0005): Inyección de procesos, timestomping, eliminación de indicadores
  6. Acceso a Credenciales (TA0006): Volcado de LSASS, Kerberoasting, credential stuffing
  7. Movimiento Lateral (TA0008): Servicios remotos, pass-the-hash, escritorio remoto
  8. Recolección/Exfiltración (TA0009/TA0010): Preparación de datos (staging), exfiltración sobre C2
- **Plan de desconflicto**: Establece procedimientos para que el white cell distinga la actividad del red team de amenazas reales

### Paso 2: Preparación de Infraestructura

Construye infraestructura de ataque endurecida por OPSEC:

- **Infraestructura C2**: Despliega el servidor C2 primario detrás de redirectores que filtren el tráfico de investigación del Blue Team. Usa domain fronting o servicios legítimos en la nube (Azure CDN, CloudFront) para camuflar el tráfico C2 con el tráfico web normal.
- **Infraestructura de phishing**: Registra dominios con antigüedad (30+ días), configura SPF/DKIM/DMARC y construye páginas de recolección de credenciales o entrega de payloads
- **Desarrollo de payloads**: Crea implantes personalizados o configura payloads de frameworks C2 con:
  - Evasión de AMSI para ejecución de PowerShell
  - Parcheo de ETW para evadir la telemetría de productos de seguridad
  - Sleep masking y cifrado de memoria para evadir el escaneo de memoria
  - Ejecución proxy de binarios firmados (`rundll32`, `msbuild`, `regsvr32`) para evasión de defensas
- **Infraestructura de staging**: Configura alojamiento de archivos para payloads de segunda etapa, servidores de recepción de exfiltración y canales de comunicación de respaldo
- **Verificación de OPSEC**: Prueba toda la infraestructura contra los mismos productos EDR/AV desplegados en el entorno objetivo antes de operar en vivo

### Paso 3: Acceso Inicial

Obtén un punto de apoyo inicial en el entorno objetivo:

- **Campaña de phishing**: Envía correos electrónicos de spear-phishing dirigidos a empleados seleccionados con documentos maliciosos o enlaces de recolección de credenciales. Usa pretextos basados en OSINT recopilado durante el reconocimiento.
- **Explotación externa**: Explota vulnerabilidades en aplicaciones expuestas a internet (portales VPN, aplicaciones web, servidores de correo) identificadas durante el reconocimiento
- **Acceso físico**: Si está dentro del alcance, intenta acceso físico para desplegar implantes de red (LAN Turtle, Bash Bunny) o USB drops
- **Cadena de suministro**: Si está dentro del alcance, compromete una relación con un proveedor o contratista para obtener acceso indirecto
- Tras un acceso inicial exitoso, establece el primer beacon C2 y confirma la comunicación con el servidor C2. Implementa inmediatamente persistencia (múltiples mecanismos) para sobrevivir a reinicios y cambios de credenciales.

### Paso 4: Post-Explotación y Cumplimiento de Objetivos

Opera dentro del entorno objetivo manteniendo el sigilo:

- **Reconocimiento interno**: Enumera el dominio, identifica objetivos de alto valor y mapea la red usando BloodHound y escaneo interno, con tráfico diseñado para mezclarse con la actividad administrativa normal
- **Escalada de privilegios**: Escala desde el usuario inicial a administrador local y luego a administrador de dominio, usando las técnicas menos detectables (Kerberoasting sobre pass-the-hash, living-off-the-land sobre herramientas personalizadas)
- **Movimiento lateral**: Muévete a los sistemas objetivo usando protocolos legítimos (RDP, WinRM, SMB) con credenciales robadas. Varía las técnicas para probar múltiples firmas de detección.
- **Evasión de defensas**: Adáptate continuamente para evitar la detección. Si una técnica dispara una alerta, registra la detección y cambia a un enfoque alternativo.
- **Ejecución de objetivos**: Completa los objetivos definidos (acceder a datos objetivo, demostrar staging de ransomware, exfiltrar datos) y documenta evidencia del logro
- **Línea de tiempo de detección**: Registra marcas de tiempo para cada técnica ejecutada para luego compararlas con la línea de tiempo de detección del Blue Team

### Paso 5: Integración Purple Team e Informes

Convierte los hallazgos del red team en mejoras defensivas:

- **Análisis de brechas de detección**: Compara la línea de tiempo de técnicas del red team contra el registro de detección del Blue Team. Identifica qué técnicas fueron detectadas, cuáles se pasaron por alto y el tiempo medio de detección (MTTD) de cada una.
- **Mapeo de cobertura ATT&CK**: Crea un mapa de calor en ATT&CK Navigator que muestre qué técnicas fueron probadas y si fueron detectadas, omitidas o parcialmente detectadas
- **Sesiones de purple team**: Realiza sesiones colaborativas donde el red team revela cada técnica paso a paso mientras el Blue Team identifica dónde debería haber ocurrido la detección y escribe nuevas reglas
- **Informe**: Entrega un informe completo que incluya la narrativa de la operación, análisis técnica por técnica con estado de detección y recomendaciones priorizadas para mejorar la detección y respuesta

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Emulación de Adversarios** | Simular las TTP específicas de un actor de amenazas conocido para probar las defensas contra amenazas realistas relevantes para la organización |
| **C2 (Comando y Control)** | Infraestructura y canales de comunicación utilizados por el red team para controlar remotamente implantes desplegados en sistemas comprometidos |
| **OPSEC** | Seguridad Operacional; prácticas empleadas por el red team para evitar la detección por el equipo defensor durante el ejercicio |
| **Domain Fronting** | Técnica para ocultar tráfico C2 detrás de dominios CDN legítimos y evadir la detección basada en red y el bloqueo de dominios |
| **Purple Teaming** | Ejercicio colaborativo donde los equipos rojo y azul trabajan juntos para mejorar la detección compartiendo técnicas de ataque y brechas defensivas |
| **White Cell** | El agente de confianza o grupo de control del ejercicio que gestiona el ejercicio, maneja el desconflicto y media entre los equipos rojo y azul |
| **Implante** | Software desplegado por el red team en sistemas comprometidos para mantener el acceso, ejecutar comandos y facilitar el movimiento lateral |
| **MTTD/MTTR** | Tiempo Medio de Detección / Tiempo Medio de Respuesta; métricas que miden cuánto tarda el equipo defensor en identificar y contener amenazas |

## Herramientas y Sistemas

- **Cobalt Strike**: Plataforma comercial de simulación de adversarios que ofrece beacons, perfiles C2 maleables y capacidades de post-explotación
- **Sliver**: Framework C2 de código abierto que soporta múltiples protocolos (mTLS, WireGuard, HTTP/S, DNS) con implantes multiplataforma
- **MITRE ATT&CK Navigator**: Herramienta para visualizar la cobertura de técnicas ATT&CK, permitiendo comparar técnicas planificadas vs. ejecutadas vs. detectadas
- **Mythic**: Framework C2 de código abierto con arquitectura modular de agentes e interfaz web para operadores

## Escenarios Comunes

### Escenario: Emulación de Adversarios de FIN7 contra una Empresa Minorista

**Contexto**: Una cadena minorista nacional quiere probar sus defensas contra FIN7, un grupo de amenazas motivado financieramente conocido por atacar a organizaciones minoristas y de hospitalidad con malware para puntos de venta, phishing y exfiltración de datos.

**Enfoque**:
1. Emular TTP de FIN7: spear-phishing con documento malicioso que contiene macros VBA que ejecutan PowerShell
2. Acceso inicial logrado mediante spear-phishing a un empleado de marketing; la macro suelta un beacon de Cobalt Strike usando ejecución proxy con `rundll32`
3. El reconocimiento interno con BloodHound revela una ruta desde el usuario comprometido a una cuenta de servicio con acceso al servidor de gestión POS
4. Realizar Kerberoasting a la cuenta de servicio, crackear la contraseña y moverse lateralmente al sistema de gestión POS
5. Demostrar acceso a datos del entorno de datos de titulares de tarjetas, preparando datos de tarjetas simulados para exfiltración
6. Exfiltrar datos preparados a través de canal C2 DNS para simular robo de datos
7. El SOC detectó el movimiento lateral en la hora 47 pero no detectó el phishing inicial, la ejecución de macros ni el Kerberoasting

**Errores Comunes**:
- Operar demasiado agresivamente y ser detectado de inmediato, sin aportar valor para probar las capacidades avanzadas de detección del Blue Team
- Usar exclusivamente herramientas personalizadas en lugar de técnicas living-off-the-land que prefieren los adversarios reales
- No registrar marcas de tiempo detalladas para cada acción, haciendo imposible el análisis posterior al ejercicio y el mapeo de brechas de detección
- No establecer canales C2 de respaldo, quemándose por una única detección y perdiendo acceso sin completar los objetivos

## Formato de Salida

```
## Red Team Exercise Report - FIN7 Adversary Emulation

### Exercise Summary
**Duration**: November 4-22, 2025 (15 business days)
**Objective**: Access cardholder data environment and demonstrate data exfiltration capability
**Outcome**: OBJECTIVE ACHIEVED - Red team accessed POS management system and staged cardholder data for exfiltration

### ATT&CK Technique Coverage
| Technique | ID | Status | Detected? | MTTD |
|-----------|----|--------|-----------|------|
| Spear-Phishing Attachment | T1566.001 | Executed | No | - |
| Visual Basic Macro | T1059.005 | Executed | No | - |
| Process Injection | T1055 | Executed | No | - |
| Kerberoasting | T1558.003 | Executed | No | - |
| Remote Desktop Protocol | T1021.001 | Executed | YES | 47h |
| Data Staged | T1074 | Executed | No | - |
| Exfiltration Over C2 | T1041 | Executed | No | - |

### Detection Summary
- **Techniques Executed**: 14
- **Techniques Detected**: 3 (21.4%)
- **Mean Time to Detect**: 47 hours (for detected techniques)
- **Mean Time to Respond**: 4 hours (from detection to containment)

### Priority Recommendations
1. Deploy email detonation sandboxing for macro-enabled document analysis
2. Implement Kerberoasting detection via Windows Event ID 4769 monitoring
3. Enhance PowerShell logging (Script Block Logging, Module Logging)
4. Deploy memory-scanning EDR capability to detect process injection
```
