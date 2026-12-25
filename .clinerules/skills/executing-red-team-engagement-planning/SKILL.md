---
name: ejecucion-de-planificacion-de-ejercicio-de-red-team
description: Construye el plan fundacional de un ejercicio de red team — definición de alcance, Reglas de Enfrentamiento (restricciones, plan de comunicación, procedimientos de parada de emergencia, autorización legal), selección de perfil de amenaza alineado a MITRE ATT&CK y cronogramas operacionales — generando un resumen del ejercicio para aprobación de las partes interesadas. Úsalo antes de iniciar cualquier prueba ofensiva, al definir el alcance de un ejercicio de alcance completo, brecha asumida, basado en objetivos o purple team.
domain: ciberseguridad
subdomain: red-teaming
tags:
- red-team
- simulacion-de-adversarios
- mitre-attack
- explotacion
- post-explotacion
- planificacion-de-ejercicios
- reglas-de-enfrentamiento
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
---
# Ejecución de Planificación de Ejercicio de Red Team

## Visión General

La planificación de un ejercicio de red team es la fase fundacional que define el alcance, los objetivos, las reglas de enfrentamiento (ROE), la selección del modelo de amenazas y los cronogramas operacionales antes de iniciar cualquier prueba ofensiva. Un plan de ejercicio bien estructurado garantiza que el red team simule un comportamiento adversario realista mientras mantiene salvaguardas de seguridad que previenen interrupciones comerciales no deseadas.


## Cuándo Usar

- Al realizar evaluaciones de seguridad que involucren la planificación de ejercicios de red team
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad programadas o actividades de auditoría
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Definir un alcance claro del ejercicio que incluya activos, redes y personal dentro y fuera de alcance
- Establecer Reglas de Enfrentamiento (ROE) con procedimientos de parada de emergencia, canales de comunicación y límites legales
- Seleccionar perfiles de amenaza apropiados del marco MITRE ATT&CK alineados al panorama de amenazas de la organización
- Crear un plan de ataque detallado que mapee las TTP del adversario con los objetivos del ejercicio
- Desarrollar procedimientos de desconflicto con el SOC/blue team de la organización
- Elaborar un resumen integral del ejercicio para aprobación de las partes interesadas

> **Aviso Legal:** Esta habilidad es únicamente para pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no posees o sobre los cuales no tienes permiso por escrito es ilegal y puede violar leyes de fraude informático.

## Conceptos Clave

### Tipos de Ejercicio

| Tipo | Descripción | Alcance |
|------|-------------|---------|
| Alcance Completo (Full Scope) | Simulación completa de adversarios con vectores físicos, sociales y cibernéticos | Toda la organización |
| Brecha Asumida (Assumed Breach) | Comienza desde un punto de apoyo inicial y se centra en la post-explotación | Red interna |
| Basado en Objetivos | Apunta a joyas de la corona específicas (p. ej., admin de dominio, exfiltración de PII) | Objetivos definidos |
| Purple Team | Colaborativo con el equipo azul para mejorar la detección | Controles específicos |

### Componentes de las Reglas de Enfrentamiento

1. **Definición de Alcance**: Rangos IP, dominios, ubicaciones físicas, personal
2. **Restricciones**: Sistemas/redes que no deben tocarse (p. ej., bases de datos de producción, dispositivos médicos)
3. **Plan de Comunicación**: Canales de contacto primarios y secundarios, procedimientos de escalada
4. **Procedimientos de Emergencia**: Palabra clave para cese inmediato, coordinación de respuesta a incidentes
5. **Autorización Legal**: Cartas de autorización firmadas, cartas de respaldo legal para pruebas físicas
6. **Manejo de Datos**: Cómo se manejarán y destruirán los datos sensibles descubiertos durante las pruebas
7. **Cronograma**: Fechas de inicio/fin, ventanas de exclusión, fechas límite de informes

### Selección de Perfil de Amenaza

Mapea las amenazas organizacionales usando MITRE ATT&CK Navigator para seleccionar perfiles adversarios relevantes:

- **APT29 (Cozy Bear)**: Sector gubernamental/defensa mediante spearphishing y cadena de suministro
- **APT28 (Fancy Bear)**: Organizaciones gubernamentales, recolección de credenciales, zero-days
- **FIN7**: Sector financiero, malware POS, ingeniería social
- **Lazarus Group**: Instituciones financieras, exchanges de criptomonedas, malware destructivo
- **Conti/Royal**: Operadores de ransomware, doble extorsión, modelo RaaS

## Flujo de Trabajo

### Fase 1: Pre-Ejercicio

1. Realizar reunión inicial de alcance con las partes interesadas
2. Identificar las joyas de la corona y activos críticos del negocio
3. Revisar evaluaciones de seguridad previas y hallazgos de auditoría
4. Definir criterios de éxito y objetivos del ejercicio
5. Redactar el documento de Reglas de Enfrentamiento

### Fase 2: Modelado de Amenazas

1. Identificar actores de amenazas relevantes usando MITRE ATT&CK
2. Mapear las TTP del actor de amenazas a la superficie de ataque organizacional
3. Seleccionar escenarios de ataque primarios y secundarios
4. Definir plan de emulación de adversarios con IDs de técnicas específicos
5. Establecer puntos de control de detección para oportunidades de purple team

### Fase 3: Planificación Operacional

1. Configurar canales de comunicación seguros (correo cifrado, Signal, etc.)
2. Crear directrices de seguridad operacional (OPSEC) para el red team
3. Establecer requisitos de infraestructura (servidores C2, redirectores, dominios de phishing)
4. Desarrollar cronograma de ataque por fases con puntos de decisión go/no-go
5. Crear matriz de desconflicto con el equipo SOC/IR

### Fase 4: Documentación y Aprobación

1. Compilar el documento del plan del ejercicio
2. Revisar con asesoría legal
3. Obtener firma del patrocinador ejecutivo
4. Informar a los operadores del red team sobre las ROE y restricciones
5. Distribuir tarjetas de contacto de emergencia

## Herramientas y Recursos

- **MITRE ATT&CK Navigator**: Mapeo y visualización de TTP de actores de amenazas
- **VECTR**: Plataforma de seguimiento y métricas de ejercicios de red team
- **Cobalt Strike / Nighthawk**: Planificación de framework C2 y diseño de infraestructura
- **PlexTrac**: Plataforma de informes y gestión de ejercicios de red team
- **SCYTHE**: Plataforma de emulación de adversarios para creación de planes de ataque

## Criterios de Validación

- [ ] Documento de Reglas de Enfrentamiento firmado
- [ ] Alcance definido con límites explícitos dentro y fuera de alcance
- [ ] Perfil de amenaza seleccionado con técnicas MITRE ATT&CK mapeadas
- [ ] Procedimientos de parada de emergencia probados y verificados
- [ ] Plan de comunicación distribuido a todas las partes interesadas
- [ ] Autorización legal obtenida y archivada
- [ ] Operadores del red team informados y con acuse de recibo de las ROE

## Errores Comunes

1. **Corrimiento del Alcance (Scope Creep)**: Expandir las pruebas más allá de los límites aprobados durante la ejecución
2. **Desconflicto Inadecuado**: El SOC investiga la actividad del red team como incidentes reales
3. **Falta de Autorización Legal**: Probar sin autorización debidamente firmada
4. **Modelos de Amenaza Poco Realistas**: Simular amenazas irrelevantes para la organización
5. **Mala Comunicación**: No mantener contacto con las partes interesadas durante el ejercicio

## Habilidades Relacionadas

- performing-open-source-intelligence-gathering
- conducting-adversary-simulation-with-atomic-red-team
- performing-assumed-breach-red-team-exercise
- building-red-team-infrastructure-with-redirectors
