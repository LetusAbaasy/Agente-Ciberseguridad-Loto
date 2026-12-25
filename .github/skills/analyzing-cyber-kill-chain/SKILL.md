---
name: analyzing-cyber-kill-chain
description: 'Analiza la actividad de intrusión según el marco de cadena de ataque cibernético de Lockheed Martin para identificar qué fases completó un adversario, dónde las defensas tuvieron éxito o fracasaron, y qué controles habrían interrumpido el ataque en fases anteriores. Utilice cuando realice análisis posteriores al incidente, diseñe controles de seguridad enfocados en la prevención, o mapee brechas de detección a fases de la cadena de ataque. Se activa para solicitudes que involucren análisis de cadena de ataque, intrusión kill chain, mapeo de fases de ataque, o marco de cadena de ataque de Lockheed Martin.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- kill-chain
- Lockheed-Martin
- MITRE-ATT&CK
- intrusion-analysis
- defense-in-depth
- NIST-CSF
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1566.001
- T1190
- T1547.001
- T1071.001
- T1486
---
# Análisis de la cadena de ataque cibernética

## Cuándo utilizar

Utilice esta habilidad cuando:
- Realizar análisis posteriores al incidente para determinar hasta qué punto avanzó un adversario a través de una secuencia de ataque.
- Diseñar controles defensivos en capas con el objetivo de interrumpir los ataques en la fase más temprana posible.
- Producir informes de inteligencia de amenazas que comuniquen la progresión del ataque a partes interesadas no técnicas.

**No utilice** esta habilidad como marco independiente; combínela con MITRE ATT&CK para obtener una granularidad a nivel de técnica más allá de lo que proporciona la cadena de ataque de 7 fases.

## Requisitos previos

- Cronología completa del incidente con artefactos forenses asignados a acciones adversas específicas
- Matriz empresarial MITRE ATT&CK para mapeo a nivel de técnica dentro de cada fase de la cadena de ataque
- Acceso a inteligencia sobre amenazas sobre la progresión típica de la cadena de ataque del grupo adversario sospechoso.
- Informe posterior al incidente o cronograma de IR del equipo de respuesta

## Flujo de trabajo

### Paso 1: Mapear las acciones observadas para eliminar las fases de la cadena

La cadena de ataque cibernético de Lockheed Martin consta de siete fases. Mapee todas las acciones del adversario observadas:

**Fase 1: Reconocimiento**: el adversario recopila información del objetivo antes del ataque.
- Indicadores: consultas de DNS de la IP del adversario, raspado de LinkedIn, análisis de publicaciones de empleo, escaneos Shodan de la infraestructura de la organización

**Fase 2 - Armamento**: El adversario crea una herramienta de ataque (malware + exploit).
- Indicadores: marcas de tiempo de compilación de malware, metadatos de documentos de explotación, artefactos de creación en muestras de malware

**Fase 3 - Entrega**: El adversario transmite el arma al objetivo.
- Indicadores: correos electrónicos de phishing, archivos adjuntos maliciosos, descargas no autorizadas, caídas de USB, compromiso de la cadena de suministro

**Fase 4 - Explotación**: El adversario aprovecha la vulnerabilidad para ejecutar código.
- Indicadores: eventos de explotación CVE en registros de aplicaciones/sistemas operativos, artefactos de corrupción de memoria, ejecución de shellcode

**Fase 5 - Instalación**: El adversario establece persistencia en el objetivo.
- Indicadores: nuevas tareas programadas, claves de ejecución del registro, instalación de servicios, shells web, kits de arranque

**Fase 6: Comando y control (C2)**: El adversario se comunica con el sistema comprometido.
- Indicadores: tráfico de balizas (intervalos regulares), tunelización DNS, HTTPS a dominios poco comunes, firmas de marco C2 (Cobalt Strike, Sliver)

**Fase 7 - Acciones sobre los objetivos**: El adversario logra las metas.
- Indicadores: puesta en escena/exfiltración de datos, movimiento lateral, ejecución de ransomware, actividad destructiva

### Paso 2: Identificar los puntos de detección y finalización de la fase

Cree una matriz de fases para el incidente:
```
Phase 1: Recon        → Completed (undetected)
Phase 2: Weaponize    → Completed (undetected — pre-attack)
Phase 3: Delivery     → Completed; phishing email bypassed SEG
Phase 4: Exploit      → Completed; CVE-2023-23397 exploited
Phase 5: Install      → DETECTED: EDR flagged scheduled task creation (attack stalled here)
Phase 6: C2           → Not achieved (installation blocked)
Phase 7: Objectives   → Not achieved
```
Para cada fase completada sin detección, documente la brecha de control defensivo.

### Paso 3: Asigne MITRE ATT&CK para obtener detalles de la técnica

Cada fase de la cadena de ataque se asigna a múltiples tácticas de ATT&CK:
- Entrega → Acceso Inicial (TA0001)
- Explotación → Ejecución (TA0002)
- Instalación → Persistencia (TA0003), Escalada de privilegios (TA0004)
- C2 → Comando y Control (TA0011)
- Acciones sobre Objetivos → Exfiltración (TA0010), Impacto (TA0040)

Dentro de cada fase, enumere las técnicas ATT&CK específicas observadas y asócielas con las detecciones existentes.

### Paso 4: Identificar cursos de acción por fase

Para cada fase, documente los cursos de acción defensiva (COA) aplicables:
- **Detectar COA**: ¿Qué detección alertaría sobre la actividad del adversario en esta fase?
- **Denegar COA**: ¿Qué control impediría que el adversario complete esta fase?
- **Interrumpir COA**: ¿Qué control interrumpiría al adversario a mitad de la fase?
- **Degradar COA**: ¿Qué control reduciría la efectividad del adversario en esta fase?
- **Engañar a COA**: ¿Qué engaño (honeypots, canary tokens) expondría la actividad en esta fase?
- **Destruir COA**: ¿Qué capacidad de defensa activa neutralizaría la infraestructura del adversario?

### Paso 5: Producir un informe de análisis de la cadena de ataque

Estructurar los hallazgos como:
1. Narrativa del ataque (cronología de fases)
2. Análisis fase a fase con evidencia
3. Análisis del punto de detección (qué funcionó, qué falló)
4. Recomendación defensiva por fase priorizada por costo/efectividad
5. Hoja de ruta de mejora del control

## Conceptos clave

| Término | Definición |
|------|-----------|
| **Cadena de muerte** | Modelo secuencial de fases de intrusión del adversario; romper cualquier vínculo teóricamente detiene el ataque |
| **Cursos de acción (COA)** | Respuestas defensivas asignadas a cada fase de la cadena de ataque: detectar, negar, perturbar, degradar, engañar, destruir |
| **Balizamiento** | Patrón de registro C2 regular y periódico desde el host comprometido al servidor adversario; detectable mediante análisis de frecuencia |
| **Finalización de fase** | El adversario finaliza con éxito una fase de la cadena de ataque y avanza a la siguiente; defensa en profundidad tiene como objetivo evitar esto |
| **Ganancia/pérdida de inteligencia** | Análisis de si la detección en la Fase 5 (frente a la Fase 3) redujo la inteligencia sobre las capacidades o intenciones del adversario |

## Herramientas y sistemas

- **MITRE ATT&CK Navigator**: Superponga las fases de la cadena de ataque con la cobertura de la técnica ATT&CK para un análisis integrado
- **Elastic Security EQL**: lenguaje de consulta de eventos para consultar secuencias de ataques de múltiples fases en Elastic SIEM
- **Splunk ES**: visualización de la línea de tiempo y búsquedas de correlación para la secuenciación de fases de la cadena de ataque
- **MISP**: etiquetado de cadena de ataque a través de cúmulos de galaxias para documentación estructurada de eventos de incidentes

## Errores comunes

- **Suposición lineal**: Los adversarios no siempre progresan linealmente; pueden saltarse fases (el armamento ya se completó en la campaña anterior) o retroceder (restablecer C2 después de la detección).
- **Ignorando las Fases 1 y 2**: El reconocimiento y la armamentación ocurren antes de que el defensor tenga visibilidad. La inteligencia sobre estas fases requiere fuentes externas (OSINT, inteligencia de amenazas).
- **Amenazas internas faltantes**: la cadena de ataque fue diseñada para adversarios externos. Las amenazas internas pueden saltar directamente a la Fase 7 sin atravesar fases anteriores.
- **Confundir con las tácticas ATT&CK**: la cadena de ataque de 7 fases y las 14 tácticas ATT&CK son complementarias pero no directamente equivalentes. Mantener la distinción para evitar la confusión analítica.