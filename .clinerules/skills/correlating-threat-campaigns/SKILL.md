---
name: correlating-threat-campaigns
description: 'Correlaciona incidentes de seguridad dispares, IOCs y comportamientos adversariales
  a través del tiempo y organizaciones para identificar campañas de amenaza unificadas,
  atribuirlas a actores comunes de amenaza y extraer indicadores compartidos para una mejor detección.
  Utilice cuando múltiples incidentes exhiban indicadores superpuestos, cuando campañas de ataque
  sectoriales requieran análisis transorganizacional o al construir productos de inteligencia a nivel
  de campaña. Se activa para solicitudes que involucren análisis de campaña, agrupación de incidentes,
  correlación transorganizacional de IOCs o motor de correlación MISP.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- campaign-analysis
- correlation
- MISP
- ATT&CK
- threat-actor
- intrusion-set
- clustering
- CTI
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1566
- T1071.001
- T1587.001
- T1583.001
- T1588.002
---
# Correlacionar Campañas de Amenaza

## Cuándo Usarlo

Use esta habilidad cuando:
- Varios incidentes aparentemente no relacionados comparten IOCs (misma IP C2, mismo hash de malware, TTPs similares)
- Un socio ISAC comparte indicadores de un incidente que coinciden con eventos históricos propios
- Se está construyendo un informe de campaña vinculando la actividad adversaria a lo largo de semanas o meses a una sola operación

**No use** esta habilidad para forzar correlaciones basadas en señales débiles — la atribución falsa de campañas engaña a los defensores y desperdicia recursos en modelos de amenaza incorrectos.

## Requisitos Previos

- TIP o SIEM con datos históricos de indicadores y eventos (90+ días recomendados)
- Motor de correlación MISP habilitado con configuración de compartir eventos
- Herramienta de análisis gráfico (Maltego, Neo4j o OpenCTI) para visualización de relaciones
- Referencia a objetos de conjunto de intrusiones y campañas de MITRE ATT&CK para estructurar la salida

## Flujo de Trabajo

### Paso 1: Recopilar y Normalizar Eventos

Recopile todos los eventos candidatos para correlación desde:
- SIEM interno (eventos crudos, historial de alertas)
- TIP (indicadores e incidentes históricos)
- Compartido por ISAC (eventos enviados por socios en MISP o TAXII)
- Inteligencia comercial (Reportes de Recorded Future, Mandiant, CrowdStrike)

Normalice todos los eventos al esquema STIX 2.1 con marca de tiempo consistente (UTC), tipos de indicadores y puntuaciones de confianza. Asegúrese de que todos los indicadores tengan atribución de fuente y fecha de recolección.

### Paso 2: Identificar Puntos de Correlación

Aplicar análisis sistemático de pivote en cuatro dimensiones:

**Pivotes de infraestructura**:
- Mismo IP o subred /24 a través de eventos
- Mismo correo electrónico del titular del dominio o organización WHOIS
- Mismo ASN o proveedor de hosting con mismo huella de cuenta
- Mismo fingerprint de certificado SSL o número de serie en dominios C2

**Pivotes de capacidad**:
- Mismo hash de malware o coincidencia de firma YARA
- Mismo protocolo de comunicación C2 (configuración de beacon Cobalt Strike, parámetros del implante Sliver)
- Mismo código de explotación o plantilla de documento weaponizado
- Mismo método de obfuscar o huella de paquete

**Pivotes temporales**:
- Eventos ocurriendo dentro del mismo intervalo temporal (horas operativas sugiriendo misma zona horaria)
- Eventos secuenciales con progresión lógica en la cadena de ataques
- Fechas de compilación de malware agrupadas en el mismo rango de fechas

**Pivotes victimológicos**:
- Mismo sector objetivo (salud, energía, financiero)
- Misma geografía objetivo
- Mismo tipo tecnológico objetivo (proveedor específico de ERP, marca de dispositivo VPN)

### Paso 3: Calcular Confianza de Correlación

Aplicar puntuación ponderada para atribución de campaña:
```python
def calculate_campaign_confidence(events: list) -> float:
    scores = []

    # Infrastructure overlap (highest weight — most discriminating)
    infra_overlap = count_shared_infra(events) / len(events)
    scores.append(infra_overlap * 40)

    # Capability overlap (high weight — TTPs are durable)
    capability_overlap = count_shared_ttps(events) / len(events)
    scores.append(capability_overlap * 35)

    # Temporal proximity (moderate weight)
    temporal_score = assess_temporal_clustering(events)
    scores.append(temporal_score * 15)

    # Victimology alignment (lower weight — many actors target same sector)
    victim_score = assess_victim_pattern(events)
    scores.append(victim_score * 10)

    total = sum(scores)
    if total >= 70: return "HIGH"
    elif total >= 45: return "MEDIUM"
    else: return "LOW"
```

### Paso 4: Construir Gráfico de Campaña

En OpenCTI o Maltego, construya el gráfico de campaña:
- Objeto de campaña (STIX) como nodo central
- Conjunto de intrusión → utiliza → objetos de malware
- Conjunto de intrusión → utiliza → objetos de infraestructura
- Conjunto de intrusión → objetivos → objetos de identidad (organizaciones/víctimas/sectores)
- Campaña → atribuido a → Actor de amenaza (si se logra la atribución)
- Indicadores → indica → malware (vinculando observables técnicos a capacidades)

Etiquete cada relación con referencia de evidencia y confianza.

### Paso 5: Generar Informe de Inteligencia de Campaña

Estructura el informe de campaña:
1. **Nombre de campaña**: Asigne un nombre descriptivo basado en el tema de targeting o herramientas utilizadas
2. **Línea temporal**: Fechas primer/último observado con fases de actividad
3. **Atribución**: Actor de amenaza sospechoso con nivel de confianza
4. **Perfil objetivo**: Verticales industriales, geografías, tamaños organizacionales
5. **Resumen de TTPs**: Mapa de calor de ATT&CK Navigator para técnicas específicas de campaña
6. **Indicadores compartidos**: IOCs que abarcan múltiples incidentes (más alta confianza para bloqueo)
7. **Guía de detección**: Reglas Sigma/YARA específicas para esta campaña

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **Campaña** | Objeto STIX que representa un agrupamiento de comportamientos adversariales con objetivos comunes durante un período definido de tiempo |
| **Conjunto de intrusión** | Objeto STIX que agrupa actividad de intrusión relacionada por objetivos comunes, incluso cuando la identidad del actor es incierta |
| **Pivote** | Usar un solo punto de datos (IOC, infraestructura, TTP) para descubrir eventos o artefactos adversariales relacionados |
| **Agrupamiento** | Agrupación mediante aprendizaje automático o manual de incidentes basada en similitud de características para identificar límites de campaña |
| **Correlación falsa** | Enlace incorrecto entre incidentes no relacionados debido a infraestructura compartida (CDNs, hosting compartido) o herramientas comunes |

## Herramientas y Sistemas

- **Motor de correlación MISP**: Correlación automática de eventos que comparten valores de atributos a través de la instancia MISP y otras federadas
- **Gráfico OpenCTI**: Gráfico interactivo para visualizar vinculaciones de campaña con tipos de objetos STIX
- **Maltego**: Análisis de enlaces para pivoteo de infraestructura y capacidad a través de múltiples fuentes de datos
- **Neo4j**: Base de datos gráfica con consultas Cypher para correlación a gran escala de campañas (millones de eventos)