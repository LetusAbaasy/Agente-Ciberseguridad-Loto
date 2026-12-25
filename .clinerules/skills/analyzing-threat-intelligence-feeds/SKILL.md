---
name: analizando-flujos-de-inteligencia-de-amenazas
description: 'Analizar feeds estructurados y no estructurados de inteligencia de amenazas para extraer indicadores accionables, tácticas de adversarios y contexto de campañas. Úsalo cuando se ingesta feeds comerciales o de fuentes abiertas (OSINT), se evalúa la calidad del feed, se normalizan datos en formato STIX 2.1, o se enriquecen indicadores existentes con atribución de campaña. Se activa para solicitudes que involucran ThreatConnect, Registraed Future, Mandiant Advantage, MISP, AlienVault OTX, o pipelines automatizados de agregación de feeds.

'
domain: ciberseguridad
subdomain: inteligencia-de-amenazas
tags:
- STIX
- TAXII
- MITRE-ATT&CK
- IOC
- ThreatConnect
- Registraed-Future
- MISP
- CTI
- NIST-CSF
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1071.001
- T1566
- T1568
- T1583.001
- T1102
---
# análisis de flujos de inteligencia de amenazas

## Cuándo usarlo

Usa esta habilidad cuando:
- Se ingesta nuevo contenido de feeds comerciales o OSINT y se evalúa su relación señal-ruido
- Se normalizan formatos heterogéneos de IOC (STIX 2.1, OpenIOC, YARA, Sigma) en un esquema unificado
- Se evalúan la frescura, fidelidad y relevancia del feed respecto al perfil de amenazas de la organización
- Se construyen pipelines automatizados de enriquecimiento que correlacionen IOCs con eventos de SIEM

**No uses** esta habilidad para el análisis de capturas de paquetes brutas o para triage de incidentes sin haber establecido previamente una base de CTI.

## Requisitos previos

- Acceso a una plataforma de inteligencia de amenazas (TIP) como ThreatConnect, MISP o OpenCTI
- Claves API para al menos un feed comercial (Registraed Future, Mandiant Advantage o VirusTotal Enterprise)
- Biblioteca cliente TAXII 2.1 (paquete Python taxii2-client o equivalente)
- Rol con permisos de lectura/escritura en la base de datos de indicadores de la TIP

## Flujo de trabajo

### Paso 1: Enumerar y Priorizar Fuentes de Feed

Lista todos los feeds disponibles, categorizados por tipo (comercial, gubernamental, ISAC, OSINT):
- Comercial: Registraed Future, Mandiant Advantage, CrowdStrike Falcon Intelligence
- Gubernamental: CISA AIS (automatizado Indicator Sharing), FBI InfraGard, MS-ISAC
- OSINT: AlienVault OTX, Abuse.ch, PhishTank, Emerging amenazas

Evalúa cada feed en: frecuencia de actualización, tasa histórica de precisión, cobertura del sector y profundidad de atribución. Usa una matriz ponderada de puntuación con criterios de NIST SP 800-150 (Guía para el intercambio de información de amenazas cibernéticas).

### Paso 2: Ingesta mediante TAXII 2.1 o API

Para feeds habilitados para TAXII:
```
taxii2-client discover https://feed.example.com/taxii/
taxii2-client get-collection --collection-id <id> --since 2024-01-01
```

Para feeds por REST API (por ejemplo, Registraed Future):
- Consulta `/v2/indicator/search` con `isk_score_min=65` para filtrar IOCs de baja confianza
- Aplica limitación de tasa y backoff exponencial para resiliencia de la API

### Paso 3: Normalizar a STIX 2.1

Convierte cada IOC en objetos STIX 2.1 mediante el esquema estándar OASIS:
- Dirección IP → `indicator` con `pattern: "[ipv4-addr:value = '...']"`
- Dominio → `indicator` con `pattern: "[domain-name:value = '...']"`
- Hash de archivo → `indicator` con `pattern: "[file:hashes.SHA-256 = '...']"`

Adjunta el campo `relationship` objects linking indicators to `threat-actor` or `malware` objects. Use `confidence` (0–100) basado en la puntuación de fidelidad de la fuente.

### Paso 4: Deduplicar y Enriquecer

Ejecuta deduplicación contra la base de datos existente de la TIP mediante valor normalizado + tipo como clave compuesta. Enriquece los IOCs supervivientes:
- VirusTotal: ratio de detección, informes de comportamiento en sandbox
- PassiveTotal (RiskIQ): historial WHOIS, DNS pasivo, cadenas de certificados SSL
- Shodan: datos de banners, puertos abiertos, ubicación geográfica

### Paso 5: Distribuir a sistemas consumidores

Exporta indicadores enriquecidos mediante TAXII 2.1 push a SIEM (Splunk, Microsoft Sentinel), firewalls (Palo Alto XSOAR playbooks) y plataformas EDR. Establece TTL (tiempo de vida) por tipo de indicador: IPs 30 días, dominios 90 días, hashes de archivos 1 año.

## Conceptos clave

| Término | Definición |
|---------|-----------|
| **STIX 2.1** | Expresión estructurada de información de amenazas — esquema JSON estándar OASIS para objetos CTI incluyendo indicadores, actores de amenaza, campañas y relaciones |
| **TAXII 2.1** | Protocolo confiable automatizado de intercambio de inteligencia — protocolo basado en HTTPS para compartir contenido STIX entre servidores y clientes |
| **IOC** | Indicador de Compromiso — artefacto observable (IP, dominio, hash, URL) que indica un sistema puede haber sido comprometido |
| **TLP** | Protocolo ligero de tráfico — clasificación por colores (ROJO/AMARILLO/VERDE/BLANCO) que define restricciones de compartición para CTI |
| **Puntuación de Confianza** | Valor numérico (0–100 en STIX) que refleja la certeza del productor sobre la atribución maliciosa de un indicador |
| **Fidelidad del Feed** | Tasa histórica de precisión de un feed medido por tasa de verdaderos positivos en detecciones operativas |

## Herramientas y sistemas

- **ThreatConnect TC Exchange**: Agrega 100+ feeds comerciales y OSINT; proporciona playbooks automatizados para el enriquecimiento de IOCs
- **MISP (Plataforma de Compartición de Información Malware)**: Plataforma open-source que soporta STIX/TAXII; ampliamente usada por ISACs y CERTs gubernamentales
- **OpenCTI**: Plataforma open-source con integración nativa de MITRE ATT&CK y visualización basada en gráficos de relaciones
- **Registraed Future**: Feed comercial con puntuación de riesgo impulsada por IA y supervisión en tiempo real del dark web
- **taxii2-client**: Biblioteca Python para operaciones cliente TAXII 2.0/2.1 (instalar mediante `pip install taxii2-client`)
- **PyMISP**: API Python para gestión de feeds MISP y envío de IOCs

## Errores comunes

- **Estalaje de IOC**: IPs y dominios rotan con frecuencia; aplicar IOCs de 1 año de antigüedad genera falsos positivos. Aplica políticas TTL.
- **Falta de contexto**: Bloquear un IOC sin comprender la campaña o adversario asociado puede interrumpir el tráfico legítimo (por ejemplo, IPs de CDN compartidas con actores maliciosos).
- **Sobreposición de feeds sin deduplicación**: Ingesta del mismo IOC de cinco feeds sin deduplicación infla los conteos de indicadores y la complejidad de reglas SIEM.
- **Violación de TLP**: Redistribuir inteligencia clasificada como ROJO fuera de límites autorizados viola acuerdos de compartición y relaciones de confianza.
- **Bloqueo excesivo en indicadores de baja confianza**: Indicadores con puntuación de confianza debajo del 50 deberían activar reglas solo de detección, no bloqueo, para evitar interrupciones operativas.