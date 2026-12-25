---
name: realizacion-de-recopilacion-de-inteligencia-de-fuentes-abiertas
description: La recopilación de Inteligencia de Fuentes Abiertas (OSINT) es la primera fase activa de un ejercicio de red team, donde los operadores recolectan información disponible públicamente sobre la organización objetivo para identificar superficies de ataque
domain: cybersecurity
subdomain: red-teaming
tags:
- red-team
- simulacion-de-adversarios
- mitre-attack
- explotacion
- post-explotacion
- osint
- reconocimiento
nist_csf:
- ID.RA-01
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1190
- T1059
- T1078
- T1592
---
# Realización de recopilación de inteligencia de fuentes abiertas

> **Aviso legal:** Esta habilidad es únicamente para pruebas de seguridad autorizadas y fines educativos. El uso no autorizado contra sistemas que no te pertenecen o para los que no tienes permiso por escrito es ilegal y puede infringir las leyes contra delitos informáticos.

## Descripción general

La recopilación de Inteligencia de Fuentes Abiertas (OSINT) es la primera fase activa de un ejercicio de red team, donde los operadores recolectan información disponible públicamente sobre la organización objetivo para identificar superficies de ataque, posibles blancos de ingeniería social, pilas tecnológicas y exposiciones de credenciales. Un OSINT eficaz orienta directamente las estrategias de acceso inicial y reduce el riesgo operativo.

## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren recopilación de inteligencia de fuentes abiertas
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de red teaming
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Objetivos

- Enumerar la superficie de ataque externa de la organización objetivo (dominios, IP, activos en la nube)
- Identificar empleados y sus roles para campañas de ingeniería social
- Descubrir credenciales filtradas, claves de API y documentos sensibles
- Mapear la pila tecnológica y los proveedores de la organización
- Identificar ubicaciones físicas, distribución de oficinas y detalles de control de acceso
- Construir perfiles de objetivo para el desarrollo de campañas de spearphishing

## Conceptos principales

### Categorías de OSINT

| Categoría | Fuentes | Valor |
|-----------|---------|-------|
| Inteligencia de dominios | Registros DNS, WHOIS, logs CT, enumeración de subdominios | Superficie de ataque de red |
| Inteligencia de personal | LinkedIn, redes sociales, charlas en conferencias, publicaciones | Blancos de ingeniería social |
| Inteligencia de credenciales | Bases de datos de brechas, sitios paste, filtraciones en GitHub | Descubrimiento de credenciales válidas |
| Inteligencia tecnológica | Ofertas de empleo, Wappalyzer, Shodan, Censys | Identificación de vulnerabilidades |
| Inteligencia física | Google Maps, fotos en redes sociales, Glassdoor | Planificación de acceso físico |
| Inteligencia documental | Documentos regulatorios (SEC), documentos públicos, extracción de metadatos | Estructura organizacional |

### Mapeo con MITRE ATT&CK

- **T1595.001** - Active Scanning: Scanning IP Blocks
- **T1595.002** - Active Scanning: Vulnerability Scanning
- **T1592** - Gather Victim Host Information
- **T1589** - Gather Victim Identity Information
- **T1590** - Gather Victim Network Information
- **T1591** - Gather Victim Org Information
- **T1593** - Search Open Websites/Domains
- **T1594** - Search Victim-Owned Websites
- **T1596** - Search Open Technical Databases

## Flujo de trabajo

### Fase 1: Reconocimiento de dominios y redes
1. Realizar consultas WHOIS para los dominios objetivo
2. Enumerar subdominios utilizando registros de Certificate Transparency, fuerza bruta DNS y raspado web
3. Identificar rangos de IP y propiedad de ASN
4. Buscar servicios expuestos usando Shodan/Censys
5. Comprobar depósitos de almacenamiento en la nube (S3, Azure Blob, GCS)
6. Mapear CDN y proveedores de alojamiento

### Fase 2: Inteligencia de personal y redes sociales
1. Enumerar empleados mediante LinkedIn, el sitio web de la empresa y listas de ponentes en conferencias
2. Identificar convenciones de nomenclatura de correos electrónicos
3. Descubrir cuentas personales en redes sociales de objetivos clave
4. Mapear la jerarquía organizacional y la estructura de reporte
5. Identificar personal de TI o seguridad contratado recientemente
6. Revisar presentaciones en conferencias y publicaciones técnicas

### Fase 3: Descubrimiento de credenciales y filtraciones de datos
1. Buscar en bases de datos de brechas (Have I Been Pwned, DeHashed)
2. Revisar sitios paste (Pastebin, GitHub Gists)
3. Buscar en GitHub/GitLab secretos y claves de API filtradas
4. Buscar archivos de configuración y copias de seguridad expuestas
5. Buscar documentos internos filtrados mediante Google dorking

### Fase 4: Identificación de la pila tecnológica
1. Analizar ofertas de empleo en busca de menciones de tecnologías
2. Utilizar Wappalyzer/BuiltWith para la identificación de tecnologías web
3. Comprobar paneles de administración y entornos de desarrollo expuestos
4. Identificar tecnologías de VPN y acceso remoto
5. Mapear servicios en la nube y aplicaciones SaaS

## Herramientas y recursos

| Herramienta | Propósito | Tipo |
|-------------|-----------|------|
| Amass | Enumeración de subdominios y mapeo de red | Código abierto |
| Subfinder | Descubrimiento pasivo de subdominios | Código abierto |
| theHarvester | Recolección de correos, subdominios y nombres | Código abierto |
| Maltego | Análisis visual de vínculos y correlación de datos | Comercial |
| SpiderFoot | Recopilación OSINT automatizada | Código abierto |
| Shodan | Búsqueda de dispositivos conectados a Internet | Comercial |
| Censys | Descubrimiento de activos en Internet | Comercial |
| Recon-ng | Marco de reconocimiento web | Código abierto |
| GitDorker | Escaneo de secretos en GitHub | Código abierto |
| Photon | Rastreador web para OSINT | Código abierto |

## Criterios de validación

- [ ] Lista completa de dominios y subdominios objetivo
- [ ] Lista de empleados con roles y direcciones de correo electrónico
- [ ] Pila tecnológica identificada
- [ ] Evaluación de filtraciones de credenciales completada
- [ ] Mapa de superficie de ataque documentado
- [ ] Informe OSINT compilado para el equipo del ejercicio