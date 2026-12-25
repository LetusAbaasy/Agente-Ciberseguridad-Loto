---`r`n---
name: conducting-external-reconnaissance-with-osint
description: Realizar reconocimiento externo utilizando técnicas de OSINT para mapear la superficie de ataque de una organización sin tocar los sistemas objetivo, recopilando registros DNS, logs de certificados transparentes, resultados de búsqueda, redes sociales, repositorios de código y bases de datos de brechas en un perfil del objetivo. Utilice esto durante la fase pasiva de recolección de información de un pentest, mapeo externo o para recopilar inteligencia de empleados/correo electrónico para una campaña de ingeniería social.
domain: cybersecurity
subdomain: penetration-testing
tags:
- OSINT
- reconnaissance
- attack-surface
- footprinting
- passive-recon
nist_csf:
- ID.RA-01
- ID.RA-06
- GV.OV-02
- DE.AE-07
mitre_attack:
- T1595
- T1592
- T1589
- T1590
---`r`n# Realizar Reconocimiento Externo con OSINT

## Cuándo Usarlo

- Durante la fase inicial de reconocimiento de un pentest para recopilar inteligencia antes del escaneo activo
- Mapear la superficie de ataque externa de una organización para identificar activos desconocidos o de IT sombra
- Recopilar información de empleados, formatos de correo y estructura organizacional para campañas de ingeniería social
- Identificar credenciales expuestas, datos filtrados o documentos sensibles publicados en internet
- Delimitar el alcance del huella digital de una organización antes de una operación de red team

**No usar** para acoso, hostigamiento o vigilancia no autorizada de individuos. La recolección de OSINT debe realizarse dentro del alcance de un compromiso autorizado y cumplir con las leyes aplicables de privacidad (GDPR, CCPA).

## Requisitos Previos

- Autorización escrita para realizar reconocimiento contra la organización objetivo
- Estación de trabajo dedicada con VPN o Tor para consultas anonimizadas cuando sea necesario
- Herramientas del marco OSINT instaladas: Amass, theHarvester, Shodan CLI, Recon-ng, SpiderFoot
- Claves API para Shodan, Censys, SecurityTrails, Hunter.io, VirusTotal y GitHub para resultados mejorados
- Correos electrónicos desechables para acceder a servicios que requieren registro durante la investigación

## Flujo de Trabajo

### Paso 1: Enumeración de Dominios y DNS

Enumerar todos los dominios, subdominios y registros DNS asociados con el objetivo:

- **Identificación del dominio raíz**: Comenzar con el dominio principal e identificar todos los dominios relacionados mediante búsquedas inversas WHOIS por nombre de registrante, correo electrónico y organización usando `whoxy.com` o `domaintools.com`
- **Enumeración de subdominios**: Ejecutar múltiples herramientas para cobertura completa:
  - `amass enum -passive -d target.com -o amass_subs.txt` para descubrimiento pasivo de subdominios desde más de 40 fuentes de datos
  - `subfinder -d target.com -all -o subfinder_subs.txt` para enumeración pasiva rápida
  - `crt.sh` consultas a registros de certificados transparentes: `curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u`
- **Análisis de registros DNS**: Consultar todos los tipos de registro: `dig target.com ANY`, verificar registros SPF, DKIM, DMARC que revelan infraestructura de correo y enumerar registros MX para identificar proveedores de correo
- **Intento de transferencia de zona**: `dig axfr @ns1.target.com target.com` para comprobar servidores DNS mal configurados
- **Consolidación de resultados**: Fusionar, deduplicar y resolver todos los subdominios descubiertos a direcciones IP. Mapear direcciones IP a ASN y proveedores de hosting.

### Paso 2: Descubrimiento de Infraestructura y Servicios

Identificar infraestructura expuesta en internet sin escanear directamente sistemas objetivo:

- **Shodan**: `shodan search "ssl.cert.subject.cn:target.com"` para encontrar todos los servicios expuestos en internet con certificados TLS para el dominio objetivo. También buscar por nombre de organización e intervalos IP.
- **Censys**: Buscar rangos IP y certificados TLS del objetivo para identificar servicios, tecnologías y posibles vulnerabilidades indexadas desde escaneo global
- **Descubrimiento de activos en la nube**: Verificar buckets S3 (`target-com`, `target-backup`, `target-dev`), Azure Blob storage (`target.blob.core.windows.net`) y GCP storage usando herramientas como `cloud_enum`
- **Identificación de WAF y CDN**: Usar `wafw00f target.com` para identificar firewalls de aplicaciones web y proveedores de CDN que pueden ocultar la IP del servidor origen
- **Datos históricos**: Utilizar Wayback Machine (`web.archive.org`) para encontrar páginas eliminadas, versiones antiguas de aplicaciones y endpoints olvidados

### Paso 3: Inteligencia de Correo Electrónico y Personal

Recopilar información de empleados y direcciones de correo para preparación de ingeniería social:

- **Recolección de correos**: `theHarvester -d target.com -b all -f harvest_results.html` para recoger correos desde motores de búsqueda, LinkedIn y fuentes de datos
- **Identificación del formato de correo**: Usar `hunter.io` para determinar el formato de correo (first.last, flast, firstl) y verificar su entrega
- **Reconocimiento en LinkedIn**: Identificar empleados por departamento, especialmente administradores IT, miembros del equipo de seguridad y ejecutivos. Anotar tecnologías mencionadas en ofertas de trabajo y perfiles personales.
- **Gráfico organizacional**: Construir un gráfico organizacional a partir de datos de LinkedIn para comprender estructuras jerárquicas, identificar personal clave y mapear departamentos
- **Análisis de redes sociales**: Revisar perfiles de redes sociales de empleados para información sobre herramientas internas, tecnologías, ubicaciones de oficina, fotos de badge y prácticas de seguridad
- **Ofertas de trabajo**: Analizar ofertas actuales e históricas en la página de carrera de la empresa y foros de empleo para detalles del stack tecnológico, herramientas e infraestructura

### Paso 4: Análisis de Credenciales y Fugas de Datos

Buscar credenciales expuestas y datos sensibles:

- **Bases de datos de brechas**: Verificar API de `haveibeenpwned.com` para direcciones de correo electrónico comprometidas asociadas con el dominio objetivo
- **Sitios de paste**: Buscar en Pastebin, GitHub Gists y sitios similares por credenciales filtradas, archivos de configuración o documentos internos
- **Repositorios de código**: Buscar en GitHub, GitLab y Bitbucket para:
  - `org:target "password"`, `org:target "api_key"`, `org:target "secret"`
  - Usar `trufflehog` o `gitleaks` para escaneo automático de secretos a través de repositorios públicos del objetivo
- **Metadatos de documentos**: Descargar documentos públicamente disponibles (PDF, DOCX, XLSX) desde el sitio web del objetivo y extraer metadatos usando `exiftool` para revelar nombres de usuarios internos, versiones de software, impresoras y rutas de archivos
- **Búsqueda avanzada en Google**: Usar operadores de búsqueda específicos:
  - `site:target.com filetype:pdf` para documentos públicos
  - `site:target.com inurl:admin` para paneles administrativos
  - `site:target.com "index of /"` para listados de directorios
  - `site:pastebin.com "target.com"` para menciones en sitios de paste

### Paso 5: Profilado del Stack Tecnológico

Identificar tecnologías, frameworks y servicios utilizados por el objetivo:

- **Huella web**: Usar `whatweb target.com` o extensión Wappalyzer para identificar CMS, frameworks, bibliotecas JavaScript, análisis y software de servidor
- **Análisis SSL/TLS**: `sslyze target.com` o `testssl.sh target.com` para identificar suites de cifrado, versiones de protocolo, detalles del certificado y debilidades criptográficas
- **Análisis de JavaScript**: Descargar y revisar archivos JavaScript para identificadores de frameworks, endpoints API, nombres de host internos y cadenas de versión
- **Identificación de servicios mediante DNS**: Revisar registros TXT para proveedores de servicio (por ejemplo, `v=spf1 include:_spf.google.com` indica Google Workspace, `MS=msXXXXXX` indica Microsoft 365)
- **Análisis de aplicaciones móviles**: Descargar las aplicaciones móviles del objetivo desde tiendas de apps y analizar con `apktool` (Android) o `frida` para URLs hardcoded, endpoints API y credenciales incrustadas

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **OSINT** | Inteligencia de Fuentes Abiertas; inteligencia recolectada desde fuentes públicamente accesibles incluyendo sitios web, redes sociales, registros públicos y datos gubernamentales |
| **Reconocimiento Pasivo** | Recolección de información sin interactuar directamente con sistemas objetivo, dejando huella nula en los logs del objetivo |
| **Reconocimiento Activo** | Recolección de información que implica interacción directa con sistemas objetivo (escaneo, probar) y puede ser registrada |
| **Certificados Transparentes** | Registros públicos de certificados TLS emitidos por autoridades de certificación, consultables para descubrir subdominios e infraestructura |
| **Superficie de Ataque** | La suma total de todos los puntos donde un usuario no autorizado puede intentar ingresar o extraer datos de un entorno |
| **Búsqueda Avanzada en Google (Google Dorking)** | Uso de operadores avanzados de búsqueda de Google para encontrar información sensible indexada por motores de búsqueda que no estaba destinada a ser pública |
| **IT Sombra** | Sistemas y servicios tecnológicos desplegados por empleados o departamentos sin el conocimiento ni aprobación del departamento IT |

## Herramientas y Sistemas

- **Amass (OWASP)**: Herramienta completa de enumeración de subdominios que combina fuentes pasivas, fuerza bruta DNS y análisis de registros de certificados transparentes
- **Shodan**: Base de datos de escaneo global de internet que indexa servicios, banners y metadatos para dispositivos conectados a internet, buscable por IP, dominio o organización
- **theHarvester**: Herramienta OSINT para recopilar correos electrónicos, subdominios, hosts, nombres de empleados y puertos abiertos desde fuentes públicas
- **SpiderFoot**: Plataforma automatizada de recolección OSINT que consulta más de 200 fuentes de datos y correlaciona hallazgos en un gráfico unificado
- **Recon-ng**: Marco modular de reconocimiento web con backend de base de datos para organizar y cruzar referencias de inteligencia descubierta

## Escenarios Comunes

### Escenario: Reconocimiento Pre-Engagement para una Ejecución de Red Team

**Contexto**: Una empresa tecnológica ha contratado una evaluación de red team. Antes del inicio de pruebas activas, el equipo realiza reconocimiento pasivo OSINT para mapear la superficie de ataque e identificar puntos de entrada potenciales. El objetivo es una empresa SaaS con 500 empleados y dominio principal techcorp.io.

**Enfoque**:
1. Enumerar 147 subdominios mediante Amass y crt.sh, incluyendo staging.techcorp.io, jenkins.techcorp.io y vpn.techcorp.io
2. Shodan revela una instancia olvidada de Elasticsearch en el puerto 9200 con autenticación no expuesta a internet
3. theHarvester recopila 89 direcciones de correo electrónico de empleados, revelando el formato first.last@techcorp.io
4. Búsqueda en GitHub descubre un repositorio público de un ex desarrollador que contiene un archivo `.env` con claves de acceso AWS
5. Análisis en LinkedIn revela que la empresa utiliza Okta para SSO, Jira para gestión de proyectos y AWS para hosting
6. Búsqueda avanzada en Google encuentra una lista de directorios en docs.techcorp.io expuesta que muestra diagramas de arquitectura internos
7. Compilar toda la inteligencia en un informe de reconocimiento que alimenta directamente las fases de modelado de amenazas y planificación de ataques

**Errores Comunes**:
- Depender de una sola herramienta de enumeración de subdominios y perder activos encontrados por otras herramientas usando fuentes diferentes
- No verificar servicios en la nube (S3, Azure Blob, GCP) para buckets accesibles públicamente
- No buscar credenciales en repositorios de código público, que frecuentemente proporcionan acceso inmediato
- Realizar escaneos activos (escaneo de puertos, escaneo de vulnerabilidades) durante una fase que debería ser solo pasiva