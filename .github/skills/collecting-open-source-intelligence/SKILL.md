---`r`n---
name: collecting-open-source-intelligence
description: 'Recopila y sintetiza inteligencia de origen abierto (OSINT) sobre actores amenazantes, infraestructura maliciosa y campañas de ataque utilizando fuentes de datos públicamente disponibles, herramientas de reconocimiento pasivo y monitoreo de la red oscura. Use cuando se investigue infraestructura externa de actores amenazantes, realice reconocimiento previo a la participación para evaluaciones rojas autorizadas o enriquezca informes de TI con contexto del adversario disponible públicamente. Se activa para solicitudes que involucren Maltego, Shodan, marco OSINT, SpiderFoot o reconocimiento de infraestructura.

  '
domain: cybersecurity
subdomain: threat-intelligence
tags:
- OSINT
- Maltego
- Shodan
- Recon-ng
- SpiderFoot
- threat-intelligence
- ATT&CK-T1591
- NIST-CSF
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1593.001
- T1589.002
- T1596.002
- T1590
- T1596.001
---`r`n# Recopilación de Inteligencia de Origen Abierto

## Cuándo Usar

Use esta habilidad cuando:
- Investigue infraestructura externa asociada a una campaña de phishing dirigida contra su organización
- Enriquezca perfiles de actores amenazantes con indicadores públicamente observables (datos WHOIS, ASN, certificados SSL)
- Realice descubrimiento autorizado del perímetro de ataque para comprender la exposición externa de su organización

**No use** esta habilidad para escaneos activos contra objetivos sin autorización escrita explícita — la recopilación de OSINT debe permanecer pasiva (sin enviar paquetes a sistemas objetivo) a menos que el alcance permita reconocimiento activo.

## Requisitos Previos

- Licencia CE o comercial de Maltego para análisis basado en gráficos
- Clave API de Shodan (https://shodan.io) para descubrimiento de dispositivos/servicios a nivel global
- Familiaridad con el marco OSINT (https://osintframework.com) para selección de herramientas
- SpiderFoot HX o versión open-source de SpiderFoot para correlación automática de OSINT

## Flujo de Trabajo

### Paso 1: Definir Requisitos de Recopilación

Establezca el requisito de inteligencia (IR) antes de recopilar. Documente:
- Objetivo: grupo de actores amenazantes, dominio malicioso, rango IP o organización
- Requisitos de Inteligencia Prioritaria (PIRs): ¿Qué preguntas específicas deben responderse?
- Autoridad legal: el OSINT pasivo es legal; la exploración activa requiere autorización
- Manejo de datos: clasificación TLP para la inteligencia recopilada

### Paso 2: Investigación de DNS Pasiva y WHOIS

```bash
# Passive DNS via SecurityTrails API
curl "https://api.securitytrails.com/v1/domain/evil-domain.com/dns/a" \
  -H "apikey: YOUR_KEY"

# WHOIS history via ARIN / RIPE
whois -h whois.arin.net evil-domain.com

# Certificate transparency logs (no API key required)
curl "https://crt.sh/?q=%.evil-domain.com&output=json" | jq '.[].name_value'
```

Los registros de transparencia de certificados revelan todos los subdominios de un dominio objetivo, a menudo expone infraestructura de prueba, VPN o interna inadvertidamente hecha pública.

### Paso 3: Mapeo de Infraestructura con Shodan

```python
import shodan

api = shodan.Shodan("YOUR_SHODAN_API_KEY")

# Search for specific C2 framework signatures (Cobalt Strike beacon)
results = api.search('product:"Cobalt Strike" port:443')
for r in results['matches']:
    print(r['ip_str'], r['port'], r['org'], r.get('ssl', {}).get('cert', {}).get('subject', ''))

# Find infrastructure associated with a known threat actor's ASN
results = api.search('asn:AS12345 http.title:"Redirector"')
```

Correlacione resultados de Shodan con DNS pasivo para construir clusters de infraestructura.

### Paso 4: Análisis Gráfico en Maltego

En Maltego, use estas transformaciones integradas para mapeo de infraestructura de actores amenazantes:
1. Comience con un dominio malicioso conocido (Entidad: Domain)
2. Ejecute "To IP Address [DNS]" → identifica IPs de hosting
3. Ejecute "To Shared Hosting" → identifica dominios co-hosteados (potencialmente mismo actor amenazante)
4. Ejecute "To DNS Name [Reverse DNS]" → identifica registros PTR
5. Ejecute "To Whois" → identifica correo electrónico o organización del titular
6. Pivote sobre el correo del titular → "To Domains [Registrant Email]" → expande a todos los dominios registrados con el mismo correo

Las transformaciones de inteligencia cibernética en Maltego (VirusTotal, Shodan, PassiveTotal, URLScan) amplían la cobertura del gráfico.

### Paso 5: Monitoreo de Red Oscura y Sitios de Pegado

Use SpiderFoot HX o búsquedas manuales para:
- Sitios de pegado (Pastebin, Ghostbin): busque credenciales filtradas, IOCs, configuraciones de malware
- Foros de la red oscura: mediante navegador Tor con seguridad operativa adecuada
- GitHub/GitLab: busque credenciales expuestas o cadenas específicas de organización

```bash
# SpiderFoot CLI for automated OSINT
python sf.py -s evil-domain.com -m sfp_shodan,sfp_virustotal,sfp_passivetotal \
  -o TF -R result.json
```

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **OSINT Pasivo** | Recopilación de inteligencia que no envía paquetes a sistemas objetivo — utiliza bases de datos públicas, motores de búsqueda y datos cacheados |
| **PIR** | Requisito de Inteligencia Prioritaria — pregunta específica que la recopilación de inteligencia debe responder, evita la recolección de datos sin foco |
| **Transparencia de Certificados** | Registro público de todos los certificados SSL/TLS emitidos por CA, permite descubrir subdominios mediante crt.sh |
| **Pivoteo** | Usar un punto de datos (IP, correo electrónico, nombre del titular) para descubrir infraestructura o cuentas relacionadas |
| **ASN** | Número de Sistema Autónomo — bloque de direcciones IP bajo una política de enrutamiento única; útil para agrupar infraestructura de actores amenazantes |
| **Dominios Co-hosteados** | Varios dominios que resuelven a la misma IP, potencialmente indicando infraestructura compartida por atacantes |

## Herramientas y Sistemas

- **Maltego**: Plataforma basada en gráficos para análisis de vinculaciones con más de 50 transformaciones de fuentes de datos para análisis de IP, dominio, correo electrónico y redes sociales
- **Shodan**: Base de datos de escáner global con más de 1 mil millones de dispositivos indexados; soporta búsquedas por banners, puertos, certificados SSL y vulnerabilidades
- **SpiderFoot**: Herramienta automática de OSINT con más de 200 módulos que cubren DNS, WHOIS, red oscura, datos de filtraciones y redes sociales
- **Recon-ng**: Marco de OSINT basado en Python con diseño modular para reconocimiento de dominios, correos electrónicos y redes sociales
- **crt.sh**: Motor de búsqueda gratuito de transparencia de certificados para descubrimiento de subdominios y certificados
- **OSINT Framework (osintframework.com)**: Directorio curado de herramientas OSINT organizadas por categoría de inteligencia

## Errores Comunes

- **Dejar huellas digitales**: Visitar un sitio web de actor amenazante o IP consultada en Shodan puede alertar al adversario. Use Tor o VPN con una máquina virtual dedicada para OSINT.
- **Biases de confirmación en análisis gráfico**: Los gráficos de Maltego pueden crear conexiones falsas. Verifique cada pivote independientemente antes de tratarlo como confirmado.
- **Datos obsoletos**: Servicios de privacidad WHOIS y hosting bulletproof rotan con frecuencia. Siempre verifique las fechas de los datos — un DNS pasivo de 6 meses puede ya no ser válido.
- **Sobreconfianza en atribución**: La superposición de infraestructura no garantiza que sea el mismo actor amenazante. Las operaciones falsas intencionalmente comparten indicadores entre grupos.
- **Límites legales**: Algunas herramientas OSINT realizan escaneos activos (escaneo de puertos, obtención de banners). Confirme el comportamiento de la herramienta antes de usarla contra objetivos externos sin autorización.