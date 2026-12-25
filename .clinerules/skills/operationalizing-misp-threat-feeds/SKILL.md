---
name: operacionalizar-feeds-de-amenazas-misp
description: Despliega MISP, habilita y almacena en caché feeds de amenazas curados
  (CIRCL, abuse.ch, Feodo Tracker), aplica warninglists para suprimir falsos positivos,
  consulta indicadores con PyMISP y exporta atributos como reglas de detección autogeneradas
  para Suricata/Sigma/Wazuh. Úsalo al madurar una instancia de MISP para impulsar
  activamente la detección, curar feeds de amenazas con controles de calidad o automatizar
  pipelines de IOC a detección para el SIEM/IDS.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- inteligencia-de-amenazas
- misp
- pymisp
- feeds-de-amenazas
- ioc
- suricata
- sigma
- ingenieria-de-deteccion
nist_csf:
- ID.RA-02
mitre_attack:
- T1589
---

# Operacionalización de feeds de amenazas MISP

> **Nota:** Esta habilidad cubre una plataforma defensiva de inteligencia de amenazas. Maneja la inteligencia ingerida de acuerdo con su clasificación Traffic Light Protocol (TLP) y tus acuerdos de intercambio. Trata los IOC ingeridos como potencialmente sensibles.

## Descripción general

MISP (Malware Information Sharing Platform) es la plataforma de inteligencia de amenazas de código abierto de facto para almacenar, correlacionar y compartir indicadores estructurados (IOC), eventos, galaxias (conocimiento sobre actores de amenazas y técnicas) y objetos. Ejecutar una instancia de MISP es solo el primer paso; el verdadero valor surge al *operacionalizarla*: curar feeds de alta calidad, suprimir falsos positivos con warninglists y enviar los IOC resultantes a las herramientas de detección para que la inteligencia impulse el bloqueo y las alertas reales.

Un feed en MISP es una fuente remota (otra instancia de MISP, una lista CSV/texto libre o una colección estructurada) que puedes **habilitar** y opcionalmente **almacenar en caché**. El almacenamiento en caché carga los IOC del feed en la caché respaldada por Redis de la instancia, de modo que los valores puedan correlacionarse y consultarse en tiempo real (por ejemplo, un SIEM preguntando "¿has visto este dominio?") sin importar cada evento completo. La curación es fundamental: habilitar todos los feeds públicos genera ruido y falsos positivos, por lo que seleccionas feeds confiables (CIRCL OSINT, abuse.ch, Feodo Tracker, etc.), aplicas **warninglists** (rangos conocidos como benignos como RFC1918, sitios principales de Alexa/Tranco, resolvedores DNS públicos) para marcar indicadores no accionables y usas taxonomías/etiquetas (TLP, confianza) para acotar lo que se exporta.

El valor para la ingeniería de detección proviene de los formatos de exportación de MISP y de PyMISP. MISP puede renderizar atributos coincidentes directamente como reglas de **Suricata** y **Snort** mediante la API REST, y PyMISP te permite automatizar la extracción de IOC recientes para generar reglas **Sigma** y listas CDB / reglas de **Wazuh** de forma programada. Esta habilidad recorre el ciclo de vida completo: habilitación y caché de feeds, reducción de falsos positivos con warninglists, búsqueda con PyMISP y generación automatizada de detecciones para Suricata, Sigma y Wazuh.

## Cuándo utilizarlo

- Al desplegar o madurar una instancia de MISP para convertirla en una fuente activa de detección, no solo un repositorio.
- Al curar y almacenar en caché feeds públicos o comerciales de amenazas con controles de calidad.
- Al reducir falsos positivos de IOC con warninglists antes de que lleguen al SIEM/IDS.
- Al automatizar la generación de detecciones para Suricata/Sigma/Wazuh a partir de atributos de MISP.
- Al integrar MISP con un SOC para que las consultas de DNS/IP/hash puedan enriquecerse con inteligencia actualizada.

## Requisitos previos

- Una instancia de MISP en ejecución (las imágenes de contenedor mantenidas son la vía más rápida):
  ```bash
  git clone https://github.com/MISP/misp-docker.git
  cd misp-docker && cp template.env .env
  docker compose up -d
  # Web UI on https://localhost; default admin: admin@admin.test / admin
  ```
- Una **clave de autenticación (Auth Key)** de MISP (UI: Administration -> List Auth Keys -> Add).
- PyMISP:
  ```bash
  pip install pymisp
  ```
- Herramientas de detección objetivo accesibles: Suricata, un toolchain de Sigma (`pip install sigma-cli`) y/o un manager de Wazuh.

## Objetivos

- Habilitar y almacenar en caché feeds de amenazas curados en MISP.
- Aplicar warninglists para suprimir indicadores conocidos como benignos o no accionables.
- Autenticarse y consultar MISP con PyMISP para extraer IOC recientes y filtrados.
- Exportar atributos coincidentes como reglas de Suricata/Snort mediante la API REST.
- Generar reglas Sigma y listas CDB de Wazuh a partir de atributos de MISP de forma programada.
- Validar que las detecciones generadas se carguen y se disparen en la herramienta objetivo.

## Mapeo a MITRE ATT&CK

| ID de técnica | Nombre de la técnica | Relevancia |
|--------------|----------------|-----------|
| T1589 | Gather Victim Identity Information | Los feeds capturan indicadores de reconocimiento del adversario; operacionalizarlos detecta y contextualiza dicha actividad. |
| T1071.001 | Application Layer Protocol: Web Protocols | Los IOC de dominios/URL de C2 provenientes de feeds se convierten en detecciones Suricata/Sigma para HTTP(S) malicioso. |
| T1071.004 | Application Layer Protocol: DNS | Los IOC de dominios maliciosos alimentan la detección basada en DNS (Wazuh/Suricata). |
| T1105 | Ingress Tool Transfer | Los IOC de hashes de archivos de los feeds detectan la entrega conocida de payloads maliciosos. |

## Flujo de trabajo

### 1. Agregar y habilitar un feed

Registra una fuente confiable y actívala.

```python
# add_feed.py (PyMISP) — register the CIRCL OSINT feed
from pymisp import PyMISP, MISPFeed
misp = PyMISP("https://localhost", "YOUR_AUTH_KEY", ssl=False)
feed = MISPFeed()
feed.name = "CIRCL OSINT Feed"
feed.provider = "CIRCL"
feed.url = "https://www.circl.lu/doc/misp/feed-osint"
feed.source_format = "misp"
feed.input_source = "network"
feed.enabled = True
print(misp.add_feed(feed, pythonify=True))
```

### 2. Almacenar en caché los feeds habilitados para correlación en tiempo real

El almacenamiento en caché carga los IOC del feed en Redis para que las búsquedas sean instantáneas.

```python
# Cache all enabled feeds (equivalent to "Enable caching" in the UI)
print(misp.cache_all_feeds())
# Or fetch a single feed's events into the instance by feed id:
print(misp.fetch_feed(1))
```

### 3. Habilitar warninglists para reducir falsos positivos

Activa las listas de elementos conocidos como benignos para marcar indicadores no accionables.

```python
# Enable the common false-positive warninglists
for wl in misp.warninglists(pythonify=True):
    if wl.name in ("List of RFC 1918 CIDR blocks",
                   "Top 1000 website from Cisco Umbrella",
                   "List of known public DNS resolvers"):
        misp.toggle_warninglist(warninglist_id=wl.id, force_enable=True)
```

### 4. Autenticarse y buscar IOC recientes

Extrae únicamente atributos publicados recientemente, acotados por TLP y marcados con `to_ids`.

```python
from pymisp import PyMISP
misp = PyMISP("https://localhost", "YOUR_AUTH_KEY", ssl=False)
# Only export attributes flagged to_ids=1, published, last 7 days, IP/domain/url/hash
attrs = misp.search(
    controller="attributes",
    type_attribute=["ip-dst", "domain", "url", "md5", "sha256"],
    to_ids=True, published=True, last="7d",
    enforce_warninglist=True,   # drop warninglisted (known-good) values
    pythonify=True,
)
print(f"{len(attrs)} actionable IOCs")
```

### 5. Exportar reglas Suricata/Snort mediante la API REST

MISP renderiza los atributos coincidentes directamente como reglas IDS.

```bash
# Suricata rules for all to_ids network IOCs (NIDS export)
curl -s -k -H "Authorization: YOUR_AUTH_KEY" -H "Accept: application/json" \
  "https://localhost/attributes/restSearch/returnFormat:suricata/to_ids:1/type:domain%7Cip-dst%7Curl" \
  -o misp_suricata.rules

# Snort equivalent
curl -s -k -H "Authorization: YOUR_AUTH_KEY" -H "Accept: application/json" \
  "https://localhost/attributes/restSearch/returnFormat:snort/to_ids:1" -o misp_snort.rules
```

### 6. Desplegar las reglas de Suricata

Carga y recarga las reglas.

```bash
cp misp_suricata.rules /etc/suricata/rules/
suricata -T -c /etc/suricata/suricata.yaml   # validate config + rules
suricatasc -c reload-rules                    # hot reload
```

### 7. Generar listas CDB de Wazuh a partir de IOC

Convierte dominios e IP de MISP en una lista de búsqueda CDB de Wazuh referenciada por una regla.

```python
# Build a Wazuh CDB list (key:value per line) from the searched attributes
with open("misp_iocs.cdb", "w") as fh:
    for a in attrs:
        if a.type in ("domain", "ip-dst"):
            fh.write(f"{a.value}:\n")
# On the Wazuh manager: place under /var/ossec/etc/lists/, reference in ossec.conf:
#   <list>etc/lists/misp_iocs</list>
# then compile and restart:
#   /var/ossec/bin/wazuh-control restart
```

### 8. Generar reglas Sigma a partir de inteligencia de MISP

Emite una regla Sigma que coincida con los dominios exportados.

```python
import yaml
domains = [a.value for a in attrs if a.type == "domain"]
sigma = {
    "title": "MISP feed malicious domain contact",
    "status": "experimental",
    "logsource": {"category": "dns"},
    "detection": {"selection": {"query|contains": domains}, "condition": "selection"},
    "level": "high",
    "tags": ["attack.command_and_control", "attack.t1071.004"],
}
with open("misp_domains.yml", "w") as fh:
    yaml.safe_dump(sigma, fh, sort_keys=False)
```

### 9. Convertir y desplegar Sigma en tu backend SIEM

Usa `sigma-cli` para compilar al backend objetivo (Splunk, Elastic, etc.).

```bash
sigma convert -t splunk -p splunk_windows misp_domains.yml > misp_domains.spl
sigma convert -t elasticsearch misp_domains.yml > misp_domains.eql
```

### 10. Programar el pipeline y ejecutar el asistente incluido

`agent.py` consulta MISP y escribe los artefactos de Suricata/Sigma/Wazuh en una sola pasada; prográmalo mediante cron.

```bash
python scripts/agent.py --url https://localhost --key YOUR_AUTH_KEY \
  --last 7d --outdir ./detections --insecure
# crontab: 0 * * * * /usr/bin/python /path/scripts/agent.py ... >> /var/log/misp_pipeline.log 2>&1
```

## Herramientas y recursos

| Herramienta | Propósito | Origen |
|------|---------|--------|
| MISP | Plataforma de inteligencia de amenazas | https://www.misp-project.org/ |
| misp-docker | Despliegue mantenido en contenedores | https://github.com/MISP/misp-docker |
| PyMISP | Cliente Python para la API REST de MISP | https://github.com/MISP/PyMISP |
| MISP warninglists | Listas de elementos conocidos como benignos para reducir FP | https://github.com/MISP/misp-warninglists |
| Documentación de automatización de MISP | API REST + formatos de exportación | https://www.circl.lu/doc/misp/automation/ |
| sigma-cli | Conversión de reglas Sigma | https://github.com/SigmaHQ/sigma-cli |
| Listas CDB de Wazuh | Listas de búsqueda de IOC para Wazuh | https://documentation.wazuh.com/ |

## Criterios de validación

- [ ] Instancia de MISP accesible y clave de autenticación (Auth Key) creada.
- [ ] Al menos un feed confiable habilitado y almacenado en caché.
- [ ] Warninglists relevantes habilitadas y `enforce_warninglist` aplicado en las búsquedas.
- [ ] La búsqueda con PyMISP devuelve IOC filtrados, con `to_ids` y sin coincidencias en warninglists.
- [ ] Reglas Suricata/Snort exportadas vía REST y validadas con `suricata -T`.
- [ ] Lista CDB de Wazuh generada y cargada por el manager.
- [ ] Regla Sigma generada y convertida al backend SIEM.
- [ ] Confirmado que las detecciones generadas se cargan (y se disparan ante un IOC de prueba).
- [ ] Pipeline programado y registrando logs correctamente.
