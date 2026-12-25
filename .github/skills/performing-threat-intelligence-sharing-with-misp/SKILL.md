---
name: intercambio-de-inteligencia-de-amenazas-con-misp
description: >-
  Utiliza PyMISP (la biblioteca oficial de la API REST de MISP) para crear eventos con
  IOCs estructurados (IPs, dominios, hashes, URLs), enriquecerlos con etiquetas MITRE ATT&CK
  y clústeres de galaxias, gestionar grupos de intercambio y niveles de distribución,
  buscar inteligencia existente y exportar en formato STIX 2.1. Úsese al
  crear, enriquecer o compartir eventos de inteligencia de amenazas en una instancia
  de MISP o al integrar fuentes de IOCs con otras plataformas.
domain: cybersecurity
subdomain: threat-intelligence
tags:
- misp
- pymisp
- inteligencia-amenazas
- intercambio-ioc
- stix
- taxii
- fuentes-amenazas
- intercambio-informacion
nist_csf:
- ID.RA-01
- ID.RA-05
- DE.CM-01
- DE.AE-02
mitre_attack:
- T1591
- T1592
- T1593
- T1589
---
# Realización de intercambio de inteligencia de amenazas con MISP

## Descripción general

MISP (Malware Information Sharing Platform) es una plataforma de código abierto de inteligencia de amenazas diseñada para recopilar, almacenar, distribuir y compartir indicadores de ciberseguridad e información sobre amenazas. PyMISP es la biblioteca oficial de Python para interactuar con instancias de MISP a través de la API REST, permitiendo la creación programática de eventos, gestión de atributos, asignación de etiquetas, asociación de clústeres de galaxias y sincronización de feeds. Esta habilidad cubre el uso de PyMISP para crear eventos con IOCs estructurados (direcciones IP, dominios, hashes de archivo, URLs), enriquecer eventos con etiquetas MITRE ATT&CK, gestionar grupos de intercambio y niveles de distribución, buscar inteligencia existente y exportar en formato STIX 2.1 para interoperabilidad con otras plataformas.


## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren intercambio de inteligencia de amenazas con MISP
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o auditorías programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Instancia de MISP (v2.4+) con acceso a API habilitado
- Python 3.9+ con `pymisp` (`pip install pymisp`)
- Clave de API de MISP (Settings > Auth Keys)
- Comprensión del modelo de datos de MISP (Events, Attributes, Objects, Tags, Galaxies)
- Conocimiento de protocolos de marcado TLP e intercambio

## Pasos

1. Instalar PyMISP: `pip install pymisp`
2. Inicializar la conexión `ExpandedPyMISP(url, key, ssl=True)`
3. Crear un `MISPEvent` con información, nivel de distribución, nivel de amenaza y estado del análisis
4. Agregar atributos mediante `event.add_attribute(type, value)` para IPs, dominios y hashes
5. Aplicar etiquetas TLP y etiquetas de técnicas MITRE ATT&CK
6. Publicar el evento con `misp.publish(event)`
7. Buscar eventos existentes con `misp.search(controller='events', value=..., type_attribute=...)`
8. Habilitar y configurar fuentes de amenazas (feeds) para la ingestión automática de IOCs
9. Exportar eventos en formato STIX 2.1 para intercambio entre plataformas
10. Validar la configuración del grupo de intercambio y los ajustes del servidor de sincronización

## Salida esperada

Un informe JSON que resuma los eventos creados, atributos agregados, etiquetas aplicadas, estado de sincronización de feeds y cualquier coincidencia de correlación con inteligencia existente, junto con los IDs de evento y metadatos de distribución.
