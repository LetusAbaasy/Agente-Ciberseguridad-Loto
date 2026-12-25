---
name: hunting-for-dns-based-persistence
description: 'Busca mecanismos de persistencia basados en DNS como secuestro de DNS, registros CNAME colgantes que permiten la toma de control de subdominios, abuso de DNS comodín (wildcard) y cambios no autorizados de zona o delegación NS, utilizando historial de DNS pasivo (API de SecurityTrails), registros de auditoría de Route53/Azure DNS/Cloudflare y análisis de transferencias de zona. Usar al investigar presuntos secuestros de DNS o tomas de control de subdominios, o al buscar manipulación de registros DNS que persista tras rotaciones de credenciales y reinstalaciones de endpoints.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- dns
- persistence
- threat-hunting
- passive-dns
- dns-hijacking
- subdomain-takeover
- securitytrails
nist_csf:
- DE.CM-01
- DE.AE-02
- DE.AE-07
- ID.RA-05
mitre_attack:
- T1046
- T1057
- T1082
- T1083
- T1547
---

# Búsqueda de Persistencia Basada en DNS

## Descripción General

Los atacantes establecen persistencia basada en DNS secuestrando registros DNS, creando subdominios no autorizados, abusando de entradas DNS comodín (*wildcard*) o modificando delegaciones NS para redirigir el tráfico a través de infraestructura controlada por el atacante. Estas técnicas sobreviven a rotaciones de credenciales, reimagen de endpoints y remediaciones tradicionales porque los cambios de DNS persisten independientemente de los hosts comprometidos. La detección requiere análisis histórico de DNS pasivo, auditoría de archivos de zona y monitoreo de modificaciones de registros no autorizadas. Esta habilidad cubre metodologías de búsqueda utilizando la API de DNS pasivo de SecurityTrails, registros de auditoría DNS de Route53/Azure DNS/Cloudflare y análisis de transferencias de zona.


## Cuándo Usar

- Al investigar incidentes de seguridad que requieran búsqueda de persistencia basada en DNS
- Al construir reglas de detección o consultas de threat hunting para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos Previos

- Clave de API de SecurityTrails (el nivel gratuito ofrece 50 consultas/mes)
- Acceso a registros de auditoría del proveedor DNS (Route53, Azure DNS, Cloudflare o DNS local)
- Python 3.9+ con la biblioteca `requests`
- Acceso a archivos de zona DNS o capacidad AXFR para zonas internas
- Línea base histórica de DNS para comparación

## Pasos

### Paso 1: Establecer Línea Base de Registros DNS

Exportar los registros actuales de zona DNS y establecer una línea base para todos los registros autorizados A, AAAA, CNAME, MX, NS y TXT.

### Paso 2: Consultar Historial de DNS Pasivo

Usar la API de SecurityTrails para recuperar registros DNS históricos e identificar cambios no autorizados, nuevos subdominios y registros CNAME que apunten a servicios dados de baja (*dangling CNAMEs*).

### Paso 3: Detectar Anomalías

Comparar los registros actuales con la línea base para identificar modificaciones no autorizadas, registros comodín que resuelvan todos los subdominios, cambios en la delegación NS y secuestro de registros MX.

### Paso 4: Investigar Hallazgos

Correlacionar anomalías de DNS con fuentes de inteligencia de amenazas, verificar los destinos de resolución frente a infraestructura maliciosa conocida y validar la propiedad de los registros.

## Salida Esperada

Informe JSON que enumere las anomalías DNS con tipo de registro, cambios históricos, severidad de riesgo y recomendaciones de remediación para cada hallazgo.
