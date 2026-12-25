---
name: deteccion-de-exfiltracion-por-dns-con-zeek
description: Detecta la exfiltración de datos basada en DNS analizando el archivo dns.log de Zeek
  en busca de subdominios de alta entropía, registros TXT/NULL de gran tamaño y volúmenes o patrones
  de consulta anómalos. Úsese al investigar sospechas de tunelización DNS, C2 encubierto sobre DNS
  o exfiltración de datos oculta en consultas DNS en tráfico de red capturado por Zeek.
domain: ciberseguridad
subdomain: seguridad-de-redes
tags:
- exfiltracion-dns
- zeek
- analisis-de-entropia
- caza-de-amenazas
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
- PR.DS-02
mitre_attack:
- T1046
- T1040
- T1557
- T1071
- T1048
---


# Detección de exfiltración por DNS con Zeek

## Descripción general

La tunelización y exfiltración DNS es una técnica utilizada por los atacantes para evadir cortafuegos y controles DLP codificando datos robados en subdominios de consultas DNS. Las consultas DNS legítimas presentan patrones predecibles de entropía y longitud, mientras que las consultas de exfiltración contienen datos codificados con alta entropía de Shannon, etiquetas de subdominio inusualmente largas y grandes volúmenes de subdominios únicos por dominio principal.

Esta habilidad analiza archivos `dns.log` de Zeek (formato TSV) para detectar indicadores de exfiltración. El agente calcula la entropía de Shannon para cada componente de subdominio, identifica consultas que exceden el límite de 63 caracteres por etiqueta DNS, cuenta los subdominios únicos por dominio principal y marca aquellos dominios que superan los umbrales configurables. Estas técnicas detectan herramientas como dnscat2, iodine, dns2tcp e implementaciones personalizadas de tunelización DNS.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar exfiltración por DNS con Zeek
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Python 3.9 o posterior con los módulos `math` y `collections` (biblioteca estándar)
- Archivos `dns.log` de Zeek en formato TSV con encabezados de campo estándar
- Datos de captura de red procesados por Zeek 5.0+ o posterior
- Comprensión de la estructura del protocolo DNS y los tipos de consulta

## Pasos

1. **Analizar encabezados de `dns.log` de Zeek**: Lea el archivo TSV y extraiga la línea de encabezado `#fields` para identificar las posiciones de columna de `ts`, `id.orig_h`, `query`, `qtype_name`, `rcode_name` y `answers`.

2. **Extraer y descomponer consultas**: Para cada consulta DNS, divida el FQDN en etiquetas de subdominio y dominio principal. Omita consultas a dominios seguros conocidos y zonas internas.

3. **Calcular la entropía de Shannon**: Calcule la entropía de información de cada etiqueta de subdominio. Los subdominios legítimos suelen tener una entropía inferior a 3.5, mientras que los datos codificados o cifrados producen una entropía superior a 4.0.

4. **Detectar etiquetas largas**: Marque las etiquetas DNS que superen los 52 caracteres (cercanas al máximo de 63 caracteres). Las etiquetas largas son un indicador fuerte de tunelización de datos.

5. **Contar subdominios únicos por dominio**: Registre cuántos subdominios distintos recibe cada dominio principal. Los dominios con más de 50 subdominios únicos dentro de la ventana de registro son sospechosos.

6. **Identificar anomalías en el volumen de consultas**: Calcule las consultas por minuto por IP de origen y por dominio. Las herramientas de exfiltración generan flujos sostenidos de consultas de alto volumen que difieren de la navegación normal.

7. **Puntuar y clasificar dominios**: Combine la entropía, la longitud de etiqueta, el recuento de unicidad y el volumen de consultas en una puntuación de riesgo compuesta. Clasifique los dominios por puntuación y muestre los más sospechosos.

8. **Generar informe de detección**: Produzca un informe en JSON con los dominios marcados, sus indicadores de evidencia, las IPs de origen y las acciones de respuesta recomendadas.

## Salida esperada

```json
{
  "analysis_summary": {
    "total_queries_analyzed": 145832,
    "unique_domains": 3421,
    "flagged_domains": 3,
    "entropy_threshold": 3.5
  },
  "flagged_domains": [
    {
      "domain": "data.evil-c2.com",
      "unique_subdomains": 892,
      "avg_entropy": 4.72,
      "max_label_length": 61,
      "source_ips": ["10.0.1.45"],
      "risk_score": 9.4,
      "indicators": ["high_entropy", "long_labels", "high_subdomain_count"]
    }
  ]
}
```
