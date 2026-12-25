---
name: hunting-for-dns-tunneling-with-zeek
description: 'Detecta tunelización DNS y exfiltración de datos por canales encubiertos analizando dns.log de Zeek en busca de consultas de subdominios de alta entropía, volumen excesivo de consultas, longitudes de consulta anormalmente largas y tipos de registros DNS inusuales (TXT/NULL/CNAME). Usar al realizar threat hunting de exfiltración de datos basada en DNS o canales encubiertos C2 en tráfico de red, o al clasificar volúmenes/patrones sospechosos de consultas DNS en registros de Zeek.'
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- dns-tunneling
- zeek
- data-exfiltration
- covert-channel
- mitre-t1071-004
- network-monitoring
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- DNS Traffic Analysis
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
- T1048
---

# Búsqueda de Tunelización DNS con Zeek

## Cuándo Usar

- Al buscar exfiltración de datos a través de canales encubiertos DNS
- Después de que la inteligencia de amenazas indique frameworks C2 basados en DNS dirigidos a tu sector
- Cuando `dns.log` muestre volúmenes de consultas inusualmente altos hacia dominios específicos
- Durante la investigación de presuntos robos de datos cuando no se encuentra exfiltración HTTP/S
- Al monitorear herramientas como iodine, dnscat2, DNSExfiltrator o tunelización DNS-over-HTTPS

## Requisitos Previos

- Zeek desplegado en un TAP de red o puerto SPAN capturando tráfico DNS
- `dns.log` de Zeek con campos completos de consulta y respuesta
- Plataforma SIEM para análisis de `dns.log` (Splunk, Elastic)
- RITA (Real Intelligence Threat Analytics) para análisis DNS automatizado
- Datos de DNS pasivo para contexto histórico de resolución de dominios

## Flujo de Trabajo

1. **Analizar la Distribución de Longitud de Consultas**: La tunelización DNS codifica datos en etiquetas de subdominio, produciendo consultas significativamente más largas de lo normal. Las consultas DNS normales promedian entre 20 y 30 caracteres; las consultas de tunelización suelen superar los 50+ caracteres. Calcular la media y la desviación estándar de las longitudes de consulta por dominio.
2. **Calcular la Entropía de Subdominios**: La tunelización codifica datos mediante Base32/Base64, generando cadenas de subdominio de alta entropía. Calcular la entropía de Shannon de las etiquetas de subdominio; los valores superiores a 3.5 bits/carácter sugieren fuertemente datos codificados.
3. **Contar Subdominios Únicos por Dominio**: Los dominios legítimos tienen relativamente pocos subdominios únicos. La tunelización DNS genera cientos o miles de subdominios únicos bajo un mismo dominio principal.
4. **Monitorear la Distribución de Tipos de Registro DNS**: Los registros TXT, NULL, CNAME y MX pueden transportar más datos que los registros A. Un exceso de consultas TXT hacia un solo dominio indica transferencia de datos vía DNS.
5. **Detectar Alto Volumen de Consultas**: Marcar dominios que reciban más de 100 consultas por hora desde una única fuente, especialmente cuando se combina con alta unicidad de subdominios.
6. **Analizar la Temporización de las Consultas**: Las herramientas de tunelización DNS producen patrones de consulta regulares (beaconing) o en ráfagas (transferencia de datos). Aplicar análisis de frecuencia a las marcas de tiempo de las consultas DNS.
7. **Cruzar Referencias con `conn.log`**: Correlacionar consultas DNS con metadatos de conexión para identificar el proceso o endpoint que genera las consultas sospechosas.
8. **Validar con Inteligencia de Dominios**: Comprobar los dominios sospechosos con datos WHOIS, transparencia de certificados y fuentes de inteligencia de amenazas.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1071.004 | Protocolo de capa de aplicación: DNS |
| T1048.003 | Exfiltración sobre protocolo alternativo: DNS |
| T1572 | Tunelización de protocolo |
| Entropía de Shannon | Medida de aleatoriedad en cadenas de subdominio |
| Zeek dns.log | Metadatos de consulta y respuesta DNS |
| RITA | Detección automatizada de tunelización DNS a partir de registros de Zeek |
| iodine | Herramienta de tunelización IPv4 sobre DNS |
| dnscat2 | Herramienta de comando y control basada en DNS |
| DNSExfiltrator | Herramienta de exfiltración de datos mediante solicitudes DNS |

## Consultas de Detección

### Script de Zeek -- Detección de Túnel DNS
```zeek
@load base/protocols/dns
module DNSTunnel;

export {
    redef enum Notice::Type += { DNSTunnel::Long_DNS_Query };
    const query_length_threshold = 50 &redef;
    const query_count_threshold = 100 &redef;
}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count) {
    if ( |query| > query_length_threshold ) {
        NOTICE([$note=DNSTunnel::Long_DNS_Query,
                $msg=fmt("Long DNS query detected: %s (%d chars)", query, |query|),
                $conn=c]);
    }
}
```

### Splunk -- Indicadores de Tunelización DNS desde Zeek
```spl
index=zeek sourcetype=bro_dns
| rex field=query "(?<subdomain>[^.]+)\.(?<basedomain>[^.]+\.[^.]+)$"
| stats count dc(subdomain) as unique_subs avg(len(query)) as avg_len max(len(query)) as max_len by src basedomain
| where count > 100 AND (unique_subs > 50 OR avg_len > 40)
| sort -unique_subs
```

### Splunk -- Detección de Subdominios de Alta Entropía
```spl
index=zeek sourcetype=bro_dns
| rex field=query "^(?<subdomain>[^.]+)"
| where len(subdomain) > 20
| eval char_count=len(subdomain)
| stats count dc(query) as unique_queries avg(char_count) as avg_sub_len by src query_type_name basedomain
| where unique_queries > 30 AND avg_sub_len > 25
| sort -unique_queries
```

### Análisis con RITA
```bash
rita import /path/to/zeek/logs dataset_name
rita show-dns-fqdn-ips-long dataset_name
rita show-exploded-dns dataset_name
rita show-dns-tunneling dataset_name --csv > dns_tunnel_results.csv
```

## Escenarios Comunes

1. **C2 con dnscat2**: Codifica el tráfico de comando y control en consultas DNS CNAME/TXT con etiquetas de subdominio codificadas en Base64. Produce altos volúmenes de consultas con subdominios largos y de alta entropía.
2. **Túnel IPv4 con iodine**: Crea una interfaz de red virtual que tuneliza todo el tráfico IP a través de DNS. Genera volúmenes masivos de consultas DNS con registros de tipo NULL.
3. **Exfiltración de Datos vía DNS**: Datos sensibles codificados en etiquetas de subdominio (p. ej., `aGVsbG8gd29ybGQ.exfil.attacker.com`), enviados como consultas A o TXT. Cada consulta transporta aproximadamente 63 bytes de datos.
4. **Tunelización DNS-over-HTTPS**: Elude el monitoreo DNS tradicional enviando consultas DNS sobre HTTPS a resolvedores públicos (8.8.8.8, 1.1.1.1), requiriendo inspección TLS para su detección.
5. **Beacon DNS de Cobalt Strike**: Utiliza registros DNS A/TXT para comunicación C2 con esquemas configurables de codificación de subdominios.

## Formato de Salida

```
Hunt ID: TH-DNSTUNNEL-[DATE]-[SEQ]
Source IP: [Internal IP]
Source Host: [Hostname]
Target Domain: [Base domain]
Query Count: [Total queries in window]
Unique Subdomains: [Count]
Avg Query Length: [Characters]
Max Query Length: [Characters]
Subdomain Entropy: [Bits per character]
Primary Record Type: [A/TXT/CNAME/NULL]
Data Volume Estimate: [Bytes exfiltrated]
Risk Level: [Critical/High/Medium/Low]
```
