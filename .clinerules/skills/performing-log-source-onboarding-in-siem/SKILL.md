---
name: realizacion-de-incorporacion-de-fuentes-de-logs-en-siem
description: Realiza la incorporación estructurada de fuentes de registros en plataformas SIEM (Splunk, Elastic, Sentinel, QRadar o similares) priorizando las fuentes mediante un marco de valor por niveles, configurando recolectores, construyendo analizadores (parsers), normalizando campos a un esquema común (p. ej., CIM) y validando la calidad de los datos. Úsalo al planificar o ejecutar la integración de nuevas fuentes de logs —como Active Directory, firewalls, EDR, VPN, DNS o registros de auditoría en la nube— en un SIEM para monitoreo y detección de seguridad.
domain: cybersecurity
subdomain: soc-operations
tags:
- siem
- incorporacion-de-logs
- gestion-de-logs
- ingesta-de-datos
- parsing
- normalizacion
- soc
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1685.002
- T1685.005
- T1566
---

# Realización de incorporación de fuentes de logs en SIEM

## Descripción general

La incorporación de fuentes de logs (onboarding) es el proceso sistemático de integrar nuevas fuentes de datos en una plataforma SIEM para habilitar el monitoreo y la detección de seguridad. Una incorporación adecuada requiere planificar las fuentes de datos, configurar agentes de recolección, construir parsers, normalizar campos a un esquema común y validar la calidad de los datos. Según el UK NCSC, la incorporación debe priorizar las fuentes de registros que aporten el mayor valor de seguridad en relación con su costo de ingesta.

## Cuándo usar

- Al realizar evaluaciones de seguridad que involucren la incorporación de fuentes de logs en un SIEM
- Al seguir procedimientos de respuesta ante incidentes para eventos de seguridad relacionados
- Al ejecutar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Plataforma SIEM desplegada (Splunk, Elastic, Sentinel, QRadar o similar)
- Acceso de red desde los sistemas de origen hacia los recolectores del SIEM
- Acceso administrativo en los sistemas de origen para la instalación de agentes
- Documentación del modelo común de información (CIM) o esquema equivalente
- Aprobación de gestión de cambios para modificaciones en sistemas de producción

## Marco de priorización de fuentes de logs

### Nivel 1 - Crítico (incorporar primero)

| Fuente | Tipo de log | Valor de seguridad |
|--------|-------------|--------------------|
| Active Directory | Registros de eventos de seguridad | Autenticación, escalada de privilegios |
| Firewalls | Registros de tráfico | Acceso de red, detección de C2 |
| EDR/AV | Alertas de endpoint | Malware, ejecución de procesos |
| VPN/Acceso remoto | Registros de conexión | Acceso no autorizado |
| Servidores DNS | Registros de consultas | Beaconing C2, exfiltración de datos |
| Pasarela de correo | Registros de seguridad de correo | Phishing, BEC |

### Nivel 2 - Alta prioridad

| Fuente | Tipo de log | Valor de seguridad |
|--------|-------------|--------------------|
| Proxy web | Registros HTTP/HTTPS | Ataques web, exfiltración de datos |
| Plataformas cloud (AWS/Azure/GCP) | Registros de auditoría | Postura de seguridad en la nube |
| Servidores de bases de datos | Registros de auditoría/consultas | Acceso a datos, inyección SQL |
| DHCP/IPAM | Asignación de direcciones | Seguimiento de activos |
| Servidores de archivos | Registros de acceso | Monitoreo de acceso a datos |

### Nivel 3 - Estándar

| Fuente | Tipo de log | Valor de seguridad |
|--------|-------------|--------------------|
| Servidores de aplicaciones | Registros de aplicación | Ataques a nivel de aplicación |
| Servidores de impresión | Registros de impresión | Prevención de pérdida de datos |
| Tarjetas/acceso físico | Registros de acceso | Correlación de seguridad física |
| Dispositivos de red (switches/routers) | Syslog | Anomalías de red |

## Proceso de incorporación

### Paso 1: Descubrimiento y evaluación

```
1. Identify the log source:
   - System type and version
   - Log format (syslog, CEF, JSON, Windows Events, etc.)
   - Log volume estimate (EPS - events per second)
   - Network location and firewall requirements

2. Assess security value:
   - What threats can this source help detect?
   - Which MITRE ATT&CK techniques does it cover?
   - Is there an existing SIEM parser?

3. Estimate ingestion cost:
   - Daily volume in GB
   - License impact (per-GB or per-EPS pricing)
   - Storage retention requirements
```

### Paso 2: Configurar la recolección de registros

#### Recolección basada en syslog (firewalls, dispositivos de red)

```conf
# rsyslog configuration for receiving syslog
# /etc/rsyslog.d/10-siem-collection.conf

# UDP reception
module(load="imudp")
input(type="imudp" port="514" ruleset="siem_forwarding")

# TCP reception
module(load="imtcp")
input(type="imtcp" port="514" ruleset="siem_forwarding")

# TLS reception
module(load="imtcp" StreamDriver.AuthMode="x509/name"
       StreamDriver.Mode="1" StreamDriver.Name="gtls")
input(type="imtcp" port="6514" ruleset="siem_forwarding")

ruleset(name="siem_forwarding") {
    # Forward to SIEM
    action(type="omfwd" target="siem.company.com" port="9514"
           protocol="tcp" queue.type="LinkedList"
           queue.filename="siem_fwd" queue.maxdiskspace="1g"
           queue.saveonshutdown="on" action.resumeRetryCount="-1")
}
```

#### Recolección de eventos de Windows (Splunk Universal Forwarder)

```conf
# inputs.conf on Splunk Universal Forwarder
[WinEventLog://Security]
disabled = 0
index = wineventlog
sourcetype = WinEventLog:Security
evt_resolve_ad_obj = 1
checkpointInterval = 5

[WinEventLog://System]
disabled = 0
index = wineventlog
sourcetype = WinEventLog:System

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = wineventlog
sourcetype = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
renderXml = true

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
index = wineventlog
sourcetype = XmlWinEventLog:Microsoft-Windows-PowerShell/Operational
```

#### Recolección de registros en la nube (AWS CloudTrail)

```json
{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "CloudTrailToSIEM": {
      "Type": "AWS::CloudTrail::Trail",
      "Properties": {
        "TrailName": "siem-cloudtrail",
        "S3BucketName": "company-cloudtrail-logs",
        "IsLogging": true,
        "IsMultiRegionTrail": true,
        "IncludeGlobalServiceEvents": true,
        "EnableLogFileValidation": true,
        "EventSelectors": [
          {
            "ReadWriteType": "All",
            "IncludeManagementEvents": true,
            "DataResources": [
              {
                "Type": "AWS::S3::Object",
                "Values": ["arn:aws:s3"]
              }
            ]
          }
        ]
      }
    }
  }
}
```

### Paso 3: Analizar y normalizar

#### Ejemplo de parser personalizado (Splunk `props.conf`/`transforms.conf`)

```conf
# props.conf
[custom:firewall:logs]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
TIME_PREFIX = ^
TIME_FORMAT = %Y-%m-%dT%H:%M:%S%z
MAX_TIMESTAMP_LOOKAHEAD = 30
TRANSFORMS-firewall = firewall_extract_fields
FIELDALIAS-src = src_addr AS src_ip
FIELDALIAS-dst = dst_addr AS dest_ip
EVAL-action = case(fw_action=="allow", "allowed", fw_action=="deny", "blocked", true(), "unknown")
EVAL-vendor_product = "Custom Firewall"
LOOKUP-geo = geo_ip_lookup ip AS dest_ip OUTPUT country, city, latitude, longitude

# transforms.conf
[firewall_extract_fields]
REGEX = ^(\S+)\s+(\S+)\s+action=(\w+)\s+src=(\S+):(\d+)\s+dst=(\S+):(\d+)\s+proto=(\w+)\s+bytes=(\d+)
FORMAT = timestamp::$1 hostname::$2 fw_action::$3 src_addr::$4 src_port::$5 dst_addr::$6 dst_port::$7 protocol::$8 bytes::$9
```

#### Mapeo de campos CIM

| Campo original | Campo CIM | Modelo de datos |
|----------------|-----------|-----------------|
| `src_addr` | `src_ip` | `Network_Traffic` |
| `dst_addr` | `dest_ip` | `Network_Traffic` |
| `dst_port` | `dest_port` | `Network_Traffic` |
| `fw_action` | `action` | `Network_Traffic` |
| `bytes_sent` + `bytes_recv` | `bytes` | `Network_Traffic` |
| `user_name` | `user` | `Authentication` |
| `login_result` | `action` | `Authentication` |
| `process_path` | `process` | `Endpoint` |

### Paso 4: Validar la calidad de los datos

```spl
# Verify events are arriving
index=new_source earliest=-1h
| stats count by sourcetype, host, source

# Check field extraction quality
index=new_source earliest=-1h
| stats count(src_ip) as has_src count(dest_ip) as has_dest count(action) as has_action count by sourcetype
| eval src_coverage=round(has_src/count*100,1)
| eval dest_coverage=round(has_dest/count*100,1)
| eval action_coverage=round(has_action/count*100,1)

# Verify CIM compliance
| datamodel Network_Traffic search
| search sourcetype=new_sourcetype
| stats count by source, sourcetype

# Check for timestamp parsing issues
index=new_source earliest=-1h
| eval time_diff=abs(_time - _indextime)
| stats avg(time_diff) as avg_lag max(time_diff) as max_lag by host
| where avg_lag > 300
```

### Paso 5: Habilitar la cobertura de detección

```spl
# Verify existing correlation searches work with new source
index=new_source sourcetype=new_sourcetype
| tstats count from datamodel=Authentication by _time span=1h
| timechart span=1h count

# Create source-specific detection rule
[New Source - Authentication Anomaly]
search = index=new_source sourcetype=new_sourcetype action=failure \
| stats count by src_ip, user \
| where count > 10
```

## Lista de verificación de incorporación

- [ ] Fuente de logs evaluada y aprobada
- [ ] Conectividad de red verificada
- [ ] Agente o método de recolección configurado
- [ ] Reenvío de logs confirmado
- [ ] Parser y extracción de campos configurados
- [ ] Cumplimiento de CIM validado
- [ ] Aceleración del modelo de datos habilitada
- [ ] Volumen dentro del presupuesto de licencia
- [ ] Política de retención configurada
- [ ] Reglas de detección habilitadas o creadas
- [ ] Tablero actualizado
- [ ] Documentación completada
- [ ] Equipo SOC notificado

## Referencias

- [UK NCSC - Onboarding Systems and Log Sources](https://www.ncsc.gov.uk/collection/building-a-security-operations-centre/onboarding-systems-and-log-sources)
- [Sumo Logic - Cloud SIEM Onboarding Checklist](https://help.sumologic.com/docs/cse/get-started-with-cloud-siem/onboarding-checklist-cse/)
- [SIEM Logging Best Practices - Coralogix](https://coralogix.com/guides/siem/siem-logging/)
- [Huntress - SIEM Implementation Guide](https://www.huntress.com/siem-guide/siem-implementation-guide)