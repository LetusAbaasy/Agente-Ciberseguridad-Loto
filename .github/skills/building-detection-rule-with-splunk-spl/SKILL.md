---
name: building-detection-rule-with-splunk-spl
description: Construye reglas de detección efectivas usando Splunk Search Processing Language (SPL) correlation searches para identificar amenazas de seguridad en entornos SOC.
domain: cybersecurity
subdomain: soc-operations
tags:
- splunk
- spl
- detección-engineering
- correlation-search
- siem
- soc
- amenaza-detection
- enterprise-security
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- archivo Metadata Consistency Validation
- Content Format Conversion
- archivo Content análisis
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1059.001
- T1003.001
- T1021.002
- T1110.003
- T1053.005
- T1048
---
# Construcción de reglas de detección con Splunk SPL

## Descripción general

Splunk Search Processing Language (SPL) es el lenguaje principal de consulta utilizado en Splunk Enterprise Security para construir correlation searches que detecten eventos sospechosos y patrones. Una regla de detección bien diseñada agrega, correlaciona y enriquece eventos de seguridad para generar eventos notables accionables para analistas SOC. Los SIEM empresariales cubren en promedio solo el 21% de las técnicas de MITRE ATT&CK, lo que hace esencial la escritura de reglas SPL con habilidad para cerrar brechas de detección.

## Cuándo usarlo

- cuando estés desplegando o configurando capacidades de construcción de regla de detección con Splunk SPL en tu entorno
- cuando estés estableciendo controles de seguridad alineados a requisitos de cumplimiento
- cuando estés construyendo o mejorando la arquitectura de seguridad para este dominio
- cuando estés realizando evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Splunk Enterprise Security (ES) desplegado y configurado
- acceso a la app de Splunk Search & Informing con roles adecuados
- Conocimiento del modelo de datos Common Information Model (CIM)
- Familiaridad con el framework MITRE ATT&CK techniques
- Conocimiento de las fuentes de registro y flujos de datos de la organización

## Patrones principales de reglas SPL de detección

### 1. Detección basada en umbral

Detecta eventos que exceden un conteo definido dentro de una ventana temporal.

```spl
index=wineventlog sourcetype=WinEventLog:Security EventCode=4625
| stats count as failed_logins dc(TargetUserName) as unique_users by src_ip
| where failed_logins > 10 AND unique_users > 3
| eval severity="high"
| eval description="Brute force attack detected from ".src_ip." with ".failed_logins." failed logins across ".unique_users." accounts"
```

### 2. Detección basada en secuencia (registro fallido seguido de éxito)

Correlaciona una secuencia de eventos indicando un ataque de fuerza bruta correcto.

```spl
index=wineventlog sourcetype=WinEventLog:Security (EventCode=4625 OR EventCode=4624)
| eval login_status=case(EventCode=4625, "failure", EventCode=4624, "success")
| stats count(eval(login_status="failure")) as failures count(eval(login_status="success")) as successes latest(_time) as last_event by src_ip, TargetUserName
| where failures > 5 AND successes > 0
| eval description="Account ".TargetUserName." compromised via brute force from ".src_ip
| eval urgency="critical"
```

### 3. Detección de anomalías con comparación de baseline

Compara la actividad actual contra un período de baseline para detectar picos.

```spl
index=proxy sourcetype=squid
| bin _time span=1h
| stats count as current_count by src_ip, _time
| join src_ip type=left [
    search index=proxy sourcetype=squid earliest=-7d@d latest=-1d@d
    | stats avg(count) as avg_count stdev(count) as stdev_count by src_ip
]
| eval threshold=avg_count + (3 * stdev_count)
| where current_count > threshold
| eval deviation=round((current_count - avg_count) / stdev_count, 2)
| eval description="Anomalous web traffic from ".src_ip." - ".deviation." standard deviations above baseline"
```

### 4. Detección de movimiento lateral

Identifica posibles movimientos laterales usando eventos de registro de Windows.

```spl
index=wineventlog sourcetype=WinEventLog:Security EventCode=4624 Logon_Type=3
| where NOT match(TargetUserName, ".*\$$")
| stats dc(dest) as unique_hosts values(dest) as hosts by src_ip, TargetUserName
| where unique_hosts > 5
| eval severity=case(unique_hosts > 20, "critical", unique_hosts > 10, "high", true(), "medium")
| eval description=TargetUserName." accessed ".unique_hosts." unique hosts from ".src_ip." via network logon"
```

### 5. Detección de exfiltración de datos

Monitorea transferencias grandes de datos hacia fuera.

```spl
index=firewall sourcetype=pan:traffic action=allowed direction=outbound
| stats sum(bytes_out) as total_bytes_out dc(dest_ip) as unique_destinations by src_ip, user
| eval total_mb=round(total_bytes_out/1048576, 2)
| where total_mb > 500 OR unique_destinations > 50
| lookup asset_lookup ip as src_ip OUTPUT asset_category, asset_owner
| eval severity=case(total_mb > 2000, "critical", total_mb > 1000, "high", true(), "medium")
| eval description=user." transferred ".total_mb."MB to ".unique_destinations." unique destinations"
```

### 6. Detección de ejecución sospechosa de PowerShell

Detecta comandos PowerShell codificados u obfuscados.

```spl
index=wineventlog sourcetype=WinEventLog:Security EventCode=4104
| where match(ScriptBlockText, "(?i)(encodedcommand|invoke-expression|iex|downloadstring|frombase64string|net\.webclient|invoke-webrequest|bitstransfer|invoke-mimikatz|invoke-shellcode)")
| eval decoded_length=len(ScriptBlockText)
| stats count values(ScriptBlockText) as commands by Computer, UserName
| where count > 0
| eval severity="high"
| eval mitre_technique="T1059.001"
| eval description="Suspicious PowerShell execution on ".Computer." by ".UserName
```

## Construcción de Correlation Searches en Splunk ES

### Proceso paso a paso

1. **Define el uso caso**: mapea a una técnica de MITRE ATT&CK y define qué comportamiento detectar
2. **Identifica fuentes de datos**: Determina qué índices y tipos de fuentes contienen eventos pertinentes
3. **Escribe la búsqueda base**: Construye SPL que extraiga eventos pertinentes
4. **Añade agregación**: Usa `stats`, `eventstats` o `streamstats` para resumir
5. **Aplica umbrales**: Establece condiciones con `where` que distingan entre normal y anómalo
6. **Enriquece contexto**: Añade lookups para establecer información, identificar datos e inteligencia de amenazas
7. **Configura evento notable**: Establece campos de gravedad, urgencia y descripción
8. **Programa y prueba**: Ejecuta contra datos históricos y valida la precisión de detección

### Plantilla de configuración de Correlation Search

```spl
| tstats summariesonly=true count from datamodel=Authentication
    where Authentication.action=failure
    by Authentication.src, Authentication.user, _time span=5m
| rename "Authentication.*" as *
| stats count as total_failures dc(user) as unique_users values(user) as targeted_users by src
| where total_failures > 20 AND unique_users > 5
| lookup dnslookup clientip as src OUTPUT clienthost as src_dns
| lookup asset_lookup ip as src OUTPUT priority as asset_priority, category as asset_category
| eval urgency=case(asset_priority=="critical", "critical", asset_priority=="high", "high", true(), "medium")
| eval rule_name="Brute Force Against Multiple Accounts"
| eval rule_description="Multiple authentication failures from ".src." targeting ".unique_users." unique accounts"
| eval mitre_attack="T1110.001 - Password Guessing"
```

### Mejores prácticas de enriquecimiento

```spl
| lookup identity_lookup identity as user OUTPUT department, manager, risk_score as user_risk
| lookup asset_lookup ip as src_ip OUTPUT asset_name, asset_category, asset_priority, asset_owner
| lookup threatintel_lookup ip as src_ip OUTPUT threat_type, threat_confidence, threat_source
| eval context=case(
    isnotnull(threat_type), "Known threat: ".threat_type,
    user_risk > 80, "High-risk user: risk score ".user_risk,
    asset_priority=="critical", "Critical asset: ".asset_name,
    true(), "Standard context"
)
```

## Optimización del rendimiento

### Usa modelos de datos con tstats

```spl
| tstats summariesonly=true count from datamodel=Network_Traffic
    where All_Traffic.action=allowed
    by All_Traffic.src_ip, All_Traffic.dest_ip, All_Traffic.dest_port, _time span=1h
| rename "All_Traffic.*" as *
```

### Limita rangos temporales y usa campos indexados

```spl
index=wineventlog source="WinEventLog:Security" EventCode=4688
    earliest=-15m latest=now()
| where NOT match(New_Process_Name, "(?i)(svchost|csrss|lsass|services)")
```

### Usa indexing resumen para baselines históricos

```spl
| tstats count from datamodel=Authentication where Authentication.action=failure by Authentication.src, _time span=1h
| collect index=summary source="auth_failure_baseline" marker="report_name=auth_failure_hourly"
```

## Pruebas y validación

### Prueba contra patrones conocidos de ataques

```spl
| makeresults count=1
| eval src_ip="10.0.0.50", failed_logins=25, unique_users=8, severity="high"
| eval description="Test brute force detection"
| append [
    search index=wineventlog sourcetype=WinEventLog:Security EventCode=4625
    earliest=-24h latest=now()
    | stats count as failed_logins dc(TargetUserName) as unique_users by src_ip
    | where failed_logins > 10 AND unique_users > 3
    | eval severity="high"
]
```

### Calcula métricas de detección

```spl
index=notable
| search rule_name="Brute Force*"
| stats count as total_alerts count(eval(status_label="Closed - True Positive")) as true_positives count(eval(status_label="Closed - False Positive")) as false_positives by rule_name
| eval precision=round(true_positives / (true_positives + false_positives) * 100, 2)
| eval fpr=round(false_positives / total_alerts * 100, 2)
```

## Mapeo de MITRE ATT&CK

| Technique ID | Technique Name | Enfoque de detección SPL |
|---|---|---|
| T1110.001 | Contraseña Guessing | Umbral en eventoCode 4625 por src_ip |
| T1059.001 | PowerShell | Coincidencia de patrón en eventoCode 4104 ScriptBlockText |
| T1021.002 | SMB/Administración de compartidos Windows | Registro tipo 3 con dc(dest) y umbral |
| T1048 | Exfiltración a través de C2 | Agregación de bytes_out en ventana temporal |
| T1053.005 | Tarea programada | eventoCode 4698 con patrones de comandos sospechosos |
| T1003.001 | Memoria LSASS | Acceso al proceso lsass.exe mediante eventoCode 10 de Sysmon |

## Referencias

- [Mejores prácticas para Correlation Searches en Splunk ES](https://detect.fyi/splunk-es-correlation-searches-rules-best-cool-practices-06ef94884170)
- [Escritura de reglas de detección prácticas en Splunk](https://medium.com/@vitbukac/practical-splunk-detection-rules-how-to-part-1-crawl-a24bc39a4b9d)
- [Configurar Correlation Searches - Documentación de Splunk](https://help.splunk.com/en/splunk-enterprise-security-8/splunk-app-for-pci-compliance/installation-and-configuration-manual/6.1/configure-correlation-searches/configure-correlation-searches)
- [SOC Prime - Correlacionar eventos en Splunk](https://socprime.com/blog/creating-correlation-events-in-splunk-using-alerts/)