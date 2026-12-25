---
name: analisis-de-comportamiento-de-usuarios-ueba
description: 'Realiza análisis de comportamiento de usuarios y entidades (UEBA) para detectar
  actividades anómalas de usuarios incluyendo viajes imposibles, patrones de acceso inusuales, abuso
  de privilegios y amenazas internas mediante líneas base conductuales basadas en SIEM y análisis
  estadístico. Úsese cuando los equipos SOC necesiten identificar cuentas comprometidas o amenazas
  internas a través de desviaciones respecto a las normas de comportamiento establecidas.

  '
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- ueba
- comportamiento-usuario
- amenaza-interna
- deteccion-anomalias
- splunk
- linea-base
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
- T0816
---
# Realización de análisis de comportamiento de usuarios (UEBA)

## Cuándo usar

Use esta habilidad cuando:
- Los equipos SOC necesiten detectar cuentas comprometidas mediante patrones de autenticación anómalos
- Los programas de amenazas internas requieran monitoreo conductual más allá de la detección basada en reglas
- Los viajes imposibles o anomalías geográficas indiquen compromiso de credenciales
- El monitoreo de cuentas privilegiadas requiera detección de desviaciones respecto a la línea base

**No usar** como base única para acciones disciplinarias — los hallazgos de UEBA son indicadores que requieren investigación, no prueba de intención maliciosa.

## Requisitos previos

- SIEM con más de 30 días de historial de registros de autenticación y acceso para crear líneas base
- Registros de autenticación de VPN, O365 y Active Directory normalizados a CIM
- Base de datos GeoIP (MaxMind GeoLite2) para detección de anomalías por ubicación
- Datos de enriquecimiento de identidad (departamento, rol, supervisor, horario laboral típico)
- Splunk Enterprise Security con módulo UBA o capacidad UEBA equivalente

## Flujo de trabajo

### Paso 1: Construir líneas base de autenticación de usuarios

Cree líneas base conductuales a partir de datos históricos:

```spl
index=auth sourcetype IN ("o365:management:activity", "vpn_logs", "WinEventLog:Security")
earliest=-30d latest=-1d
| stats dc(src_ip) AS unique_ips,
        dc(src_country) AS unique_countries,
        dc(app) AS unique_apps,
        count AS total_logins,
        earliest(_time) AS first_login,
        latest(_time) AS last_login,
        values(src_country) AS countries,
        avg(eval(strftime(_time, "%H"))) AS avg_login_hour,
        stdev(eval(strftime(_time, "%H"))) AS stdev_login_hour
  by user
| eval avg_daily_logins = round(total_logins / 30, 1)
| eval login_hour_range = round(avg_login_hour, 0)." +/- ".round(stdev_login_hour, 1)." hrs"
| table user, unique_ips, unique_countries, unique_apps, avg_daily_logins,
        login_hour_range, countries
```

### Paso 2: Detectar viajes imposibles

Identifique inicios de sesión desde ubicaciones geográficamente distantes en plazos imposibles:

```spl
index=auth sourcetype IN ("o365:management:activity", "vpn_logs")
action=success earliest=-24h
| iplocation src_ip
| sort user, _time
| streamstats current=f last(lat) AS prev_lat, last(lon) AS prev_lon,
              last(_time) AS prev_time, last(City) AS prev_city,
              last(Country) AS prev_country, last(src_ip) AS prev_ip
  by user
| where isnotnull(prev_lat)
| eval distance_km = round(
    6371 * acos(
      cos(pi()/180 * lat) * cos(pi()/180 * prev_lat) *
      cos(pi()/180 * (lon - prev_lon)) +
      sin(pi()/180 * lat) * sin(pi()/180 * prev_lat)
    ), 0)
| eval time_diff_hours = round((_time - prev_time) / 3600, 2)
| eval speed_kmh = if(time_diff_hours > 0, round(distance_km / time_diff_hours, 0), 0)
| where speed_kmh > 900 AND distance_km > 500
| eval alert = "IMPOSSIBLE TRAVEL: ".prev_city.", ".prev_country." -> ".City.", ".Country
| table _time, user, prev_city, prev_country, City, Country, distance_km,
        time_diff_hours, speed_kmh, alert
| sort - speed_kmh
```

### Paso 3: Detectar horarios de inicio de sesión anómalos

Identifique inicios de sesión fuera del horario laboral normal de un usuario:

```spl
index=auth action=success earliest=-7d
| eval hour = strftime(_time, "%H")
| eval day_of_week = strftime(_time, "%A")
| eval is_weekend = if(day_of_week IN ("Saturday", "Sunday"), 1, 0)
| eval is_off_hours = if(hour < 6 OR hour > 22, 1, 0)
| join user type=left [
    search index=auth action=success earliest=-60d latest=-7d
    | eval hour = strftime(_time, "%H")
    | stats avg(hour) AS baseline_avg_hour, stdev(hour) AS baseline_stdev_hour,
            perc95(hour) AS baseline_latest_hour by user
  ]
| where (is_off_hours=1 OR is_weekend=1) AND
        (hour > baseline_latest_hour + 2 OR hour < baseline_avg_hour - baseline_stdev_hour * 2)
| stats count, values(hour) AS login_hours, values(day_of_week) AS login_days,
        values(src_ip) AS source_ips
  by user, baseline_avg_hour, baseline_latest_hour
| where count > 0
| sort - count
```

### Paso 4: Detectar patrones inusuales de acceso a datos

Monitoree volúmenes anormales de acceso a archivos o bases de datos:

```spl
index=file_access OR index=sharepoint earliest=-24h
| stats sum(bytes) AS total_bytes, dc(file_path) AS unique_files,
        count AS access_count by user
| join user type=left [
    search index=file_access OR index=sharepoint earliest=-30d latest=-1d
    | stats avg(eval(count)) AS baseline_avg_files,
            stdev(eval(count)) AS baseline_stdev_files,
            avg(eval(sum(bytes))) AS baseline_avg_bytes
      by user
  ]
| eval bytes_gb = round(total_bytes / 1073741824, 2)
| eval z_score_files = round((unique_files - baseline_avg_files) / baseline_stdev_files, 2)
| where z_score_files > 3 OR bytes_gb > 5
| eval anomaly_level = case(
    z_score_files > 5, "CRITICAL",
    z_score_files > 3, "HIGH",
    bytes_gb > 10, "CRITICAL",
    bytes_gb > 5, "HIGH",
    1=1, "MEDIUM"
  )
| sort - z_score_files
| table user, unique_files, bytes_gb, baseline_avg_files, z_score_files, anomaly_level
```

### Paso 5: Detectar patrones de abuso de privilegios

Monitoree anomalías en el uso de cuentas privilegiadas:

```spl
index=wineventlog sourcetype="WinEventLog:Security"
(EventCode=4672 OR EventCode=4624 OR EventCode=4648) earliest=-24h
| eval is_privileged = if(EventCode=4672, 1, 0)
| eval is_explicit_cred = if(EventCode=4648, 1, 0)
| stats sum(is_privileged) AS priv_events,
        sum(is_explicit_cred) AS explicit_cred_events,
        dc(ComputerName) AS unique_hosts,
        values(ComputerName) AS hosts_accessed
  by TargetUserName, src_ip
| join TargetUserName type=left [
    search index=wineventlog EventCode IN (4672, 4624, 4648) earliest=-30d latest=-1d
    | stats dc(ComputerName) AS baseline_hosts,
            avg(eval(count)) AS baseline_daily_events by TargetUserName
  ]
| where unique_hosts > baseline_hosts * 2 OR priv_events > baseline_daily_events * 3
| eval risk_score = (unique_hosts / baseline_hosts * 30) + (priv_events / baseline_daily_events * 20)
| sort - risk_score
| table TargetUserName, src_ip, unique_hosts, baseline_hosts, priv_events,
        baseline_daily_events, risk_score, hosts_accessed
```

### Paso 6: Generar puntuación de riesgo y priorizar la investigación

Agregue todas las señales UEBA en una puntuación de riesgo compuesta:

```spl
| inputlookup ueba_impossible_travel.csv
| append [| inputlookup ueba_off_hours_access.csv]
| append [| inputlookup ueba_data_access_anomaly.csv]
| append [| inputlookup ueba_privilege_abuse.csv]
| stats sum(risk_points) AS total_risk,
        values(anomaly_type) AS anomaly_types,
        dc(anomaly_type) AS anomaly_count
  by user
| lookup identity_lookup_expanded identity AS user
  OUTPUT department, managedBy, priority AS user_priority
| eval final_risk = total_risk * case(
    user_priority="critical", 2.0,
    user_priority="high", 1.5,
    user_priority="medium", 1.0,
    1=1, 0.8
  )
| sort - final_risk
| head 20
| table user, department, managedBy, anomaly_types, anomaly_count, total_risk, final_risk
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **UEBA** | User and Entity Behavior Analytics — análisis conductual que detecta anomalías frente a líneas base establecidas |
| **Viaje imposible** | Eventos de inicio de sesión desde ubicaciones geográficamente distantes en plazos que hacen físicamente imposible el traslado |
| **Línea base conductual** | Perfil estadístico de patrones normales de actividad de usuario construido a partir de 30-90 días de datos históricos |
| **Puntuación Z (Z-Score)** | Medida estadística de cuántas desviaciones estándar se aleja una observación de la media — valores > 3 indican anomalías |
| **Puntuación de riesgo** | Puntuación numérica compuesta que agrega múltiples anomalías conductuales ponderadas por criticidad del activo |
| **Análisis de grupo de pares** | Comparar el comportamiento de un usuario con otros en el mismo departamento/rol para identificar valores atípicos |

## Herramientas y sistemas

- **Splunk UBA**: Módulo dedicado de User Behavior Analytics integrado con Splunk ES para detección de anomalías impulsada por ML
- **Microsoft Sentinel UEBA**: Capacidad UEBA integrada en Azure Sentinel con páginas de entidades y grafos de investigación
- **Exabeam Advanced Analytics**: Plataforma UEBA independiente con correlación de sesiones y creación automática de líneas de tiempo
- **Securonix**: SIEM/UEBA nativo en la nube con modelos conductuales predefinidos para detección de amenazas internas

## Escenarios comunes

- **Cuenta comprometida**: Viaje imposible + inicio de sesión fuera de horario + acceso inusual a aplicaciones = probable compromiso de credenciales
- **Robo de datos por empleado interno**: Empleado accediendo a 10 veces su volumen normal de archivos durante el período de preaviso antes de su salida
- **Abuso de escalada de privilegios**: Cuenta de administrador utilizada desde una ubicación inusual accediendo a sistemas fuera de su alcance normal
- **Detección de cuenta compartida**: Cuenta de servicio iniciando sesión desde múltiples geografías simultáneamente
- **Reactivación de cuenta inactiva**: Cuenta sin actividad durante más de 90 días que repentinamente realiza operaciones privilegiadas

## Formato de salida

```
UEBA ANOMALY REPORT — Weekly Summary
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Period:       2024-03-11 to 2024-03-17
Users Baselined:  2,847
Anomalies Detected: 23

TOP RISK USERS:
#  User          Dept       Risk   Anomalies
1. jsmith        Finance    94.5   Impossible travel (NYC->Moscow, 2h), off-hours access, 15GB download
2. admin_svc01   IT Ops     82.0   Login from 12 new IPs, 47 hosts accessed (baseline: 8)
3. mwilson       HR         67.3   Off-hours file access (2AM), 3x normal download volume

INVESTIGATION STATUS:
  jsmith:      Escalated to Tier 2 — possible account compromise (IR-2024-0445)
  admin_svc01: Under review — may be new automation deployment (checking with IT Ops)
  mwilson:     Pending HR context — employee on notice period, monitoring increased
```
