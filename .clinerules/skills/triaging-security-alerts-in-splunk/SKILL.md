---
name: triaje-de-alertas-de-seguridad-en-splunk
description: 'Realiza triaje de alertas de seguridad en Splunk Enterprise Security
  clasificando la severidad, investigando eventos notables, correlacionando telemetría
  relacionada y tomando decisiones de escalamiento o cierre mediante consultas SPL y
  el panel Incident Review. Úselo cuando los analistas del SOC enfrenten alertas en
  cola de búsquedas de correlación, necesiten priorizar el orden de investigación o
  deban documentar decisiones de triaje para transferir a analistas de Nivel 2/3.'
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- splunk
- triaje-de-alertas
- siem
- eventos-notables
- busqueda-de-correlacion
- revision-de-incidentes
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
# Triaje de alertas de seguridad en Splunk

## Cuándo utilizar

Use esta habilidad cuando:
- Los analistas SOC de Nivel 1 necesitan procesar la cola de Incident Review en Splunk Enterprise Security (ES)
- Los eventos notables requieren clasificación rápida de severidad e investigación inicial antes de escalar
- El volumen de alertas supera la capacidad y los analistas necesitan una metodología sistemática de triaje
- La gerencia solicita métricas sobre la disposición de alertas (verdadero positivo, falso positivo, benigno)

**No utilizar** para investigaciones forenses profundas; escale a Nivel 2/3 después de que el triaje inicial confirme actividad maliciosa.

## Requisitos previos

- Splunk Enterprise Security 7.x+ con el panel Incident Review configurado
- Fuentes de datos normalizadas según CIM (registros de eventos de Windows, firewall, proxy, endpoint)
- Rol con capacidad `ess_analyst` para actualizar el estado de eventos notables
- Familiaridad con SPL (Search Processing Language)

## Flujo de trabajo

### Paso 1: Acceder a Incident Review y priorizar la cola

Abra el panel Incident Review en Splunk ES. Ordene los eventos notables por urgencia (calculada a partir de severidad x prioridad). Aplique filtros para enfocarse en eventos sin asignar:

```spl
| `notable`
| search status="new" OR status="unassigned"
| sort - urgency
| table _time, rule_name, src, dest, user, urgency, status
| head 50
```

Enfóquese primero en eventos de urgencia Crítica y Alta. Agrupe alertas relacionadas por `src` o `dest` para identificar cadenas de ataque en lugar de tratar cada alerta de forma independiente.

### Paso 2: Investigar el contexto del evento notable

Para cada evento notable, pase a los eventos sin procesar. Ejemplo para una alerta de fuerza bruta:

```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
src_ip="192.168.1.105"
earliest=-1h latest=now
| stats count by src_ip, dest, user, status
| where count > 10
| sort - count
```

Compruebe si la IP de origen es interna (movimiento lateral) o externa (ataque perimetral). Cruce con tablas de búsqueda de activos e identidades:

```spl
| `notable`
| search rule_name="Brute Force Access Behavior Detected"
| lookup asset_lookup_by_cidr ip AS src OUTPUT category, owner, priority
| lookup identity_lookup_expanded identity AS user OUTPUT department, managedBy
| table _time, src, dest, user, category, owner, department
```

### Paso 3: Correlacionar entre fuentes de datos

Compruebe si el mismo origen aparece en otra telemetría:

```spl
index=proxy OR index=firewall src="192.168.1.105" earliest=-24h
| stats count by index, sourcetype, action, dest_port
| sort - count
```

Busque evidencia corroborante: ¿la misma IP también activó anomalías de DNS, bloqueos de proxy o alertas de detección de endpoint?

```spl
index=main sourcetype="cisco:asa" src="192.168.1.105" action=blocked earliest=-24h
| timechart span=1h count by dest_port
```

### Paso 4: Verificar enriquecimiento de inteligencia de amenazas

Consulte el marco de inteligencia de amenazas para detectar IOCs conocidos:

```spl
| `notable`
| search search_name="Threat - Threat Intelligence Match - Rule"
| lookup threat_intel_by_ip ip AS src OUTPUT threat_collection, threat_description, threat_key
| table _time, src, dest, threat_collection, threat_description, weight
| where weight >= 3
```

Para dominios, consulte las listas de amenazas:

```spl
| tstats count from datamodel=Web where Web.url="*evil-domain.com*" by Web.src, Web.url, Web.status
| rename Web.* AS *
```

### Paso 5: Clasificar y disponer la alerta

Actualice el estado del evento notable en Incident Review:

| Disposición | Criterios | Acción |
|-------------|-----------|--------|
| **Verdadero positivo** | La evidencia corroborante confirma actividad maliciosa | Escalar a Nivel 2, crear ticket de incidente |
| **Verdadero positivo benigno** | La alerta se activó correctamente pero la actividad está autorizada (p. ej., pentest) | Cerrar con comentario, agregar supresión si es recurrente |
| **Falso positivo** | La lógica de la alerta coincidió con comportamiento benigno | Cerrar, ajustar búsqueda de correlación, documentar patrón |
| **Indeterminado** | Datos insuficientes para clasificar | Asignar a Nivel 2 con notas de investigación |

Actualice mediante la interfaz de Splunk ES o la API REST:

```spl
| sendalert update_notable_event param.status="2" param.urgency="critical"
  param.comment="Confirmed brute force from compromised workstation. Escalated to IR-2024-0431."
  param.owner="analyst_jdoe"
```

### Paso 6: Documentar hallazgos del triaje

Registre en el campo de comentarios del evento notable:
- Origen/destino involucrados
- Fuentes de datos examinadas
- Hallazgos de correlación (alertas relacionadas, coincidencias TI)
- Justificación de la disposición
- Próximos pasos para el escalamiento

```spl
| `notable`
| search rule_name="Brute Force*" status="closed"
| stats count by status_label, disposition
| addtotal
```

### Paso 7: Seguimiento de métricas de triaje

Monitoree el rendimiento del triaje a lo largo del tiempo:

```spl
| `notable`
| where status_end > 0
| eval triage_time = status_end - _time
| stats avg(triage_time) AS avg_triage_sec, median(triage_time) AS med_triage_sec,
        count by rule_name, status_label
| eval avg_triage_min = round(avg_triage_sec/60, 1)
| sort - count
| table rule_name, status_label, count, avg_triage_min
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **Evento notable** | Alerta de Splunk ES generada por una búsqueda de correlación que cumple criterios definidos de riesgo o umbral |
| **Urgencia** | Campo calculado que combina la severidad del evento con la prioridad del activo/identidad (Crítica/Alta/Media/Baja/Informativa) |
| **Búsqueda de correlación** | Consulta SPL programada que detecta patrones de amenazas y genera eventos notables cuando coinciden las condiciones |
| **CIM** | Common Information Model — convención de nombres de campos normalizados de Splunk que permite consultas entre fuentes |
| **Disposición** | Clasificación final de una alerta: verdadero positivo, falso positivo, verdadero positivo benigno o indeterminado |
| **MTTD/MTTR** | Tiempo medio de detección / Tiempo medio de respuesta — métricas clave del SOC que miden la velocidad de detección y resolución |

## Herramientas y sistemas

- **Splunk Enterprise Security**: Plataforma SIEM que ofrece panel Incident Review, búsquedas de correlación y alertas basadas en riesgo
- **Splunk SOAR (Phantom)**: Plataforma de orquestación para automatizar playbooks de triaje y acciones de enriquecimiento
- **Asset & Identity Framework**: Tablas de búsqueda de Splunk ES que mapean IPs a propietarios de activos y usuarios a departamentos para enriquecimiento contextual
- **Threat Intelligence Framework**: Módulo de Splunk ES que ingiere fuentes STIX/TAXII y relaciona IOCs con eventos notables

## Escenarios comunes

- **Alertas de fuerza bruta**: Correlacionar EventCode 4625 (inicio de sesión fallido) con 4624 (inicio de sesión exitoso) desde el mismo origen para determinar si el ataque tuvo éxito
- **Detección de malware**: Cruzar la alerta de AV de endpoint con registros de proxy para confirmar devoluciones de llamada C2
- **Alerta de exfiltración de datos**: Comparar el volumen de datos salientes de registros DLP y proxy contra la línea base del usuario
- **Escalada de privilegios**: Correlacionar EventCode 4672 (privilegios especiales asignados) con 4720 (cuenta creada) de usuarios no administradores
- **Movimiento lateral**: Mapear EventCode 4648 (inicio de sesión con credenciales explícitas) en múltiples destinos desde un solo origen

## Formato de salida

```
TRIAGE REPORT — Notable Event #NE-2024-08921
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Alert:        Brute Force Access Behavior Detected
Time:         2024-03-15 14:23:07 UTC
Source:       192.168.1.105 (WORKSTATION-042, Finance Dept)
Destination:  10.0.5.20 (DC-PRIMARY, Domain Controller)
User:         jsmith (Finance Analyst)

Investigation:
  - 847 failed logons (4625) in 12 minutes from src
  - Successful logon (4624) at 14:35:02 after brute force
  - No proxy/DNS anomalies from src in prior 24h
  - Source not on threat intel lists

Disposition:  TRUE POSITIVE — Compromised credential
Action:       Escalated to Tier 2, ticket IR-2024-0431 created
              Account jsmith disabled pending password reset
```
