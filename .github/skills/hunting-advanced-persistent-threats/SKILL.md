---
name: hunting-advanced-persistent-threats
description: 'Busca de forma proactiva actividad de Amenazas Persistentes Avanzadas (APT) dentro de entornos empresariales utilizando búsquedas guiadas por hipótesis sobre telemetría de endpoints, registros de red y artefactos de memoria. Usar al realizar ciclos programados de threat hunting, investigar comportamientos anómalos señalados por UEBA o validar que TTPs conocidas de APT no estén presentes en el entorno. Se activa para solicitudes que involucren MITRE ATT&CK, Velociraptor, osquery, Zeek o playbooks de threat hunting.'
domain: cybersecurity
subdomain: threat-intelligence
tags:
- MITRE-ATT&CK
- threat-hunting
- APT
- Velociraptor
- osquery
- Zeek
- TTP
- NIST-CSF
- EDR
d3fend_techniques:
- File Metadata Consistency Validation
- Application Protocol Command Analysis
- Identifier Analysis
- Content Format Conversion
- Message Analysis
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
- T1005
---
# Búsqueda de Amenazas Persistentes Avanzadas

## Cuándo Usar

Utilizar esta habilidad cuando:
- Se realicen sprints proactivos de threat hunting (normalmente ciclos de 2 a 4 semanas) basados en inteligencia APT recién publicada
- Una alerta UEBA o un sistema de detección de anomalías señale desviaciones de comportamiento que requieran investigación más profunda
- Una organización par o socio de intercambio ISAC reporte compromiso activo por APT y se necesite validar la exposición propia

**No usar** esta habilidad como sustituto de la respuesta a incidentes cuando haya una brecha confirmada en curso; escalar a procedimientos de IR (NIST SP 800-61).

## Requisitos Previos

- Plataforma EDR con retención de telemetría (CrowdStrike Falcon, Microsoft Defender for Endpoint o SentinelOne) que cubra más de 30 días
- Acceso a MITRE ATT&CK Navigator para desarrollo de hipótesis
- Datos de flujo de red (registros NetFlow, Zeek o Suricata) en un SIEM consultable
- Plataforma de threat hunting o interfaz de consulta (Velociraptor, flota osquery o Splunk ES)

## Flujo de Trabajo

### Paso 1: Desarrollar la Hipótesis de Búsqueda

Seleccionar un actor de amenazas relevante para tu sector utilizando MITRE ATT&CK Groups (https://attack.mitre.org/groups/). Revisar las TTPs conocidas del grupo mapeadas a técnicas de ATT&CK. Ejemplo de hipótesis: "APT29 (Cozy Bear) utiliza spearphishing con adjuntos ISO (T1566.001) y binarios *living-off-the-land* (T1218): probar si existen relaciones padre-hijo inusuales con `mshta.exe` y `rundll32.exe`."

Documentar la hipótesis utilizando el marco Threat Hunting Loop: hipótesis → recolección de datos → análisis de patrones → respuesta.

### Paso 2: Identificar las Fuentes de Datos Requeridas

Mapear cada técnica ATT&CK a las fuentes de registros necesarias utilizando la taxonomía de fuentes de datos de ATT&CK:
- Creación de procesos (T1059): Windows Security Event 4688 o Sysmon Event ID 1
- Conexiones de red (T1071): `conn.log` de Zeek, NetFlow, telemetría de red del EDR
- Modificaciones de registro (T1547): Sysmon Event ID 13, Windows Security 4657
- Inyección en memoria (T1055): telemetría de escaneo de memoria del EDR, salida de Volatility

Verificar la cobertura de registros mediante ATT&CK Coverage Calculator o una matriz personalizada de fuentes de datos.

### Paso 3: Ejecutar Búsquedas con Velociraptor u osquery

**Búsqueda VQL en Velociraptor** para ejecución inusual de PowerShell:
```vql
SELECT Pid, Ppid, Name, CommandLine, CreateTime
FROM pslist()
WHERE Name =~ "powershell.exe"
AND CommandLine =~ "-enc|-nop|-w hidden"
```

**osquery** para persistencia mediante tareas programadas:
```sql
SELECT name, action, enabled, path
FROM scheduled_tasks
WHERE action NOT LIKE '%System32%'
AND enabled = 1;
```

**Splunk SPL** para movimiento lateral vía PsExec:
```spl
index=windows EventCode=7045 ServiceFileName="*PSEXESVC*"
| stats count by ComputerName, ServiceName, ServiceFileName
```

### Paso 4: Analizar Resultados y Pivotar

Para cada anomalía identificada, pivotar a través de distintas dimensiones:
- Temporal: ¿Ocurrió esto antes o después de las marcas de tiempo conocidas de IOCs?
- Host: ¿Cuántos endpoints exhiben este comportamiento?
- Usuario: ¿La cuenta asociada es una cuenta de servicio, un usuario privilegiado o un usuario regular?
- Red: ¿El host se comunica con IPs externas fuera de la línea base?

Aplicar el Modelo Diamante (adversario, capacidad, infraestructura, víctima) para estructurar los hallazgos.

### Paso 5: Documentar y Operacionalizar Hallazgos

Si la búsqueda revela actividad maliciosa confirmada, activar los procedimientos de IR. Si revela una brecha (no se encontró nada, pero la cobertura de datos fue insuficiente), documentar la brecha de cobertura y remediarla.

Convertir las consultas de búsqueda exitosas en reglas de detección SIEM utilizando el formato Sigma para portabilidad entre plataformas.

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **TTP** | Tácticas, Técnicas y Procedimientos: patrones de comportamiento de adversarios definidos en MITRE ATT&CK |
| **Modelo Diamante** | Marco analítico con cuatro vértices (adversario, capacidad, infraestructura, víctima) usado para estructurar el análisis de intrusiones |
| **Living-off-the-Land (LotL)** | Técnica de ataque que utiliza herramientas legítimas del sistema operativo (PowerShell, WMI, certutil) para evadir detección |
| **UEBA** | User and Entity Behavior Analytics: detección basada en ML de desviaciones frente a líneas base de comportamiento |
| **Sigma** | Estándar abierto para formato de reglas de detección independiente del SIEM, análogo a YARA para registros y red |
| **Hipótesis de Búsqueda** | Predicción comprobable sobre la presencia de un adversario basada en inteligencia de amenazas y conocimiento del entorno |

## Herramientas y Sistemas

- **Velociraptor**: Plataforma DFIR de código abierto con lenguaje de consulta VQL para búsqueda escalable en endpoints a través de miles de sistemas
- **osquery**: Framework de instrumentación de sistemas operativos basado en SQL para consultas de telemetría de endpoints en tiempo real
- **MITRE ATT&CK Navigator**: Herramienta web para visualizar cobertura de ATT&CK y priorización de técnicas
- **Zeek (anteriormente Bro)**: Analizador de tráfico de red que genera registros estructurados (`conn`, `dns`, `http`, `ssl`) adecuados para hunting
- **Elastic Security**: EQL (Event Query Language) que permite búsqueda basada en secuencias para patrones de ataque multietapa
- **Sigma**: Formato de reglas de detección con traductores para Splunk, QRadar, Sentinel y Elastic

## Errores Comunes

- **Sesgo de confirmación**: Comenzar una búsqueda esperando encontrar algo e interpretar datos benignos como maliciosos. Documentar los resultados nulos: también validan los controles.
- **Retención de datos insuficiente**: Muchas técnicas APT requieren más de 90 días de historial de registros para identificar patrones lentos y sigilosos. Los periodos de retención predeterminados suelen ser demasiado cortos.
- **Buscar sin líneas base**: No se pueden identificar anomalías sin conocer lo normal. Dedicar tiempo a documentar la línea base antes de iniciar la búsqueda.
- **Impacto en el rendimiento de consultas**: Las consultas amplias sobre el SIEM de producción durante el horario laboral pueden degradar el flujo de trabajo de los analistas. Programar búsquedas intensivas fuera de horas pico.
- **Ignorar sistemáticamente los falsos positivos**: Hacer seguimiento de las tasas de falsos positivos por consulta. Las consultas con una tasa superior al 80% deben refinarse o retirarse antes de operacionalizarse.
