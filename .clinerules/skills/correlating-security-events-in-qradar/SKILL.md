---
name: correlating-security-events-in-qradar
description: 'Correlaciona eventos de seguridad en IBM QRadar SIEM utilizando AQL (Lenguaje de Consulta Ariel), reglas personalizadas, bloques de construcción y gestión de ofensas para detectar ataques multietapas a través de fuentes de registro de red, endpoint y aplicación. Use cuando los analistas de SOC necesiten investigar ofensas de QRadar, construir reglas de correlación o afinar la lógica de detección para reducir falsos positivos.

'
domain: cybersecurity
subdomain: soc-operations
tags:
- soc
- qradar
- siem
- aql
- correlation
- offense-management
- ibm
nist_csf:
- DE.CM-01
- DE.AE-02
- RS.MA-01
- DE.AE-06
mitre_attack:
- T1078
- T1110.003
- T1021
- T1071.001
- T1041
---
# Correlacionar Eventos de Seguridad en QRadar

## Cuándo Usarlo

Use esta habilidad cuando:
- Los analistas de SOC necesiten investigar ofensas de QRadar y correlacionar eventos a través de múltiples fuentes de registro
- Ingenieros de detección construyan reglas personalizadas de correlación para identificar ataques multietapa
- Se requiera afinar alertas para reducir falsos positivos y mejorar la calidad del signal
- El equipo migre desde el monitoreo básico de eventos a la correlación basada en comportamiento

**No use** para la incorporación o análisis de fuentes de registro — eso requiere acceso de administrador de QRadar y conocimiento del editor DSM.

## Requisitos previos

- IBM QRadar SIEM 7.5+ con gestión de ofensas habilitada
- Conocimientos de AQL para consultas ad hoc de eventos y flujos
- Fuentes de registro normalizadas con mapeo adecuado de QID (Windows, firewall, proxy, endpoint)
- Rol de usuario con permisos de gestión de ofensas, creación de reglas y búsqueda en AQL
- Conjuntos de referencia/mapas configurados para la gestión de listas blancas y negras

## Flujo de trabajo

### Paso 1: Investigar una Ofensa con AQL

Abra una ofensa en QRadar y consulte los eventos contribuyentes usando AQL (Lenguaje de Consulta Ariel):

```sql
SELECT DATEFORMAT(startTime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       sourceIP, destinationIP, username,
       LOGSOURCENAME(logSourceId) AS log_source,
       QIDNAME(qid) AS event_name,
       category, magnitude
FROM events
WHERE INOFFENSE(12345)
ORDER BY startTime ASC
LIMIT 500
```

Pivote sobre la IP origen para encontrar toda la actividad:

```sql
SELECT DATEFORMAT(startTime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       destinationIP, destinationPort, username,
       QIDNAME(qid) AS event_name,
       eventCount, category
FROM events
WHERE sourceIP = '192.168.1.105'
  AND startTime > NOW() - 24*60*60*1000
ORDER BY startTime ASC
LIMIT 1000
```

### Paso 2: Crear una Regla Personalizada de Correlación

Cree una regla multi-condición que detecte fuerza bruta seguida de inicio de sesión exitoso:

**Regla 1 — Detección de Fuerza Bruta (Bloque de Construcción):**
```
Rule Type: Event
Rule Name: BB: Multiple Failed Logins from Same Source
Tests:
  - When the event(s) were detected by one or more of [Local]
  - AND when the event QID is one of [Authentication Failure (5000001)]
  - AND when at least 10 events are seen with the same Source IP
    in 5 minutes
Rule Action: Dispatch new event (Category: Authentication, QID: Custom_BruteForce)
```

**Regla 2 — Fuerza Bruta Exitosa (Regla de Correlación):**
```
Rule Type: Offense
Rule Name: COR: Brute Force with Subsequent Successful Login
Tests:
  - When an event matches the building block BB: Multiple Failed Logins from Same Source
  - AND when an event with QID [Authentication Success (5000000)] is detected
    from the same Source IP within 10 minutes
  - AND the Destination IP is the same for both events
Rule Action: Create offense, set severity to High, set relevance to 8
```

### Paso 3: Usar AQL para Correlación Interfuentes

Correlacione fallos de autenticación con flujos de red para detectar movimiento lateral:

```sql
SELECT e.sourceIP, e.destinationIP, e.username,
       QIDNAME(e.qid) AS event_name,
       e.eventCount,
       f.sourceBytes, f.destinationBytes
FROM events e
LEFT JOIN flows f ON e.sourceIP = f.sourceIP
  AND e.destinationIP = f.destinationIP
  AND f.startTime BETWEEN e.startTime AND e.startTime + 300000
WHERE e.category = 'Authentication'
  AND e.sourceIP IN (
    SELECT sourceIP FROM events
    WHERE QIDNAME(qid) = 'Authentication Failure'
      AND startTime > NOW() - 3600000
    GROUP BY sourceIP
    HAVING COUNT(*) > 20
  )
  AND e.startTime > NOW() - 3600000
ORDER BY e.startTime ASC
```

Detecte exfiltración de datos correlacionando consultas DNS con flujos salientes grandes:

```sql
SELECT sourceIP, destinationIP,
       SUM(sourceBytes) AS total_bytes_out,
       COUNT(*) AS flow_count
FROM flows
WHERE sourceIP IN (
    SELECT sourceIP FROM events
    WHERE QIDNAME(qid) ILIKE '%DNS%'
      AND destinationIP NOT IN (
        SELECT ip FROM reference_data.sets('Internal_DNS_Servers')
      )
      AND startTime > NOW() - 86400000
    GROUP BY sourceIP
    HAVING COUNT(*) > 500
  )
  AND destinationPort NOT IN (80, 443, 53)
  AND startTime > NOW() - 86400000
GROUP BY sourceIP, destinationIP
HAVING SUM(sourceBytes) > 104857600
ORDER BY total_bytes_out DESC
```

### Paso 4: Configurar Conjuntos de Referencia para Enriquecimiento de Contexto

Cree conjuntos de referencia para listas blancas y negras dinámicas:

```bash
# Create reference set via QRadar API
curl -X POST "https://qradar.example.com/api/reference_data/sets" \
  -H "SEC: YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Known_Pen_Test_IPs",
    "element_type": "IP",
    "timeout_type": "LAST_SEEN",
    "time_to_live": "30 days"
  }'

# Add entries
curl -X POST "https://qradar.example.com/api/reference_data/sets/Known_Pen_Test_IPs" \
  -H "SEC: YOUR_API_TOKEN" \
  -d "value=10.0.5.100"
```

Use los conjuntos de referencia en condiciones de reglas para excluir actividad benigna conocida:

```
Test: AND when the Source IP is NOT contained in any of [Known_Pen_Test_IPs]
Test: AND when the Destination IP is contained in any of [Critical_Asset_IPs]
```

### Paso 5: Afinar la Generación de Ofensas

Reduzca falsos positivos añadiendo filtros de bloques de construcción:

```sql
-- Find top false positive generators
SELECT QIDNAME(qid) AS event_name,
       LOGSOURCENAME(logSourceId) AS log_source,
       COUNT(*) AS event_count,
       COUNT(DISTINCT sourceIP) AS unique_sources
FROM events
WHERE INOFFENSE(
    SELECT offenseId FROM offenses
    WHERE status = 'CLOSED'
      AND closeReason = 'False Positive'
      AND startTime > NOW() - 30*24*60*60*1000
  )
GROUP BY qid, logSourceId
ORDER BY event_count DESC
LIMIT 20
```

Aplicar afinamiento:
- Agregue fuentes de falsos positivos frecuentes a exclusiones de conjuntos de referencia
- Aumente umbrales de eventos en reglas ruidosas (por ejemplo, 10 intentos fallidos -> 25 para cuentas de servicio)
- Establezca coalescencia de ofensas para agrupar eventos relacionados bajo una sola ofensa

### Paso 6: Crear un Dashboard Personalizado para Monitoreo de Correlación

Cree un dashboard QRadar Pulse con métricas clave de correlación:

```sql
-- Active offenses by category
SELECT offenseType, status, COUNT(*) AS offense_count,
       AVG(magnitude) AS avg_magnitude
FROM offenses
WHERE status = 'OPEN'
GROUP BY offenseType, status
ORDER BY offense_count DESC

-- Mean time to close offenses
SELECT DATEFORMAT(startTime, 'yyyy-MM-dd') AS day,
       AVG(closeTime - startTime) / 60000 AS avg_close_minutes,
       COUNT(*) AS closed_count
FROM offenses
WHERE status = 'CLOSED'
  AND startTime > NOW() - 30*24*60*60*1000
GROUP BY DATEFORMAT(startTime, 'yyyy-MM-dd')
ORDER BY day
```

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **AQL** | Lenguaje de Consulta Ariel — lenguaje similar a SQL de QRadar para buscar eventos, flujos y ofensas |
| **Ofensa** | Agrupación correlacionada de incidentes en QRadar que reúne múltiples eventos/flujos bajo una sola unidad de investigación |
| **Bloque de Construcción** | Componente reutilizable de regla que categoriza eventos sin generar ofensas, utilizado como entrada para reglas de correlación |
| **Magnitud** | Severidad calculada por QRadar combinando puntuaciones de relevancia, severidad y credibilidad (1-10) |
| **Conjunto de Referencia** | Tabla dinámica de consulta en QRadar para listas blancas, negras y datos de enriquecimiento utilizados en reglas |
| **QID** | Identificador de QRadar — ID numérico único que mapea eventos específicos del proveedor a categorías normalizadas |
| **Coalescencia** | Mecanismo de QRadar para agrupar eventos relacionados bajo una sola ofensa, reduciendo la carga del analista |

## Herramientas y Sistemas

- **IBM QRadar SIEM**: Plataforma empresarial de SIEM con correlación de eventos, gestión de ofensas y motor de consulta AQL
- **QRadar Pulse**: Marco de dashboard para crear visualizaciones personalizadas de métricas de ofensas y eventos
- **API de QRadar**: API RESTful para automatizar la gestión de conjuntos de referencia, operaciones de ofensas y despliegue de reglas
- **QRadar Use Case Manager**: Aplicación para mapear reglas de detección a cobertura del marco MITRE ATT&CK
- **QRadar Assistant**: Herramienta de análisis impulsada por IA que ayuda a los analistas a investigar ofensas mediante lenguaje natural

## Escenarios Comunes

- **Fuerza Bruta hasta Compromiso**: Correlacione eventos fallidos de autenticación con inicio de sesión exitoso posterior desde la misma fuente
- **Cadena de Movimiento Lateral**: Rastree eventos de autenticación a través de múltiples hosts internos desde una única fuente
- **Beaconing C2**: Correlacione consultas DNS periódicas con cargas de bajo entropía hacia dominios inusuales
- **Escalación de Privilegios**: Correlacione cambios en cuentas de usuario (agregaciones a grupos) con autenticaciones previamente sospechosas
- **Exfiltración de Datos**: Correlacione volúmenes grandes de flujos salientes con actividad previa de reconocimiento interno

## Formato de Salida

```
QRADAR OFFENSE INVESTIGATION — Offense #12345
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Offense Type:   Brute Force with Subsequent Access
Magnitude:      8/10 (Severity: 8, Relevance: 9, Credibility: 7)
Created:        2024-03-15 14:23:07 UTC
Contributing:   247 events from 3 log sources

Correlation Chain:
  14:10-14:22  — 234 Authentication Failures (EventCode 4625) from 192.168.1.105 to DC-01
  14:23:07     — Authentication Success (EventCode 4624) from 192.168.1.105 to DC-01 (user: admin)
  14:25:33     — New Process: cmd.exe spawned by admin on DC-01
  14:26:01     — Net.exe user /add detected on DC-01

Sources Correlated:
  Windows Security Logs (DC-01)
  Sysmon (DC-01)
  Firewall (Palo Alto PA-5260)

Disposition:    TRUE POSITIVE — Escalated to Incident Response
Ticket:         IR-2024-0432
```