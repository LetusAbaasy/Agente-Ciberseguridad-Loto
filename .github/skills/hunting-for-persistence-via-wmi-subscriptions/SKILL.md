---
name: hunting-for-persistence-via-wmi-subscriptions
description: Caza la persistencia del adversario mediante suscripciones a eventos WMI (MITRE T1546.003)
  monitoreando la creación de filtros de eventos WMI, consumidores y vinculaciones filtro-a-consumidor
  que activan la ejecución de código malicioso ante eventos del sistema. Úsese al investigar
  persistencia sin archivos basada en disparadores en hosts Windows o al auditar el contenido
  del repositorio WMI en busca de suscripciones de eventos maliciosas.
domain: cybersecurity
subdomain: threat-hunting
tags:
- threat-hunting
- wmi-persistence
- mitre-t1546-003
- event-subscription
- windows
- endpoint-detection
d3fend_techniques:
- Application Protocol Command Analysis
- Network Isolation
- Network Traffic Analysis
- Client-server Payload Profiling
- Platform Monitoring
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

# Caza de Persistencia Mediante Suscripciones WMI

## Cuándo Usar

- Al buscar proactivamente mecanismos de persistencia sin archivos en entornos Windows
- Después de que informes de inteligencia de amenazas indiquen persistencia basada en WMI por grupos APT (APT29, APT32, FIN8)
- Al investigar sistemas donde el malware persiste tras reinicios a pesar de los intentos de limpieza
- Durante la respuesta a incidentes cuando las ubicaciones estándar de persistencia (claves Run, tareas programadas) están limpias
- Cuando se observa a `WmiPrvSe.exe` generando procesos hijos inesperados

## Prerrequisitos

- Sysmon Event ID 19, 20, 21 (filtro/consumidor/vinculación de eventos WMI) habilitados
- Windows Event ID 5861 (registro de actividad WMI) de `Microsoft-Windows-WMI-Activity`
- Registro de PowerShell habilitado (Script Block Logging, Module Logging)
- Acceso al repositorio WMI para enumeración
- Plataforma SIEM para correlación de eventos

## Flujo de Trabajo

1. **Enumerar Suscripciones WMI Existentes**: Consulte todas las suscripciones permanentes a eventos WMI en los sistemas objetivo. Un sistema limpio suele tener muy pocas o ninguna suscripción permanente, lo que facilita detectar anomalías.
2. **Monitorear Creación de Eventos WMI (Sysmon 19/20/21)**: Sysmon Event 19 captura actividad de `WmiEventFilter`, Event 20 captura `WmiEventConsumer` y Event 21 captura la vinculación `WmiEventConsumerToFilter`.
3. **Analizar Tipos de Consumidor**: Enfóquese en `ActiveScriptEventConsumer` (ejecuta VBScript/JScript) y `CommandLineEventConsumer` (ejecuta comandos), ya que son los tipos peligrosos utilizados para persistencia.
4. **Revisar Disparadores del Filtro de Eventos**: Examine qué activa la suscripción. Los disparadores maliciosos comunes incluyen el inicio del sistema (`Win32_ProcessStartTrace`), inicio de sesión de usuario o intervalos de ejecución temporizados.
5. **Investigar Procesos Hijos de WmiPrvSe.exe**: Cuando se dispara una suscripción WMI, la acción la ejecuta `WmiPrvSe.exe`. Busque procesos hijos inusuales de `WmiPrvSe.exe`.
6. **Correlacionar con Compilación MOF**: Detecte el uso de `mofcomp.exe`, que compila archivos MOF para crear suscripciones WMI de forma programática.
7. **Validar y Responder**: Confirme las suscripciones maliciosas, elimínelas y rastree hasta el vector de infección inicial.

## Conceptos Clave

| Concepto | Descripción |
|----------|-------------|
| T1546.003 | Event Triggered Execution: WMI Event Subscription |
| __EventFilter | Clase WMI que define la condición de activación |
| __EventConsumer | Clase WMI que define la acción a realizar |
| __FilterToConsumerBinding | Vincula un filtro con un consumidor |
| ActiveScriptEventConsumer | Consumidor que ejecuta VBScript o JScript |
| CommandLineEventConsumer | Consumidor que ejecuta líneas de comandos |
| WmiPrvSe.exe | Host de proveedor WMI que ejecuta las acciones de la suscripción |
| MOF File | Managed Object Format utilizado para definir objetos WMI |

## Consultas de Detección

### Splunk -- Creación de Suscripción WMI mediante Sysmon
```spl
index=sysmon (EventCode=19 OR EventCode=20 OR EventCode=21)
| eval event_type=case(EventCode=19, "EventFilter", EventCode=20, "EventConsumer", EventCode=21, "FilterToConsumerBinding")
| table _time Computer User event_type EventNamespace Name Query Destination Operation
```

### Splunk -- Suscripción WMI mediante Windows Event 5861
```spl
index=wineventlog source="Microsoft-Windows-WMI-Activity/Operational" EventCode=5861
| table _time Computer NamespaceName Operation PossibleCause
```

### PowerShell -- Enumerar Suscripciones WMI
```powershell
Get-WmiObject -Namespace root\subscription -Class __EventFilter
Get-WmiObject -Namespace root\subscription -Class __EventConsumer
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding
```

### KQL -- WmiPrvSe.exe Generando Procesos Hijos Sospechosos
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "wmiprvse.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")
| project Timestamp, DeviceName, FileName, ProcessCommandLine
```

### Regla Sigma
```yaml
title: WMI Event Subscription Persistence
status: stable
logsource:
    product: windows
    category: wmi_event
detection:
    selection_consumer:
        EventID: 20
        Destination|contains:
            - 'ActiveScriptEventConsumer'
            - 'CommandLineEventConsumer'
    condition: selection_consumer
level: high
tags:
    - attack.persistence
    - attack.t1546.003
```

## Escenarios Comunes

1. **Persistencia WMI de APT29**: Crea un `ActiveScriptEventConsumer` que ejecuta una puerta trasera en VBScript al iniciar el sistema, sobreviviendo a reinicios y restablecimientos de credenciales.
2. **Puerta Trasera WMI de Turla**: Utiliza el filtro `Win32_ProcessStartTrace` combinado con `CommandLineEventConsumer` para ejecución encubierta de comandos.
3. **Temporizador WMI de FIN8**: `__IntervalTimerEvent` basado en intervalos que dispara descargas de PowerShell codificado cada 30 minutos.
4. **Instalación Basada en MOF**: El adversario deposita un archivo `.mof` y lo compila con `mofcomp.exe` para crear suscripciones persistentes de forma silenciosa.

## Formato de Salida

```
Hunt ID: TH-WMI-[DATE]-[SEQ]
Host: [Hostname]
Subscription Name: [Filter/Consumer name]
Filter Query: [WQL trigger condition]
Consumer Type: [ActiveScript/CommandLine]
Consumer Action: [Script content or command]
Binding: [Filter-to-Consumer link]
Created: [Timestamp]
User Context: [SYSTEM/User]
Risk Level: [Critical/High/Medium/Low]
```
