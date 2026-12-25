---
name: monitorear-anomalias-de-trafico-scada-modbus
description: 'Monitorea el tráfico Modbus TCP en redes SCADA e ICS para detectar
  el uso anómalo de códigos de función, escrituras no autorizadas de registros y
  patrones de comunicación sospechosos. El analista utiliza inspección profunda de
  paquetes con pymodbus, Scapy y Zeek para establecer la línea base del comportamiento
  normal entre PLC y RTU, y luego aplica detección estadística y basada en reglas
  para identificar reconocimiento, manipulación de parámetros y ataques de denegación
  de servicio contra dispositivos Modbus en el puerto 502. Se activa para solicitudes
  de análisis de tráfico Modbus, monitoreo de redes SCADA, detección de anomalías
  en ICS, monitoreo de seguridad de PLC o detección de amenazas en redes OT.'
domain: cybersecurity
subdomain: ot-security
tags:
- Modbus-TCP
- SCADA
- seguridad-ICS
- inspeccion-profunda-de-paquetes
- deteccion-de-anomalias
- monitoreo-OT
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-05
mitre_attack:
- T0816
- T0836
- T0830
- T1595
---

# Monitoreo de anomalías en tráfico SCADA Modbus

## Cuándo utilizarlo

- Al supervisar redes OT/ICS en busca de comandos Modbus no autorizados dirigidos a PLC, RTU o HMI
- Al detectar actividad de reconocimiento como la enumeración de dispositivos Modbus (código de función 43, Read Device Identification)
- Al identificar operaciones de escritura no autorizadas (códigos de función 05, 06, 15, 16) en bobinas (coils) y registros de retención (holding registers) que puedan alterar parámetros físicos del proceso
- Al establecer una línea base de los patrones normales de comunicación Modbus y alertar sobre desviaciones en la distribución de códigos de función, rangos de registros o intervalos de tiempo
- Al investigar sospechas de sabotaje o amenazas internas que manipulen valores de procesos SCADA mediante escrituras en registros Modbus

**No uses** esta habilidad en redes sin autorización del propietario del activo, para inyección activa o fuzzing contra sistemas SCADA en producción, ni como reemplazo de los sistemas instrumentados de seguridad (SIS) que protegen el proceso físico.

## Requisitos previos

- Tap de red o puerto SPAN en el segmento de red OT que transporta tráfico Modbus TCP (puerto 502)
- Python 3.9+ con `pymodbus` (>=3.6), `scapy` (>=2.5) y `pandas` para el análisis de tráfico
- Zeek (anteriormente Bro) instalado con el analizador de protocolo Modbus habilitado para registro pasivo del tráfico
- Wireshark o `tshark` para la captura inicial de paquetes y validación de la estructura de tramas Modbus
- Un periodo de línea base de operación normal (mínimo 48-72 horas) para establecer perfiles de comunicación por par de dispositivos
- Diagrama de red que identifique las relaciones maestro-esclavo Modbus, direcciones IP de los dispositivos y uso esperado de códigos de función

## Flujo de trabajo

### Paso 1: Capturar y analizar tráfico Modbus TCP

Establece el monitoreo pasivo en el segmento de red OT y comienza a capturar tramas Modbus TCP:

- **Configurar tap de red**: Posiciona la interfaz de monitoreo en el puerto SPAN que refleja la VLAN con tráfico Modbus TCP entre los servidores HMI/SCADA y los PLC. Verifica la captura bidireccional con `tcpdump -i eth0 port 502 -c 100 -w modbus_capture.pcap`.
- **Analizar la estructura de la trama Modbus TCP**: Cada trama Modbus TCP contiene un encabezado MBAP (Modbus Application Protocol) de 7 bytes seguido de la PDU. El encabezado MBAP incluye:
  - Transaction Identifier (2 bytes): Empareja solicitudes con respuestas
  - Protocol Identifier (2 bytes): Siempre `0x0000` para Modbus
  - Length (2 bytes): Número de bytes siguientes incluido el Unit ID
  - Unit Identifier (1 byte): Dirección del dispositivo esclavo (0-247)
- **Extraer códigos de función con Scapy**: Usa el módulo contrib de Modbus de Scapy para diseccionar los paquetes capturados y extraer códigos de función, direcciones de registros y valores:
  ```python
  from scapy.all import rdpcap, TCP
  from scapy.contrib.modbus import ModbusADURequest, ModbusADUResponse

  packets = rdpcap("modbus_capture.pcap")
  for pkt in packets:
      if pkt.haslayer(ModbusADURequest):
          adu = pkt[ModbusADURequest]
          print(f"Src: {pkt['IP'].src} -> Dst: {pkt['IP'].dst} "
                f"Unit: {adu.unitId} FuncCode: {adu.funcCode}")
  ```
- **Habilitar el registro Modbus en Zeek**: Configura Zeek con `@load policy/protocols/modbus/known-masters-slaves` para generar entradas en `modbus.log` con marca de tiempo, IP de origen/destino, código de función y respuestas de excepción. Esto brinda registro pasivo continuo sin scripts personalizados.
- **Validar la integridad de las tramas**: Comprueba si existen tramas Modbus malformadas donde el campo Length del MBAP no coincida con la longitud real de la PDU, el Protocol Identifier no sea `0x0000` o el Unit Identifier esté fuera del rango esperado para la red monitoreada.

### Paso 2: Establecer la línea base de patrones de comunicación normales

Construye un perfil de comportamiento del tráfico Modbus legítimo para distinguir la operación normal de las anomalías:

- **Catalogar la distribución de códigos de función**: Registra la frecuencia de cada código de función por par origen-destino durante el periodo de línea base. En entornos SCADA típicos, las operaciones de lectura (FC 01-04) superan ampliamente a las de escritura (FC 05, 06, 15, 16), a menudo en proporciones superiores a 100:1. Un aumento repentino en los códigos de función de escritura es un fuerte indicador de manipulación del proceso.
  ```
  Normal baseline example (72-hour period):
  HMI (10.1.1.10) -> PLC (10.1.1.50):
    FC 03 (Read Holding Registers):  432,180 packets  (97.2%)
    FC 04 (Read Input Registers):     10,540 packets  (2.4%)
    FC 06 (Write Single Register):     1,780 packets  (0.4%)
    FC 16 (Write Multiple Registers):      0 packets  (0.0%)
    FC 43 (Read Device ID):               0 packets  (0.0%)
  ```
- **Mapear rangos de direcciones de registros**: Documenta qué rangos de holding registers y coils consulta cada maestro. Los PLC suelen exponer bloques específicos para monitoreo (por ejemplo, registros 0-99 para valores de proceso y 100-199 para consignas o setpoints). El acceso a registros fuera del rango documentado indica reconocimiento o error de configuración.
- **Establecer perfiles temporales**: Calcula el intervalo de sondeo (media y desviación estándar) para cada par maestro-esclavo. El sondeo SCADA es altamente periódico, normalmente entre 100 ms y 5 s. Desviaciones superiores a 3 desviaciones estándar respecto a la media sugieren problemas de red o tráfico inyectado desde un maestro no autorizado.
- **Identificar maestros autorizados**: Registra todas las direcciones IP que inician solicitudes Modbus (rol de maestro). En una red OT debidamente segmentada, solo el servidor HMI y la estación de ingeniería deberían actuar como maestros Modbus. Cualquier nueva IP de origen que envíe solicitudes Modbus resulta sospechosa de inmediato.
- **Rangos de valores de registros**: Para los registros críticos del proceso (temperaturas, presiones, caudales, consignas), registra el mínimo, máximo, media y desviación estándar observados durante la operación normal. Los valores fuera de los límites físicos del proceso indican fallo de sensor o manipulación maliciosa.

### Paso 3: Detectar anomalías de códigos de función

Aplica detección basada en reglas y estadística para identificar el uso sospechoso de códigos de función:

- **Detección de escritura no autorizada**: Alerta cuando un código de función de escritura Modbus (05, 06, 15, 16) provenga de una IP de origen que no figure en la lista de escritores autorizados, o cuando la frecuencia de escrituras supere el umbral de la línea base:
  ```python
  WRITE_FUNCTION_CODES = {5, 6, 15, 16}
  AUTHORIZED_WRITERS = {"10.1.1.10", "10.1.1.11"}  # HMI and engineering WS

  def check_unauthorized_write(src_ip, function_code):
      if function_code in WRITE_FUNCTION_CODES and src_ip not in AUTHORIZED_WRITERS:
          return {
              "alert": "UNAUTHORIZED_MODBUS_WRITE",
              "severity": "CRITICAL",
              "src_ip": src_ip,
              "function_code": function_code,
              "description": f"Write FC {function_code} from unauthorized source {src_ip}"
          }
      return None
  ```
- **Detección de reconocimiento**: El código de función 43 (Read Device Identification) y el código de función 08 (Diagnostics) rara vez se utilizan durante la operación normal. Cualquier aparición desde una estación ajena a ingeniería indica enumeración de dispositivos. Detecta también el escaneo secuencial en el que un único origen consulta múltiples Unit ID en una ventana corta.
- **Monitoreo de respuestas de excepción**: Los códigos de excepción Modbus (01: Illegal Function, 02: Illegal Data Address, 03: Illegal Data Value) en las respuestas indican que el maestro envió una solicitud inválida. Una ráfaga de excepciones sugiere fuzzing o ataques a nivel de protocolo:
  ```
  Exception response correlation:
  - Isolated exception (1-2 per hour): Normal operational error
  - Burst (>10 per minute): Active scanning or fuzzing attempt
  - Continuous (>100 per hour): Denial-of-service or tool malfunction
  ```
- **Detección de códigos de función prohibidos**: Algunos entornos prohíben por completo ciertos códigos de función. Los códigos 07 (Read Exception Status), 08 (Diagnostics), 17 (Report Slave ID) y 43 (Read Device Identification) son funciones de diagnóstico que no deberían aparecer en tráfico SCADA de producción. Genera alerta ante cualquier aparición.
- **Anomalía de frecuencia de códigos de función**: Calcula el estadístico chi-cuadrado comparando la distribución observada frente a la línea base. Una desviación significativa (p < 0.01) dispara una alerta incluso si ningún código individual cruza su umbral.

### Paso 4: Monitorear valores de registros ante manipulación de procesos

Detecta intentos de manipular parámetros físicos mediante el análisis de los valores escritos:

- **Monitoreo de cambios en consignas (setpoints)**: Registra todas las escrituras en holding registers que controlan consignas del proceso (temperaturas, presiones, posiciones de válvulas, velocidades de motores). Alerta cuando:
  - El nuevo valor supere el rango operativo seguro definido
  - La tasa de cambio exceda la capacidad física del proceso (por ejemplo, una consigna de temperatura saltando 50 grados en una sola escritura)
  - Varias consignas cambien simultáneamente, lo cual no coincide con el comportamiento normal de un operador
  ```python
  REGISTER_LIMITS = {
      40001: {"name": "Reactor Temperature Setpoint", "min": 50, "max": 200, "unit": "C",
              "max_rate": 5},   # Max 5 degrees per write cycle
      40010: {"name": "Pump Speed", "min": 0, "max": 3600, "unit": "RPM",
              "max_rate": 200},  # Max 200 RPM change per cycle
      40020: {"name": "Valve Position", "min": 0, "max": 100, "unit": "%",
              "max_rate": 10},   # Max 10% per cycle
  }

  def check_register_value(register_addr, new_value, previous_value):
      if register_addr not in REGISTER_LIMITS:
          return None
      limits = REGISTER_LIMITS[register_addr]
      alerts = []
      if new_value < limits["min"] or new_value > limits["max"]:
          alerts.append({
              "alert": "REGISTER_VALUE_OUT_OF_RANGE",
              "severity": "CRITICAL",
              "register": register_addr,
              "name": limits["name"],
              "value": new_value,
              "range": f"{limits['min']}-{limits['max']} {limits['unit']}"
          })
      if previous_value is not None:
          rate = abs(new_value - previous_value)
          if rate > limits["max_rate"]:
              alerts.append({
                  "alert": "REGISTER_VALUE_EXCESSIVE_RATE",
                  "severity": "HIGH",
                  "register": register_addr,
                  "name": limits["name"],
                  "change": rate,
                  "max_allowed": limits["max_rate"]
              })
      return alerts if alerts else None
  ```
- **Monitoreo de estado de bobinas (coils)**: Registra las escrituras en coils (FC 05, FC 15) que controlan salidas discretas (encendido/apagado de bombas, apertura/cierre de válvulas, disyuntores). Detecta conmutaciones rápidas (más de N cambios de estado por minuto) que puedan indicar intentos de daño físico a los equipos.
- **Anomalía en patrones de lectura de registros**: Si un maestro comienza a leer rangos de registros a los que nunca había accedido antes, esto puede indicar a un atacante usando una HMI comprometida para mapear la memoria del PLC antes de un ataque de escritura dirigido.
- **Correlación con datos del proceso**: Cuando esté disponible, compara los valores reportados por Modbus frente a sensores de proceso independientes (por ejemplo, el historiador). Las discrepancias entre ambos indican suplantación de sensores o manipulación de registros.

### Paso 5: Detectar anomalías a nivel de red

Identifica anomalías en los patrones de comunicación que puedan indicar ataques de intermediario, repetición (replay) o denegación de servicio:

- **Detección de maestro no autorizado (rogue master)**: Alerta cuando una nueva IP de origen inicie conexiones Modbus TCP hacia el puerto 502 de cualquier esclavo. Mantén una lista blanca de IP maestras autorizadas y genera una alerta crítica ante cualquier conexión desde un origen desconocido:
  ```python
  AUTHORIZED_MASTERS = {"10.1.1.10", "10.1.1.11"}

  def detect_rogue_master(src_ip, dst_ip, dst_port):
      if dst_port == 502 and src_ip not in AUTHORIZED_MASTERS:
          return {
              "alert": "ROGUE_MODBUS_MASTER",
              "severity": "CRITICAL",
              "src_ip": src_ip,
              "target_slave": dst_ip,
              "description": "Unauthorized device initiating Modbus connection"
          }
      return None
  ```
- **Anomalía de Transaction ID**: Modbus TCP usa Transaction ID para emparejar solicitudes y respuestas. En operación normal se incrementan secuencialmente por maestro. Detecta:
  - Transaction ID duplicados provenientes de distintos orígenes (indicador de replay)
  - Saltos o reinicios en el Transaction ID (indicador de secuestro de sesión)
  - Respuestas con Transaction ID que no coinciden con ninguna solicitud reciente (respuesta inyectada)
- **Detección de anomalías temporales**: Calcula los tiempos entre llegadas de paquetes para cada par maestro-esclavo. Marca desviaciones mayores a 3 desviaciones estándar mediante una ventana deslizante:
  ```python
  import numpy as np
  from collections import defaultdict

  class TimingAnomalyDetector:
      def __init__(self, window_size=1000, threshold_sigma=3.0):
          self.windows = defaultdict(list)
          self.window_size = window_size
          self.threshold_sigma = threshold_sigma

      def check(self, src_ip, dst_ip, timestamp):
          key = (src_ip, dst_ip)
          window = self.windows[key]
          if len(window) > 0:
              interval = timestamp - window[-1]
              if len(window) >= 100:
                  mean = np.mean(np.diff(window[-100:]))
                  std = np.std(np.diff(window[-100:]))
                  if std > 0 and abs(interval - mean) > self.threshold_sigma * std:
                      return {
                          "alert": "TIMING_ANOMALY",
                          "severity": "MEDIUM",
                          "pair": f"{src_ip}->{dst_ip}",
                          "interval": interval,
                          "expected_mean": mean,
                          "deviation_sigma": abs(interval - mean) / std
                      }
          window.append(timestamp)
          if len(window) > self.window_size:
              window.pop(0)
          return None
  ```
- **Detección de inundación de conexiones**: Monitorea la tasa de nuevas conexiones TCP al puerto 502 por dispositivo esclavo. Los esclavos Modbus suelen manejar entre 1 y 5 conexiones persistentes. Más de 10 intentos por minuto hacia un mismo esclavo indica DoS por inundación o escaneo.
- **Anomalía de tamaño de payload**: El tamaño máximo de la PDU Modbus es 253 bytes. Alerta sobre tramas sobredimensionadas que excedan los límites del protocolo, ya que pueden indicar intentos de desbordamiento de búfer contra firmware vulnerable de PLC.

## Conceptos clave

| Término | Definición |
|------|------------|
| **Modbus TCP** | Protocolo de capa de aplicación que encapsula tramas Modbus en TCP/IP usando el puerto 502. Emplea un encabezado MBAP de 7 bytes (Transaction ID, Protocol ID, Length, Unit ID) seguido de la PDU Modbus con el código de función y los datos. |
| **Código de función** | Identificador de un byte en la PDU Modbus que especifica la operación: lectura de coils (01), entradas discretas (02), holding registers (03), input registers (04), escritura de un coil (05), un registro (06), múltiples coils (15), múltiples registros (16), diagnóstico (08) e identificación de dispositivo (43). |
| **Encabezado MBAP** | Encabezado Modbus Application Protocol utilizado en Modbus TCP. Contiene el Transaction ID para emparejar solicitud/respuesta, Protocol ID (siempre `0x0000` para Modbus), Length de los bytes restantes y Unit Identifier para direccionar esclavos tras pasarelas. |
| **Holding Register** | Registro de lectura/escritura de 16 bits en un esclavo Modbus en el rango 40001-49999 (dirección de protocolo 0-9998). Se usa para consignas, configuración y valores de control. Objetivo principal para ataques de manipulación de procesos. |
| **Coil** | Elemento de datos de un solo bit de lectura/escritura en el rango 00001-09999. Controla salidas discretas (válvulas, bombas, disyuntores). Las escrituras (FC 05/15) en coils pueden afectar directamente el estado físico del equipo. |
| **Inspección profunda de paquetes (DPI)** | Análisis más allá de los encabezados TCP/IP hacia el payload de capa de aplicación Modbus para extraer códigos de función, direcciones de registros y valores. Necesario porque los firewalls estándar solo inspeccionan IP/puerto. |
| **Maestro no autorizado (Rogue Master)** | Dispositivo no autorizado que envía solicitudes Modbus a dispositivos esclavos. En entornos OT, solo los servidores HMI y estaciones de ingeniería designados deberían actuar como maestros Modbus. |
| **Línea base de valores de registros** | Perfil estadístico (mínimo, máximo, media, desviación estándar) de los valores observados en registros específicos durante la operación normal. Las desviaciones fuera de los límites físicos indican fallo de sensor o manipulación maliciosa. |

## Herramientas y sistemas

- **pymodbus**: Librería Python para la implementación del protocolo Modbus compatible con TCP, RTU y ASCII. Se utiliza para construir clientes/servidores personalizados, analizar paquetes y simular comunicación maestro-esclavo en entornos de prueba.
- **Scapy (`contrib.modbus`)**: Marco de manipulación de paquetes con disector Modbus TCP para construir, analizar y capturar tramas Modbus con acceso a nivel de campo a encabezados MBAP, códigos de función y registros.
- **Zeek (anteriormente Bro)**: Monitor de seguridad de red con analizador nativo de Modbus que genera registros estructurados (`modbus.log`) para cada transacción.
- **Wireshark/tshark**: Analizador de protocolos de red con disector Modbus TCP integrado para inspección visual, filtrado por código de función (`modbus.func_code == 6`) y exportación de campos.
- **GRFICSv2**: Entorno ICS virtual de código abierto para investigación de seguridad que simula un proceso químico con PLC, HMI e historiador conectados por Modbus.
- **Suricata**: IDS/IPS de red compatible con el protocolo Modbus mediante reglas de capa de aplicación que evalúan códigos de función, registros y valores en tiempo real.

## Escenarios comunes

### Escenario: Detección de manipulación no autorizada de parámetros en una planta de tratamiento de agua

**Contexto**: Una instalación de tratamiento de agua utiliza Modbus TCP para comunicar el servidor SCADA (`10.1.1.10`) con seis PLC que controlan bombas de dosificación química, válvulas de filtración y medidores de caudal. El equipo de seguridad despliega monitoreo pasivo Modbus tras una alerta del sector sobre ataques contra servicios de agua.

**Enfoque**:
1. Despliega un tap de red en el switch de la VLAN OT reflejando todo el tráfico del puerto 502 hacia la interfaz de monitoreo. Ejecuta Zeek con registro Modbus y el analizador Python en paralelo.
2. Establece una línea base de 72 horas durante operación normal, catalogando la distribución de códigos de función, patrones de acceso a registros e intervalos de sondeo para los seis pares maestro-esclavo.
3. La línea base revela que el servidor SCADA solo utiliza FC 03 y FC 06 hacia el PLC-3 (dosificación química), con escrituras 2-4 veces al día durante los cambios de turno.
4. El día 5, el analizador detecta FC 16 (Write Multiple Registers) desde `10.1.1.10` hacia el PLC-3, nunca observado en la línea base, apuntando a los registros 40050-40055 que controlan las tasas de dosificación de cloro.
5. Segundos después salta una segunda alerta: la consigna de cloro en el registro 40050 cambió de 2.5 mg/L a 25.0 mg/L, superando el máximo seguro de 4.0 mg/L.
6. Al cruzar con los registros de la red TI se descubre que el servidor SCADA fue accedido por RDP desde una conexión VPN no autorizada 20 minutos antes del tráfico anómalo.
7. Se notifica al equipo de operaciones, se coloca el PLC en control manual y el equipo de respuesta a incidentes aísla el servidor SCADA comprometido.

**Errores comunes**:
- Depender únicamente del monitoreo de red TI (firewalls, IDS) que no inspecciona la capa de aplicación Modbus y solo vería una conexión TCP normal al puerto 502
- No definir rangos operativos seguros por registro, pasando por alto el cambio peligroso de dosificación
- Establecer una línea base demasiado corta (por ejemplo, 4 horas) y omitir escrituras legítimas poco frecuentes que solo ocurren en cambios de turno o mantenimientos
- No correlacionar anomalías de red OT con eventos de red TI, perdiendo el rastro de la sesión RDP

### Escenario: Identificación de enumeración de dispositivos Modbus desde una estación de ingeniería comprometida

**Contexto**: El SOC de una planta de manufactura observa actividad inusual desde una estación de ingeniería (`10.1.2.20`) autorizada para programar PLC. El equipo de seguridad OT utiliza el monitoreo Modbus para determinar si está siendo empleada para reconocimiento.

**Enfoque**:
1. Filtra los registros de tráfico Modbus de las últimas 24 horas para `10.1.2.20` y compáralos con su perfil base.
2. La línea base muestra que `10.1.2.20` solo se comunica con PLC-1 (`10.1.1.50`) durante ventanas de mantenimiento usando FC 03 y FC 06 (~200 paquetes por sesión).
3. La detección de anomalías identifica que `10.1.2.20` envió FC 43 (Read Device Identification) a 15 direcciones IP distintas de la VLAN OT en 10 minutos, sin contacto previo.
4. El análisis adicional revela lecturas FC 03 sobre los rangos 0-9999 en bloques de 125 registros por solicitud, mapeando sistemáticamente el espacio de memoria de cada PLC.
5. Se aísla la estación de ingeniería, se inicia la captura forense y se bloquea todo el tráfico Modbus desde esa IP en el firewall OT.

**Errores comunes**:
- No marcar la estación de ingeniería solo por figurar en la lista blanca de maestros autorizados, ignorando la desviación drástica de su perfil base
- No detectar el escaneo secuencial de registros porque cada lectura FC 03 individual es válida; solo el patrón agregado revela el reconocimiento
- Bloquear la estación antes de capturar evidencia forense del alcance del ataque

## Formato de salida

```
## Modbus Traffic Anomaly Report

**Monitoring Period**: 2026-03-15 00:00:00 UTC to 2026-03-15 23:59:59 UTC
**Network Segment**: OT VLAN 10 (10.1.1.0/24)
**Packets Analyzed**: 2,847,320
**Anomalies Detected**: 4

---

### Alert 1: Unauthorized Write Operation

**Timestamp**: 2026-03-15 14:23:17 UTC
**Severity**: CRITICAL
**Source**: 10.1.2.20 (Engineering Workstation)
**Destination**: 10.1.1.52 (PLC-3 Chemical Dosing)
**Function Code**: 16 (Write Multiple Registers)
**Registers**: 40050-40055
**Values Written**: [250, 100, 0, 1, 3600, 1]
**Baseline**: FC 16 never observed for this source-destination pair

**Context**: Register 40050 (Chlorine Dosing Rate) changed from 25 to 250
(safe range: 10-40). Register 40054 (Dosing Timer) changed from 1800 to 3600.
Combined effect would double chlorine concentration over extended period.

**Recommended Action**: Immediately verify physical process state. Isolate
source device. Check register values against expected setpoints with
plant operator.

---

### Alert 2: Device Enumeration Detected

**Timestamp**: 2026-03-15 14:20:05 to 14:20:47 UTC
**Severity**: HIGH
**Source**: 10.1.2.20
**Targets**: 10.1.1.50, 10.1.1.51, 10.1.1.52, 10.1.1.53, 10.1.1.54 (+10 more)
**Function Code**: 43 (Read Device Identification)
**Baseline**: FC 43 never observed from this source

**Context**: Sequential scanning of 15 devices in 42 seconds. Device
identification responses reveal PLC vendor, model, and firmware versions
for all scanned devices.

**Recommended Action**: Investigate source workstation for compromise
indicators. Block FC 43 from non-engineering subnets at OT firewall.
```
