---
name: evaluacion-de-seguridad-bluetooth
description: Evalúe la seguridad de dispositivos Bluetooth Low Energy (BLE) utilizando la librería asyncio bleak de Python para descubrir dispositivos cercanos, enumerar servicios y características GATT y señalar accesos de lectura/escritura no cifrados o no autenticados a datos sensibles. Úsese al auditar dispositivos BLE de IoT, salud, fitness o hogar inteligente en busca de configuraciones de emparejamiento débiles o huellas de dispositivos vulnerables conocidas.
domain: cybersecurity
subdomain: wireless-security
tags:
- bluetooth
- ble
- gatt
- seguridad-inalambrica
nist_csf:
- PR.IR-01
- DE.CM-01
- ID.AM-03
mitre_attack:
- T1557
- T1040
---

# Evaluación de seguridad Bluetooth

## Descripción general

Esta habilidad cubre la realización de evaluaciones de seguridad de Bluetooth Low Energy (BLE) utilizando la librería `bleak` de Python. Los dispositivos BLE son omnipresentes en aplicaciones de IoT, salud, fitness y hogar inteligente, y muchos se distribuyen con controles de seguridad débiles o ausentes. Esta evaluación identifica características GATT sin cifrar, dispositivos que transmiten datos sensibles, huellas de dispositivos vulnerables conocidas y configuraciones de emparejamiento aseguradas de forma incorrecta.

El agente utiliza la API asyncio de `bleak` para descubrir dispositivos BLE cercanos, conectarse a los dispositivos objetivo, enumerar todos los servicios y características GATT, y analizar las propiedades de seguridad de cada característica. Marca aquellas características que permiten acceso de lectura o escritura sin autenticación ni cifrado a datos sensibles e identifica dispositivos que coinciden con perfiles vulnerables conocidos.

## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que involucren evaluación de seguridad Bluetooth.
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados.
- Al ejecutar pruebas de seguridad programadas o actividades de auditoría.
- Al validar controles de seguridad mediante pruebas prácticas.

## Requisitos previos

- Python 3.9 o superior.
- Librería `bleak` (`pip install bleak`).
- Adaptador Bluetooth compatible con BLE (Bluetooth 4.0+).
- Linux: BlueZ 5.43+ con permisos de D-Bus.
- Windows: Windows 10 versión 1709+ con soporte Bluetooth.
- macOS: macOS 10.15+ con CoreBluetooth.

## Pasos

1. **Escanear dispositivos BLE**: utilice `BleakScanner` para descubrir todos los dispositivos BLE que estén anunciándose dentro del alcance. Capture el nombre del dispositivo, la dirección MAC, la intensidad de señal RSSI y los UUID de servicio anunciados.

2. **Identificar dispositivos objetivo**: filtre los dispositivos descubiertos por patrón de nombre, dirección o intensidad mínima de señal. Marque los dispositivos que transmitan nombres predeterminados o conocidos por ser vulnerables.

3. **Conectar y enumerar servicios GATT**: utilice `BleakClient` para conectarse al dispositivo objetivo e iterar sobre todos los servicios GATT. Para cada servicio, registre el UUID, la descripción y las características contenidas.

4. **Analizar las propiedades de las características**: para cada característica, examine sus propiedades (`read`, `write`, `write-without-response`, `notify`, `indicate`). Señale aquellas que expongan acceso de lectura o escritura sin requerir autenticación ni cifrado.

5. **Comprobar UUID vulnerables conocidos**: compare los UUID de servicios y características descubiertos contra una base de datos de servicios sensibles o vulnerables conocidos (Heart Rate, Blood Pressure, Device Information, Battery Level) que deberían requerir cifrado.

6. **Detectar exposición de datos sin cifrar**: intente leer características que deberían estar protegidas. Las lecturas exitosas sin autenticación de datos sensibles indican controles de seguridad ausentes.

7. **Generar informe de seguridad**: compile todos los hallazgos en un informe JSON estructurado con clasificaciones de severidad y recomendaciones de remediación.

## Salida esperada

```json
{
  "assessment_type": "ble_security_audit",
  "target_device": {
    "name": "SmartBand-XR",
    "address": "AA:BB:CC:DD:EE:FF",
    "rssi": -42
  },
  "services_found": 5,
  "characteristics_found": 18,
  "findings": [
    {
      "severity": "high",
      "finding": "Heart Rate Measurement readable without encryption",
      "uuid": "00002a37-0000-1000-8000-00805f9b34fb",
      "properties": ["read", "notify"],
      "remediation": "Enable encryption requirement on characteristic"
    }
  ],
  "risk_score": 7.5
}
```
