---
name: implementacion-de-politica-de-control-de-dispositivos-usb
description: 'Implementa políticas de control de dispositivos USB para restringir el acceso no autorizado a medios extraíbles en endpoints, previniendo la exfiltración de datos y la introducción de malware a través de dispositivos USB. Úsese al desplegar control de dispositivos mediante Directivas de Grupo (GPO), Intune o plataformas EDR para aplicar restricciones USB. Se activa ante solicitudes relacionadas con control USB, política de medios extraíbles, control de dispositivos o prevención de pérdida de datos vía USB.

  '
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- control-usb
- control-de-dispositivos
- prevencion-de-perdida-de-datos
- medios-extraibles
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1055
- T1547
- T1059
- T1036
- T1048
---

# Implementación de Política de Control de Dispositivos USB

## Cuándo utilizarlo

Utiliza esta habilidad cuando:
- Restrinjas dispositivos de almacenamiento USB para evitar la exfiltración de datos o la introducción de malware
- Implementes políticas de control de dispositivos mediante GPO, Intune o módulos de control de dispositivos en EDR
- Crees listas blancas de USB para dispositivos autorizados mientras bloqueas todos los demás
- Cumplas requisitos de cumplimiento para el control de medios extraíbles (PCI DSS, HIPAA)

**No utilizar** para DLP basado en red ni restricciones de almacenamiento en la nube.

## Requisitos previos

- GPO de Active Directory o Microsoft Intune para el despliegue de políticas
- IDs de instancia de dispositivo (Device Instance IDs) de los dispositivos USB autorizados
- EDR con módulo de control de dispositivos (CrowdStrike, Microsoft Defender for Endpoint)
- Comprensión de las clases de dispositivos USB (almacenamiento masivo, HID, impresora, etc.)

## Flujo de trabajo

### Paso 1: Inventariar el Uso Actual de USB

```powershell
# Enumerate currently connected USB devices
Get-PnpDevice -Class USB | Select-Object InstanceId, FriendlyName, Status

# Query USB storage history from registry
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\*" |
  Select-Object FriendlyName, ContainerID, HardwareID

# Collect USB usage across fleet (via EDR or scripts)
# CrowdStrike: Investigate → USB Device Activity
# MDE: DeviceEvents | where ActionType == "UsbDriveMounted"
```

### Paso 2: Configurar Control de Dispositivos por GPO

```
Computer Configuration → Administrative Templates → System → Removable Storage Access

- All Removable Storage classes: Deny all access → Enabled
  (Block read AND write for all removable storage)

OR for granular control:
- CD and DVD: Deny read access → Enabled
- Removable Disks: Deny write access → Enabled (read-only USB)
- Tape Drives: Deny all access → Enabled
- WPD Devices: Deny all access → Enabled

To allow specific approved USB devices:
Computer Configuration → Administrative Templates → System → Device Installation
  → Device Installation Restrictions

- Prevent installation of devices not described by other policy settings → Enabled
- Allow installation of devices that match any of these device IDs → Enabled
  Add approved Device IDs: USB\VID_0781&PID_5583 (example: SanDisk Cruzer)
```

### Paso 3: Desplegar mediante Microsoft Defender for Endpoint

```xml
<!-- MDE Device Control policy (XML format) -->
<PolicyGroups>
  <Group Id="{d9a81dc0-1234-5678-9abc-def012345678}"
    Type="Device" Name="Approved USB Devices">
    <MatchClause>
      <MatchType>VID_PID</MatchType>
      <MatchData>0781_5583</MatchData> <!-- SanDisk -->
    </MatchClause>
  </Group>
</PolicyGroups>

<PolicyRules>
  <Rule Id="{rule-guid}" Name="Block unapproved USB storage">
    <IncludedIdList>
      <PrimaryId>RemovableMediaDevices</PrimaryId>
    </IncludedIdList>
    <ExcludedIdList>
      <GroupId>{d9a81dc0-1234-5678-9abc-def012345678}</GroupId>
    </ExcludedIdList>
    <Entry>
      <Type>Deny</Type>
      <AccessMask>63</AccessMask> <!-- All access -->
      <Options>4</Options> <!-- Show notification -->
    </Entry>
  </Rule>
</PolicyRules>
```

### Paso 4: Auditar y Monitorear

```
# Monitor USB events in SIEM:
# Windows Event ID 6416 - New external device recognized
# Windows Event ID 4663 - File access on removable media
# MDE: DeviceEvents where ActionType contains "Usb"

# Generate USB activity reports monthly
# Track: blocked attempts, approved device usage, exception requests
```

## Conceptos clave

| Término | Definición |
|------|-----------|
| **VID/PID** | Vendor ID y Product ID que identifican de manera única los modelos de dispositivos USB |
| **ID de Instancia de Dispositivo** | Identificador único para un dispositivo USB físico específico |
| **Control de Dispositivos** | Función de EDR/endpoint que restringe el acceso a dispositivos según tipo, fabricante o número de serie |
| **Clase USB** | Categoría de dispositivo USB (almacenamiento masivo `08h`, HID `03h`, impresora `07h`) |

## Herramientas y Sistemas

- **Microsoft Defender Device Control**: Módulo de MDE para políticas de restricción USB
- **CrowdStrike Falcon Device Control**: Aplicación de políticas USB basada en EDR
- **Directiva de Grupo (Removable Storage Access)**: Restricción USB integrada en Windows mediante GPO
- **Endpoint Protector**: Solución de terceros para control de dispositivos y DLP

## Errores comunes

- **Bloquear todos los USB sin excepción**: Los teclados y ratones son dispositivos USB HID. Bloquea solo la clase de almacenamiento masivo, no todo USB.
- **No comunicar la política a los usuarios**: Los bloqueos USB sin notificación generan tickets de soporte. Muestra una notificación explicando la política.
- **Ignorar USB-C y Thunderbolt**: Los equipos modernos usan USB-C para bases de acoplamiento, carga y almacenamiento. Las políticas deben distinguir entre almacenamiento USB y periféricos USB.
- **Ausencia de proceso para dispositivos aprobados**: Los usuarios con necesidades legítimas de USB (presentaciones, recolección en campo) requieren un proceso de excepción con dispositivos cifrados aprobados.
