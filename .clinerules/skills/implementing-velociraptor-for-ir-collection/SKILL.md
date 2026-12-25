---
name: implementacion-de-velociraptor-para-recoleccion-ir
description: Despliega y configura Velociraptor para la recolección escalable de artefactos forenses en endpoints durante la respuesta a incidentes mediante consultas VQL, cacerías (hunts) y paquetes de artefactos preconstruidos en entornos Windows, Linux y macOS.
domain: cybersecurity
subdomain: incident-response
tags:
- velociraptor
- dfir
- recoleccion-en-endpoints
- vql
- artefactos-forenses
- rapid7
- caza-de-amenazas
- respuesta-a-incidentes
mitre_attack:
- T1486
- T1490
- T1070
- T1078
- T1005
d3fend_techniques:
- Executable Denylisting
- Execution Isolation
- File Metadata Consistency Validation
- Content Format Conversion
- File Content Analysis
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---


# Implementación de Velociraptor para Recolección IR

## Descripción general

Velociraptor es una avanzada plataforma de código abierto para monitoreo de endpoints, análisis forense digital y respuesta a incidentes desarrollada por Rapid7. Utiliza el lenguaje Velociraptor Query Language (VQL) para crear artefactos personalizados que recopilan, consultan y monitorean prácticamente cualquier aspecto de un endpoint. Velociraptor permite a los equipos de respuesta a incidentes recolectar y examinar rápidamente artefactos forenses en toda una red, soportando despliegues a gran escala con un impacto mínimo en el rendimiento. La arquitectura cliente-servidor con comunicación Fleetspeak habilita la recolección en tiempo real desde miles de endpoints simultáneamente, permitiendo que los equipos fuera de línea ejecuten las cacerías al reconectarse.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de Velociraptor para recolección en respuesta a incidentes en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Familiaridad con conceptos y herramientas de respuesta a incidentes
- Acceso a un entorno de pruebas o laboratorio para ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Arquitectura

### Componentes
- **Servidor Velociraptor**: Consola de gestión central con interfaz web y API
- **Cliente Velociraptor (Agente)**: Agente ligero desplegado en los endpoints
- **Fleetspeak**: Marco de comunicación entre cliente y servidor
- **Motor VQL**: Motor del lenguaje de consultas para recolección de artefactos
- **Filestore**: Almacenamiento del lado del servidor para los artefactos recolectados
- **Datastore**: Almacenamiento de metadatos para cacerías, flujos e información de clientes

### Plataformas Soportadas
- Windows (7+, Server 2008R2+)
- Linux (Debian, Ubuntu, CentOS, RHEL)
- macOS (10.13+)

## Despliegue

### Instalación del Servidor
```bash
# Download latest release
wget https://github.com/Velocidex/velociraptor/releases/latest/download/velociraptor-linux-amd64

# Generate server configuration
./velociraptor-linux-amd64 config generate -i

# Start the server
./velociraptor-linux-amd64 --config server.config.yaml frontend

# Or run as systemd service
sudo cp velociraptor-linux-amd64 /usr/local/bin/velociraptor
sudo velociraptor --config /etc/velociraptor/server.config.yaml service install
```

### Despliegue de Clientes
```bash
# Repack client MSI for Windows deployment
velociraptor --config server.config.yaml config client > client.config.yaml
velociraptor config repack --msi velociraptor-windows-amd64.msi client.config.yaml output.msi

# Deploy via Group Policy, SCCM, or Intune
# Client runs as a Windows service: "Velociraptor"

# Linux client deployment
velociraptor --config client.config.yaml client -v

# macOS client deployment
velociraptor --config client.config.yaml client -v
```

### Despliegue con Docker
```bash
docker run --name velociraptor \
  -v /opt/velociraptor:/velociraptor/data \
  -p 8000:8000 -p 8001:8001 -p 8889:8889 \
  velocidex/velociraptor
```

## Recolección Principal de Artefactos IR

### Artefactos Forenses de Windows

```sql
-- Collect Windows Event Logs
SELECT * FROM Artifact.Windows.EventLogs.EvtxHunter(
  EvtxGlob="C:/Windows/System32/winevt/Logs/*.evtx",
  IDRegex="4624|4625|4648|4672|4688|4698|4769|7045"
)

-- Collect Prefetch files for execution evidence
SELECT * FROM Artifact.Windows.Forensics.Prefetch()

-- Collect Shimcache entries
SELECT * FROM Artifact.Windows.Registry.AppCompatCache()

-- Collect Amcache entries
SELECT * FROM Artifact.Windows.Forensics.Amcache()

-- Collect UserAssist data
SELECT * FROM Artifact.Windows.Forensics.UserAssist()

-- Collect NTFS MFT timestamps
SELECT * FROM Artifact.Windows.NTFS.MFT(
  MFTFilename="C:/$MFT",
  FileRegex=".(exe|dll|ps1|bat|cmd)$"
)

-- Collect scheduled tasks
SELECT * FROM Artifact.Windows.System.TaskScheduler()

-- Collect running processes with hashes
SELECT * FROM Artifact.Windows.System.Pslist()

-- Collect network connections
SELECT * FROM Artifact.Windows.Network.Netstat()

-- Collect DNS cache
SELECT * FROM Artifact.Windows.Network.DNSCache()

-- Collect browser history
SELECT * FROM Artifact.Windows.Applications.Chrome.History()

-- Collect PowerShell history
SELECT * FROM Artifact.Windows.Forensics.PowerShellHistory()

-- Collect autoruns/persistence
SELECT * FROM Artifact.Windows.Persistence.PermanentWMIEvents()
SELECT * FROM Artifact.Windows.System.Services()
SELECT * FROM Artifact.Windows.System.StartupItems()
```

### Artefactos Forenses de Linux

```sql
-- Collect auth logs
SELECT * FROM Artifact.Linux.Sys.AuthLogs()

-- Collect bash history
SELECT * FROM Artifact.Linux.Forensics.BashHistory()

-- Collect crontab entries
SELECT * FROM Artifact.Linux.Sys.Crontab()

-- Collect running processes
SELECT * FROM Artifact.Linux.Sys.Pslist()

-- Collect network connections
SELECT * FROM Artifact.Linux.Network.Netstat()

-- Collect SSH authorized keys
SELECT * FROM Artifact.Linux.Ssh.AuthorizedKeys()

-- Collect systemd services
SELECT * FROM Artifact.Linux.Services()
```

### Recolección de Triaje (Todo en Uno)

```sql
-- Windows Triage Collection artifact
-- Collects event logs, prefetch, registry, browser data, and more
SELECT * FROM Artifact.Windows.KapeFiles.Targets(
  Device="C:",
  _AllFiles=FALSE,
  _EventLogs=TRUE,
  _Prefetch=TRUE,
  _RegistryHives=TRUE,
  _WebBrowsers=TRUE,
  _WindowsTimeline=TRUE
)
```

## Operaciones de Cacería (Hunt)

### Crear una Cacería
```
1. Navigate to Hunt Manager in Velociraptor Web UI
2. Click "New Hunt"
3. Configure:
   - Description: "IR Triage - Case 2025-001"
   - Include/Exclude labels for targeting
   - Artifact selection (e.g., Windows.Forensics.Prefetch)
   - Resource limits (CPU, IOPS, timeout)
4. Launch hunt
5. Monitor progress in real-time
```

### Ejemplos de Cacerías VQL

```sql
-- Hunt for specific file hash across all endpoints
SELECT * FROM Artifact.Generic.Detection.HashHunter(
  Hashes="e99a18c428cb38d5f260853678922e03"
)

-- Hunt for YARA signatures in memory
SELECT * FROM Artifact.Windows.Detection.Yara.Process(
  YaraRule='rule malware { strings: $s1 = "malicious_string" condition: $s1 }'
)

-- Hunt for Sigma rule matches in event logs
SELECT * FROM Artifact.Server.Import.SigmaRules()

-- Hunt for suspicious scheduled tasks
SELECT * FROM Artifact.Windows.System.TaskScheduler()
WHERE Command =~ "powershell|cmd|wscript|mshta|rundll32"

-- Hunt for processes with network connections to suspicious IPs
SELECT * FROM Artifact.Windows.Network.Netstat()
WHERE RemoteAddr =~ "10\\.13\\.37\\."
```

## Monitoreo en Tiempo Real

```sql
-- Monitor for new process creation
SELECT * FROM watch_etw(guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}")
WHERE EventData.ImageName =~ "powershell|cmd|wscript"

-- Monitor file system changes
SELECT * FROM watch_directory(path="C:/Windows/Temp/")

-- Monitor registry changes
SELECT * FROM watch_registry(key="HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/**")
```

## Integración con SIEM/SOAR

### Integración con Splunk
```
Velociraptor Server --> Elastic/OpenSearch --> Splunk HEC
                   --> Direct syslog forwarding
                   --> Velociraptor API --> Custom scripts --> Splunk
```

### Integración con Elastic Stack
```yaml
# Velociraptor server config for Elastic output
Monitoring:
  elastic:
    addresses:
      - https://elastic.local:9200
    username: velociraptor
    password: secure_password
    index: velociraptor
```

## Mapeo con MITRE ATT&CK

| Técnica | Artefacto VQL |
|-----------|-------------|
| T1059 - Command Scripting | `Windows.EventLogs.EvtxHunter` (4104, 4688) |
| T1053 - Scheduled Task | `Windows.System.TaskScheduler` |
| T1547 - Boot/Logon Autostart | `Windows.Persistence.PermanentWMIEvents` |
| T1003 - OS Credential Dumping | `Windows.Detection.Yara.Process` |
| T1021 - Remote Services | `Windows.EventLogs.EvtxHunter` (4624 Type 3/10) |
| T1070 - Indicator Removal | `Windows.EventLogs.Cleared` |

## Referencias

- [Documentación Oficial de Velociraptor](https://docs.velociraptor.app/)
- [Página de Producto Velociraptor de Rapid7](https://www.rapid7.com/products/velociraptor/)
- [Recurso Velociraptor de CISA](https://www.cisa.gov/resources-tools/services/velociraptor)
- [Repositorio GitHub de Velociraptor](https://github.com/Velocidex/velociraptor)
- [Pen Test Partners: Large-Scale Velociraptor](https://www.pentestpartners.com/security-blog/using-velociraptor-for-large-scale-endpoint-visibility-and-rapid-threat-hunting/)
