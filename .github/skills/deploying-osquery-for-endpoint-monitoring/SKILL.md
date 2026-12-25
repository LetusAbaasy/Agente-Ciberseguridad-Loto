---
name: despliegue-de-osquery-para-monitoreo-de-endpoints
description: 'Despliega y configura osquery para monitoreo de endpoints en tiempo real utilizando consultas basadas en SQL para inspeccionar procesos en ejecución, puertos abiertos, software instalado y configuración del sistema. Úsala al construir visibilidad del estado de los endpoints, cacería de amenazas en toda la flota o implementar monitoreo de cumplimiento. Se activa para solicitudes que involucren despliegue de osquery, visibilidad de endpoints, gestión de flota o consultas de endpoints basadas en SQL.

  '
domain: ciberseguridad
subdomain: seguridad-de-endpoints
tags:
- endpoint
- osquery
- monitoreo-de-endpoints
- caceria-de-amenazas
- gestion-de-flota
mitre_attack:
- T1547.001
- T1053.005
- T1543.003
- T1057
- T1071.001
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
---
# Despliegue de Osquery para Monitoreo de Endpoints

## Cuándo Usar

Usa esta habilidad cuando:
- Despliegues osquery en endpoints Windows, macOS y Linux para visibilidad en toda la flota
- Construyas consultas de cacería de amenazas usando la interfaz SQL de osquery
- Monitorees el cumplimiento de endpoints (software instalado, puertos abiertos, servicios en ejecución)
- Integres datos de osquery con SIEM o Kolide/Fleet para gestión centralizada

**No usar** para alertas en tiempo real (osquery es periódico/bajo demanda; usa EDR para tiempo real).

## Prerrequisitos

- Paquete de osquery para el SO objetivo (https://osquery.io/downloads)
- Servidor de gestión de flota (Kolide Fleet o FleetDM) para despliegue empresarial
- Certificados TLS para comunicación segura agente-servidor
- Pipeline de agregación de registros (Filebeat, Fluentd) para registros de resultados de osquery

## Flujo de Trabajo

### Paso 1: Instalar Osquery

```bash
# Ubuntu/Debian
export OSQUERY_KEY=1484120AC4E9F8A1A577AEEE97A80C63C9D8B80B
apt-key adv --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys $OSQUERY_KEY
add-apt-repository 'deb [arch=amd64] https://pkg.osquery.io/deb deb main'
apt-get update && apt-get install osquery -y

# Windows (MSI)
# Download from https://osquery.io/downloads/official
msiexec /i osquery-5.12.1.msi /quiet

# macOS
brew install osquery
```

### Paso 2: Configurar Osquery

```json
// /etc/osquery/osquery.conf (Linux/macOS) or C:\ProgramData\osquery\osquery.conf
{
  "options": {
    "config_plugin": "filesystem",
    "logger_plugin": "filesystem",
    "logger_path": "/var/log/osquery",
    "disable_logging": "false",
    "schedule_splay_percent": "10",
    "events_expiry": "3600",
    "verbose": "false",
    "worker_threads": "2",
    "enable_monitor": "true",
    "disable_events": "false",
    "disable_audit": "false",
    "audit_allow_config": "true",
    "host_identifier": "hostname",
    "enable_syslog": "true"
  },
  "schedule": {
    "process_monitor": {
      "query": "SELECT pid, name, path, cmdline, uid, parent FROM processes WHERE on_disk = 0;",
      "interval": 300,
      "description": "Detect processes running without on-disk binary (fileless)"
    },
    "listening_ports": {
      "query": "SELECT DISTINCT p.name, p.path, lp.port, lp.protocol, lp.address FROM listening_ports lp JOIN processes p ON lp.pid = p.pid WHERE lp.port != 0;",
      "interval": 600,
      "description": "Monitor listening network ports"
    },
    "persistence_check": {
      "query": "SELECT name, path, source FROM startup_items;",
      "interval": 3600,
      "description": "Monitor persistence mechanisms"
    },
    "installed_packages": {
      "query": "SELECT name, version, source FROM deb_packages;",
      "interval": 86400,
      "description": "Daily software inventory"
    },
    "users_and_groups": {
      "query": "SELECT u.username, u.uid, u.gid, u.shell, u.directory FROM users u WHERE u.uid >= 1000;",
      "interval": 3600
    },
    "crontab_monitor": {
      "query": "SELECT * FROM crontab;",
      "interval": 3600,
      "description": "Monitor scheduled tasks"
    },
    "suid_binaries": {
      "query": "SELECT path, username, permissions FROM suid_bin;",
      "interval": 86400,
      "description": "Detect SUID binaries"
    }
  },
  "packs": {
    "incident-response": "/usr/share/osquery/packs/incident-response.conf",
    "ossec-rootkit": "/usr/share/osquery/packs/ossec-rootkit.conf",
    "vuln-management": "/usr/share/osquery/packs/vuln-management.conf"
  }
}
```

### Paso 3: Consultas de Cacería de Amenazas

```sql
-- Detect processes with no on-disk binary (potential fileless malware)
SELECT pid, name, path, cmdline FROM processes WHERE on_disk = 0;

-- Find listening ports not associated with known services
SELECT lp.port, lp.protocol, p.name, p.path
FROM listening_ports lp JOIN processes p ON lp.pid = p.pid
WHERE lp.port NOT IN (22, 80, 443, 3306, 5432);

-- Detect unauthorized SSH keys
SELECT * FROM authorized_keys WHERE NOT key LIKE '%admin-team%';

-- Find recently modified system binaries
SELECT path, mtime, size FROM file
WHERE path LIKE '/usr/bin/%' AND mtime > (strftime('%s', 'now') - 86400);

-- Detect processes connecting to external IPs
SELECT DISTINCT p.name, p.path, pn.remote_address, pn.remote_port
FROM process_open_sockets pn JOIN processes p ON pn.pid = p.pid
WHERE pn.remote_address NOT LIKE '10.%'
  AND pn.remote_address NOT LIKE '172.16.%'
  AND pn.remote_address NOT LIKE '192.168.%'
  AND pn.remote_address != '127.0.0.1'
  AND pn.remote_address != '0.0.0.0';

-- Windows: Detect unsigned running executables
SELECT p.name, p.path, a.result AS signature_status
FROM processes p JOIN authenticode a ON p.path = a.path
WHERE a.result != 'trusted';
```

### Paso 4: Desplegar FleetDM para Gestión Centralizada

```bash
# FleetDM provides centralized osquery management
# Deploy FleetDM server, configure agents to report to it
# Agents use TLS enrollment and config from Fleet

# Agent configuration for Fleet:
# --tls_hostname=fleet.corp.com
# --tls_server_certs=/etc/osquery/fleet.pem
# --enroll_secret_path=/etc/osquery/enroll_secret
```

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Osquery** | Agente endpoint de código abierto que expone el estado del SO como tablas SQL para consultas |
| **Schedule** | Consultas periódicas que se ejecutan en intervalos definidos y registran los resultados |
| **Pack** | Colección de consultas relacionadas agrupadas para casos de uso específicos (IR, cumplimiento) |
| **FleetDM** | Plataforma de código abierto para gestión de flota de osquery |
| **Resultados Diferenciales** | Osquery registra únicamente los cambios entre ejecuciones de consultas, reduciendo el volumen de datos |

## Herramientas y Sistemas

- **Osquery**: https://osquery.io/ - agente de visibilidad de endpoints
- **FleetDM**: https://fleetdm.com/ - gestión centralizada de flota
- **Kolide**: Gestión de osquery en la nube con integración de Slack
- **osquery-go**: Biblioteca cliente de Go para extensiones de osquery

## Errores Comunes

- **Rendimiento de consultas**: Las consultas complejas con escaneos grandes de tablas afectan el rendimiento del endpoint. Usa cláusulas WHERE y prueba el costo de las consultas con `EXPLAIN`.
- **Intervalos de programación demasiado agresivos**: Ejecutar consultas pesadas cada 60 segundos provoca picos de CPU. Usa intervalos de 300 a 3600 segundos para la mayoría de las consultas.
- **No usar el modo diferencial**: Sin registro diferencial, osquery registra todos los resultados en cada intervalo. El modo diferencial registra únicamente los cambios.
- **Tablas de eventos faltantes**: Algunas tablas de osquery requieren el framework de eventos habilitado (process_events, socket_events). Habilítalo con `--disable_events=false`.
