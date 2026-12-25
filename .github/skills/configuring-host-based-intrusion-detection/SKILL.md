---
name: configuración-de-sistemas-de-detección-de-intrusos-base-en-el-hospedaje
description: 'Configura sistemas de detección de intrusos basados en el host (HIDS) para monitorear la integridad de archivos del endpoint, llamadas al sistema y cambios de configuración en busca de violaciones de seguridad.
  Utiliza cuando se despliegan agentes OSSEC, Wazuh o AIDE para monitoreo de endpoints, se construyen políticas de monitoreo de integridad de archivos (FIM) o se cumplen requisitos de conformidad para la detección de cambios. Se activa para solicitudes relacionadas con configuración de HIDS, monitoreo de integridad de archivos, despliegue de OSSEC/Wazuh o detección basada en host.

  '
domain: cybersecurity
subdomain: endpoint-security
tags:
- endpoint
- HIDS
- Wazuh
- OSSEC
- file-integrity-monitoring
- intrusion-detection
nist_csf:
- PR.PS-01
- PR.PS-02
- DE.CM-01
- PR.IR-01
mitre_attack:
- T1059
- T1543
- T1547
- T1070
- T1055
---
# Configuración de Sistemas de Detección de Intrusos Basados en el Host

## Cuándo Usar

Usa esta habilidad cuando:
- Despliegues agentes de HIDS (Wazuh, OSSEC, AIDE) en endpoints Windows y Linux
- Configures monitoreo de integridad de archivos (FIM) para cumplimiento (PCI DSS 11.5, NIST SI-7)
- Monitores cambios en configuraciones del sistema, detección de rootkits y violaciones de políticas de seguridad
- Integres alertas de HIDS con plataformas SIEM para monitoreo centralizado

**No uses** esta habilidad para IDS basados en red (Suricata, Snort) o para despliegue de EDR.

## Requisitos Previos

- Servidor Wazuh (manager) desplegado y accesible desde los endpoints
- Acceso administrativo a los endpoints objetivo
- Conectividad de red: agentes al servidor Wazuh en puertos 1514 (TCP/UDP) y 1515 (TCP para inscripción)
- Panel Wazuh (OpenSearch Dashboards) para visualización de alertas
- Comprensión de archivos/directorios críticos a monitorear según el sistema operativo

## Flujo de Trabajo

### Paso 1: Instalar Agente Wazuh

**Windows**:
```powershell
# Download and install Wazuh agent
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.0-1.msi" `
  -OutFile "wazuh-agent.msi"
msiexec /i wazuh-agent.msi /q WAZUH_MANAGER="wazuh-manager.corp.com" `
  WAZUH_REGISTRATION_SERVER="wazuh-manager.corp.com" WAZUH_AGENT_GROUP="windows-workstations"
net start WazuhSvc
```

**Linux (Debian/Ubuntu)**:
```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update && apt-get install wazuh-agent -y
sed -i 's/MANAGER_IP/wazuh-manager.corp.com/' /var/ossec/etc/ossec.conf
systemctl daemon-reload && systemctl enable --now wazuh-agent
```

### Paso 2: Configurar Monitoreo de Integridad de Archivos (FIM)

Edita la configuración del agente (`/var/ossec/etc/ossec.conf` o `C:\Program Files (x86)\ossec-agent\ossec.conf`):

```xml
<syscheck>
  <!-- Scan frequency: every 12 hours -->
  <frequency>43200</frequency>
  <scan_on_start>yes</scan_on_start>
  <alert_new_files>yes</alert_new_files>

  <!-- Linux critical directories -->
  <directories check_all="yes" realtime="yes">/etc</directories>
  <directories check_all="yes" realtime="yes">/usr/bin</directories>
  <directories check_all="yes" realtime="yes">/usr/sbin</directories>
  <directories check_all="yes" realtime="yes">/bin</directories>
  <directories check_all="yes" realtime="yes">/sbin</directories>
  <directories check_all="yes">/boot</directories>

  <!-- Windows critical directories -->
  <directories check_all="yes" realtime="yes">C:\Windows\System32</directories>
  <directories check_all="yes" realtime="yes">C:\Windows\SysWOW64</directories>
  <directories check_all="yes" realtime="yes">%PROGRAMFILES%</directories>

  <!-- Windows registry monitoring -->
  <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
  <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce</windows_registry>
  <windows_registry>HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services</windows_registry>

  <!-- Ignore frequently changing files -->
  <ignore>/etc/mtab</ignore>
  <ignore>/etc/resolv.conf</ignore>
  <ignore type="sregex">.log$</ignore>
</syscheck>
```

### Paso 3: Configurar Detección de Rootkits

```xml
<rootcheck>
  <disabled>no</disabled>
  <frequency>43200</frequency>
  <rootkit_files>/var/ossec/etc/shared/rootkit_files.txt</rootkit_files>
  <rootkit_trojans>/var/ossec/etc/shared/rootkit_trojans.txt</rootkit_trojans>
  <system_audit>/var/ossec/etc/shared/system_audit_rcl.txt</system_audit>
  <check_dev>yes</check_dev>
  <check_files>yes</check_files>
  <check_if>yes</check_if>
  <check_pids>yes</check_pids>
  <check_ports>yes</check_ports>
  <check_sys>yes</check_sys>
  <check_trojans>yes</check_trojans>
  <check_unixaudit>yes</check_unixaudit>
</rootcheck>
```

### Paso 4: Configurar Reglas de Análisis de Logs

```xml
<!-- Custom rules in /var/ossec/etc/rules/local_rules.xml -->
<group name="local,syscheck,">
  <!-- Alert on critical binary modifications -->
  <rule id="100001" level="12">
    <if_sid>550</if_sid>
    <match>/usr/bin/|/usr/sbin/|/bin/|/sbin/</match>
    <description>Critical system binary modified: $(file)</description>
    <group>syscheck,pci_dss_11.5,</group>
  </rule>

  <!-- Alert on new executable in temp directories -->
  <rule id="100002" level="10">
    <if_sid>554</if_sid>
    <match>/tmp/|/var/tmp/</match>
    <description>New file created in temp directory: $(file)</description>
    <group>syscheck,malware,</group>
  </rule>

  <!-- Alert on SSH configuration changes -->
  <rule id="100003" level="10">
    <if_sid>550</if_sid>
    <match>/etc/ssh/sshd_config</match>
    <description>SSH configuration modified</description>
    <group>syscheck,authentication,</group>
  </rule>
</group>
```

### Paso 5: Configurar Respuesta Activa

```xml
<!-- Auto-block IP after repeated authentication failures -->
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5712</rules_id>
  <timeout>600</timeout>
</active-response>

<!-- Disable account after brute force detection -->
<active-response>
  <disabled>no</disabled>
  <command>disable-account</command>
  <location>local</location>
  <rules_id>100100</rules_id>
  <timeout>3600</timeout>
</active-response>
```

### Paso 6: Integrar con SIEM

```
# Wazuh to Splunk via Filebeat
# Edit /etc/filebeat/filebeat.yml:
filebeat.inputs:
  - type: log
    paths:
      - /var/ossec/logs/alerts/alerts.json
    json.keys_under_root: true
output.elasticsearch:
  hosts: ["https://splunk-hec:8088"]

# Wazuh to Elastic via direct integration
# Wazuh indexer feeds directly into OpenSearch/Elasticsearch
# Dashboard: https://wazuh-dashboard:5601
```

## Conceptos Clave

| Término | Definición |
|---------|-----------|
| **HIDS** | Sistema de Detección de Intrusos Basado en el Host; monitorea endpoints individuales para actividad maliciosa |
| **FIM** | Monitoreo de Integridad de Archivos; detecta cambios no autorizados a archivos comparando hashes criptográficos |
| **Syscheck** | Módulo Wazuh/OSSEC para monitoreo de integridad de archivos y registro del sistema |
| **Rootcheck** | Módulo Wazuh/OSSEC para detección de rootkits y malware |
| **Respuesta Activa** | Acción defensiva automatizada desencadenada por alerta de HIDS (bloqueo IP, deshabilitación de cuenta) |
| **CDB List** | Lista de Base Constante utilizada para búsquedas personalizadas en reglas Wazuh |

## Herramientas y Sistemas

- **Wazuh**: Plataforma abierta de HIDS (fork de OSSEC) con manager, agente y panel
- **OSSEC**: HIDS original de código abierto (predecesor a Wazuh)
- **AIDE (Advanced Intrusion Detection Environment)**: Verificador independiente de integridad de archivos para Linux
- **Tripwire**: Solución comercial de monitoreo de integridad de archivos
- **Samhain**: HIDS de código abierto enfocado en integridad de archivos y monitoreo de logs