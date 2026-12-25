---`r`n---
name: recopilacion-de-evidencia-volatil-desde-un-host-comprometido
description: Recopilar evidencia forense volátil desde un host comprometido siguiendo el orden de volatilidad, preservando la memoria, las conexiones de red, los procesos en ejecución y el estado del sistema con cadena de custodia documentada antes de que se pierdan. Utilizar antes de aislar, apagar o remediar un host comprometido, especialmente cuando se sospecha malware sin archivos o residente en memoria, se requiere análisis de raíz de incidente o la evidencia debe sostenerse en procedimientos legales.
domain: ciberseguridad
subdomain: respuesta-a-incidencias
tags:
- respuesta-a-incidencias
- dfir
- forense
- evidencia-volatil
- forense-en-memoria
- cadena-de-custodia
mitre_attack:
- T1059.001
- T1057
- T1049
- T1003.001
- T1543.003
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
---`r`n# Recopilación de Evidencia Volátil desde Hosts Comprometidos

## Cuándo Usar
- Incidente de seguridad confirmado y host comprometido identificado
- Antes de comenzar el aislamiento, apagado o remediación del sistema
- Se sospecha malware residente en memoria (ataques sin archivos)
- Necesidad de capturar conexiones de red, procesos en ejecución y estado del sistema
- Procedimientos legales pueden requerir preservación de evidencia forense
- El incidente requiere análisis de raíz con datos volátiles

## Requisitos Previos
- Kit de recopilación forense en USB o compartición de red (herramientas confiables)
- WinPmem/LiME para adquisición de memoria
- Bloqueador de escritura o estación forense para imágenes de disco
- Formularios de documentación de cadena de custodia
- Almacenamiento seguro de evidencia con verificación de integridad
- Autorización para recopilar evidencia (aprobación legal/HR en casos de insiders)

## Flujo de Trabajo

### Paso 1: Preparar Entorno de Recopilación
```bash
# Mount forensic USB toolkit (do NOT install tools on compromised system)
# Verify toolkit integrity
sha256sum /mnt/forensic_usb/tools/* > /tmp/toolkit_hashes.txt
diff /mnt/forensic_usb/tools/known_good_hashes.txt /tmp/toolkit_hashes.txt

# Create evidence output directory with timestamps
EVIDENCE_DIR="/mnt/evidence/$(hostname)_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$EVIDENCE_DIR"
echo "Collection started: $(date -u)" > "$EVIDENCE_DIR/collection_log.txt"
echo "Collector: $(whoami)" >> "$EVIDENCE_DIR/collection_log.txt"
echo "System: $(hostname)" >> "$EVIDENCE_DIR/collection_log.txt"
```

### Paso 2: Capturar Memoria del Sistema (Más Volátil)
```bash
# Windows - WinPmem memory acquisition
winpmem_mini_x64.exe "$EVIDENCE_DIR\memdump_$(hostname).raw"

# Linux - LiME kernel module for memory acquisition
insmod /mnt/forensic_usb/lime.ko "path=$EVIDENCE_DIR/memdump_$(hostname).lime format=lime"

# Linux - Alternative using /proc/kcore
dd if=/proc/kcore of="$EVIDENCE_DIR/kcore_dump.raw" bs=1M

# macOS - osxpmem
osxpmem -o "$EVIDENCE_DIR/memdump_$(hostname).aff4"

# Hash the memory dump immediately
sha256sum "$EVIDENCE_DIR/memdump_"* > "$EVIDENCE_DIR/memory_hash.sha256"
```

### Paso 3: Capturar Estado de Red
```bash
# Active network connections
# Windows
netstat -anob > "$EVIDENCE_DIR/netstat_connections.txt" 2>&1
Get-NetTCPConnection | Export-Csv "$EVIDENCE_DIR/tcp_connections.csv" -NoTypeInformation
Get-NetUDPEndpoint | Export-Csv "$EVIDENCE_DIR/udp_endpoints.csv" -NoTypeInformation

# Linux
ss -tulnp > "$EVIDENCE_DIR/socket_stats.txt"
netstat -anp > "$EVIDENCE_DIR/netstat_all.txt" 2>/dev/null
cat /proc/net/tcp > "$EVIDENCE_DIR/proc_net_tcp.txt"
cat /proc/net/udp > "$EVIDENCE_DIR/proc_net_udp.txt"

# ARP cache
arp -a > "$EVIDENCE_DIR/arp_cache.txt"

# Routing table
route print > "$EVIDENCE_DIR/routing_table.txt"  # Windows
ip route show > "$EVIDENCE_DIR/routing_table.txt"  # Linux

# DNS cache
ipconfig /displaydns > "$EVIDENCE_DIR/dns_cache.txt"  # Windows
# Linux: varies by resolver, check systemd-resolve or nscd
systemd-resolve --statistics > "$EVIDENCE_DIR/dns_stats.txt" 2>/dev/null

# Active firewall rules
netsh advfirewall show allprofiles > "$EVIDENCE_DIR/firewall_rules.txt"  # Windows
iptables -L -n -v > "$EVIDENCE_DIR/iptables_rules.txt"  # Linux
```

### Paso 4: Capturar Procesos en Ejecución
```bash
# Windows - Detailed process list
tasklist /V /FO CSV > "$EVIDENCE_DIR/process_list_verbose.csv"
wmic process list full > "$EVIDENCE_DIR/wmic_process_full.txt"
Get-Process | Select-Object Id,ProcessName,Path,StartTime,CPU,WorkingSet |
  Export-Csv "$EVIDENCE_DIR/ps_processes.csv" -NoTypeInformation

# Windows - Process with command line and parent
wmic process get ProcessId,Name,CommandLine,ParentProcessId,ExecutablePath /FORMAT:CSV > \
  "$EVIDENCE_DIR/process_commandlines.csv"

# Linux - Full process tree
ps auxwwf > "$EVIDENCE_DIR/process_tree.txt"
ps -eo pid,ppid,user,args --forest > "$EVIDENCE_DIR/process_forest.txt"
cat /proc/*/cmdline 2>/dev/null | tr '\0' ' ' > "$EVIDENCE_DIR/proc_cmdline_all.txt"

# Process modules/DLLs loaded
# Windows
listdlls.exe -accepteula > "$EVIDENCE_DIR/loaded_dlls.txt"
# Linux
for pid in $(ls /proc/ | grep -E '^[0-9]+$'); do
  echo "=== PID $pid ===" >> "$EVIDENCE_DIR/proc_maps.txt"
  cat "/proc/$pid/maps" 2>/dev/null >> "$EVIDENCE_DIR/proc_maps.txt"
done

# Open file handles
handle.exe -accepteula > "$EVIDENCE_DIR/open_handles.txt"  # Windows (Sysinternals)
lsof > "$EVIDENCE_DIR/open_files.txt"  # Linux
```

### Paso 5: Capturar Usuarios Iniciados y Sesiones
```bash
# Windows
query user > "$EVIDENCE_DIR/logged_in_users.txt"
query session > "$EVIDENCE_DIR/active_sessions.txt"
net session > "$EVIDENCE_DIR/net_sessions.txt" 2>&1
net use > "$EVIDENCE_DIR/mapped_drives.txt" 2>&1

# Linux
who > "$EVIDENCE_DIR/who_output.txt"
w > "$EVIDENCE_DIR/w_output.txt"
last -50 > "$EVIDENCE_DIR/last_logins.txt"
lastlog > "$EVIDENCE_DIR/lastlog.txt"
cat /var/log/auth.log | tail -200 > "$EVIDENCE_DIR/recent_auth.txt" 2>/dev/null
```

### Paso 6: Capturar Estado de Configuración del Sistema
```bash
# System time (critical for timeline)
date -u > "$EVIDENCE_DIR/system_time_utc.txt"
w32tm /query /status > "$EVIDENCE_DIR/ntp_status.txt"  # Windows
ntpq -p > "$EVIDENCE_DIR/ntp_status.txt"  # Linux

# Environment variables
set > "$EVIDENCE_DIR/environment_vars.txt"  # Windows
env > "$EVIDENCE_DIR/environment_vars.txt"  # Linux

# Scheduled tasks / Cron jobs
schtasks /query /fo CSV /v > "$EVIDENCE_DIR/scheduled_tasks.csv"  # Windows
crontab -l > "$EVIDENCE_DIR/crontab_current.txt" 2>/dev/null  # Linux
ls -la /etc/cron.* > "$EVIDENCE_DIR/cron_dirs.txt" 2>/dev/null

# Services
sc queryex type=service state=all > "$EVIDENCE_DIR/services_all.txt"  # Windows
systemctl list-units --type=service --all > "$EVIDENCE_DIR/systemd_services.txt"  # Linux

# Windows Registry - key autostart locations
reg export "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "$EVIDENCE_DIR/reg_run_hklm.reg" /y
reg export "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "$EVIDENCE_DIR/reg_run_hkcu.reg" /y
reg export "HKLM\SYSTEM\CurrentControlSet\Services" "$EVIDENCE_DIR/reg_services.reg" /y
```

### Paso 7: Hashar toda la Evidencia y Documentar Cadena de Custodia
```bash
# Generate SHA256 hashes for all collected evidence
cd "$EVIDENCE_DIR"
sha256sum * > evidence_manifest.sha256

# Create chain of custody record
cat > "$EVIDENCE_DIR/chain_of_custody.txt" << EOF
CHAIN OF CUSTODY RECORD
========================
Case ID: IR-YYYY-NNN
Collection Date: $(date -u)
Collected By: $(whoami)
System: $(hostname)
System IP: $(hostname -I 2>/dev/null || ipconfig | grep IPv4)
Collection Method: Live forensic collection via trusted USB toolkit

Evidence Items:
$(ls -la "$EVIDENCE_DIR/" | grep -v chain_of_custody)

SHA256 Manifest: evidence_manifest.sha256
Transfer: [TO BE COMPLETED]
Storage Location: [TO BE COMPLETED]
EOF
```

## Conceptos Clave

| Concepto | Descripción |
|---------|-------------|
| Orden de Volatilidad | RFC 3227 - Recopilar datos más volátiles primero: registros > caché > memoria > disco |
| Forense en Vivo | Recopilación de evidencia desde un sistema en ejecución antes del apagado |
| Cadena de Custodia | Documentación que rastrea el manejo de la evidencia desde su recopilación hasta el tribunal |
| Sonoridad Forense | Asegurar que la recopilación de evidencia no altere la evidencia original |
| Herramientas Confiables | Uso de herramientas verificadas desde medios externos, no del sistema comprometido |
| Integridad de Evidencia | Hash SHA256 de toda la evidencia inmediatamente después de su recopilación |
| Principio de Intercambio de Locard | Cada contacto deja una huella - minimizar artefactos del investigador |

## Herramientas y Sistemas

| Herramienta | Propósito |
|------|---------|
| WinPmem | Adquisición de memoria en Windows |
| LiME (Linux Memory Extractor) | Extracción de memoria desde kernel Linux |
| Sysinternals Suite | Análisis de procesos, manejadores y DLLs (Windows) |
| Velociraptor | Recopilación forense remota a gran escala |
| KAPE (Kroll Artifact Parser) | Recopilación automatizada de artefactos en Windows |
| CyLR | Recopilación cruzada de evidencia en vivo |
| GRR Rapid Response | Marco de respuesta forense remota |

## Escenarios Comunes

1. **Ataque con Malware Sin Archivos**: Ataque basado en PowerShell sin archivos en disco. El dump de memoria es evidencia crítica que contiene los scripts maliciosos.
2. **Sesión C2 Activa**: El atacante tiene conexión viva. Las conexiones de red y datos de procesos revelan la infraestructura C2.
3. **Robo de Datos por Empleado Interno**: Empleado copiando archivos. La lista de procesos, unidades mapeadas y conexiones de red muestran actividad de exfiltración.
4. **Servidor Web Comprometido**: Shell web detectado. La memoria puede contener backdoors adicionales aún no escritos en disco.
5. **Movimiento Lateral en Progreso**: Atacante moviéndose entre sistemas. Tokens de autenticación y sesiones de red en memoria revelan el alcance.

## Formato de Salida
- Archivo de dump de memoria (.raw o .lime) con hash SHA256
- Capturas del estado de red (conexiones, ARP, DNS, rutas)
- Listas de procesos con líneas de comandos y procesos padres
- Datos de sesión de usuarios y autenticación
- Instantáneas del estado de configuración del sistema
- Manifesto de evidencia con checksums SHA256
- Documentación de cadena de custodia