---
name: analizando-registros-de-auditoria-linux-para-intrusiones
description: 'Usas el framework de auditoría Linux (auditd) con las utilidades ausearch y aureport para detectar intentos de intrusión, acceso no autorizado, escalación de privilegios y actividad sospechosa del sistema. Cubre la configuración de reglas de auditoría, consultas de registro, reconstrucción de cronología y integración con plataformas SIEM. Se activa para solicitudes relacionadas con el análisis de auditd, investigación de registros de auditoría Linux, consultas de ausearch, resúmenes de aureport o detección basada en host de intrusiones en Linux.

  '
domain: cybersecurity
subdomain: incident-response
tags:
- auditd
- ausearch
- aureport
- linux-security
- intrusion-detection
- HIDS
- forensics
nist_csf:
- RS.MA-01
- RS.MA-02
- RS.AN-03
- RC.RP-01
mitre_attack:
- T1059.004
- T1070
- T1548.003
- T1543.002
---
# Análisis de registros de auditoría Linux para intrusiones

## Cuándo usarlo

- Investigación de acceso no autorizado o escalación de privilegios sospechados en hosts Linux
- Búsqueda de evidencia de explotaciones, instalación de backdoors o mecanismos de persistencia
- Auditoría de cumplimiento con bases de seguridad (CIS, STIG, PCI-DSS) que requieren supervisión de llamadas al sistema
- Reconstrucción de una cronología de las acciones del atacante durante la respuesta a incidentes
- Detección de modificaciones en archivos críticos como `/etc/passwd`, `/etc/shadow` o claves SSH

**No usar** para detección de intrusiones a nivel de red; utilizar Suricata o Zeek para análisis del tráfico de red. auditd opera al nivel del kernel en hosts individuales.

## Requisitos previos

- Sistema Linux con el paquete `auditd` instalado y el demonio de auditoría en ejecución (`systemctl status auditd`)
- Acceso root o sudo para configurar reglas de auditoría y consultar registros
- Reglas de auditoría desplegadas mediante `/etc/audit/rules.d/*.rules` o cargadas con `auditctl`
- Recomendado: conjunto de reglas Neo23x0/auditd de GitHub para cobertura completa de baseline
- Familiaridad con llamadas al sistema Linux (`execve`, `open`, `connect`, `ptrace`, etc.)
- Almacenamiento de registros con retención suficiente (ubicación predeterminada: `/var/log/audit/audit.log`)

## Flujo de trabajo

### Paso 1: Verifica el estado del demonio de auditoría y configuración

Confirma que el sistema de auditoría esté en ejecución y verifica el conjunto actual de reglas:

```bash
# Check auditd service status
systemctl status auditd

# Show current audit rules loaded in the kernel
auditctl -l

# Show audit daemon configuration
cat /etc/audit/auditd.conf | grep -E "log_file|max_log_file|num_logs|space_left_action"

# Check if the audit backlog is being exceeded (dropped events)
auditctl -s
```

Si se alcanza el límite de backlog, aumenta este:

```bash
auditctl -b 8192
```

### Paso 2: Despliega reglas de auditoría enfocadas en intrusiones

Agrega reglas que busquen indicadores comunes de intrusiones. Coloca estas en `/etc/audit/rules.d/intrusion.rules`:

```bash
# Monitor credential files for unauthorized reads or modifications
-w /etc/passwd -p wa -k credential_access
-w /etc/shadow -p rwa -k credential_access
-w /etc/gshadow -p rwa -k credential_access
-w /etc/sudoers -p wa -k privilege_escalation
-w /etc/sudoers.d/ -p wa -k privilege_escalation

# Monitor SSH configuration and authorized keys
-w /etc/ssh/sshd_config -p wa -k sshd_config_change
-w /root/.ssh/authorized_keys -p wa -k ssh_key_tampering

# Monitor user and group management commands
-w /usr/sbin/useradd -p x -k user_management
-w /usr/sbin/usermod -p x -k user_management
-w /usr/sbin/groupadd -p x -k user_management

# Detect process injection via ptrace
-a always,exit -F arch=b64 -S ptrace -F a0=0x4 -k process_injection
-a always,exit -F arch=b64 -S ptrace -F a0=0x5 -k process_injection
-a always,exit -F arch=b64 -S ptrace -F a0=0x6 -k process_injection

# Monitor execution of programs from unusual directories
-a always,exit -F arch=b64 -S execve -F exe=/tmp -k exec_from_tmp
-a always,exit -F arch=b64 -S execve -F exe=/dev/shm -k exec_from_shm

# Detect kernel module loading (rootkit installation)
-a always,exit -F arch=b64 -S init_module -S finit_module -k kernel_module_load
-a always,exit -F arch=b64 -S delete_module -k kernel_module_remove
-w /sbin/insmod -p x -k kernel_module_tool
-w /sbin/modprobe -p x -k kernel_module_tool

# Monitor network socket creation for reverse shells
-a always,exit -F arch=b64 -S socket -F a0=2 -k network_socket_created
-a always,exit -F arch=b64 -S connect -F a0=2 -k network_connection

# Detect cron job modifications (persistence)
-w /etc/crontab -p wa -k cron_persistence
-w /etc/cron.d/ -p wa -k cron_persistence
-w /var/spool/cron/ -p wa -k cron_persistence

# Monitor log deletion or tampering
-w /var/log/ -p wa -k log_tampering
```

Recarga las reglas después de editarlas:

```bash
augenrules --load
auditctl -l | wc -l   # Confirm rule count
```

### Paso 3: Busca indicadores de intrusión con ausearch

Utiliza `ausearch` para consultar los registros de auditoría en busca de eventos específicos:

```bash
# Search for all failed login attempts in the last 24 hours
ausearch -m USER_LOGIN --success no -ts recent

# Search for commands executed by a specific user
ausearch -ua 1001 -m EXECVE -ts today

# Search for all file access events on /etc/shadow
ausearch -f /etc/shadow -ts this-week

# Search for privilege escalation via sudo
ausearch -m USER_CMD -ts today

# Search for kernel module loading events
ausearch -k kernel_module_load -ts this-month

# Search for processes executed from /tmp (common attack staging)
ausearch -k exec_from_tmp -ts this-week

# Search for SSH key modifications
ausearch -k ssh_key_tampering -ts this-month

# Search for a specific event by audit event ID
ausearch -a 12345

# Search events in a specific time range
ausearch -ts 03/15/2026 08:00:00 -te 03/15/2026 18:00:00

# Interpret syscall numbers and format output readably
ausearch -k credential_access -i -ts today
```

### Paso 4: Genera resúmenes informativos con aureport

Usa `aureport` para producir resúmenes agregados de eventos de auditoría para triage:

```bash
# Summary of all authentication events
aureport -au -ts this-week --summary

# Report of all failed events (login, access, etc.)
aureport --failed --summary -ts today

# Report of executable runs
aureport -x --summary -ts today

# Report of all anomaly events (segfaults, promiscuous mode, etc.)
aureport --anomaly -ts this-week

# Report of file access events
aureport -f --summary -ts today

# Report of all events by key (maps to your custom rule keys)
aureport -k --summary -ts this-month

# Report of all system calls
aureport -s --summary -ts today

# Report of events grouped by user
aureport -u --summary -ts this-week

# Detailed time-based event report for timeline building
aureport -ts 03/15/2026 08:00:00 -te 03/15/2026 18:00:00 --summary
```

### Paso 5: Reconstruye la cronología del ataque

Combina consultas de ausearch para construir una narrativa cronológica:

```bash
# Step 5a: Identify the initial access timestamp
ausearch -m USER_LOGIN -ua 0 --success yes -ts this-week -i | head -50

# Step 5b: Trace what the attacker did after gaining access
# Get all events from the compromised account within the incident window
ausearch -ua <UID> -ts "03/15/2026 14:00:00" -te "03/15/2026 18:00:00" -i \
  | aureport -f -i

# Step 5c: Extract all commands executed during the incident window
ausearch -m EXECVE -ts "03/15/2026 14:00:00" -te "03/15/2026 18:00:00" -i

# Step 5d: Check for persistence mechanisms installed
ausearch -k cron_persistence -ts "03/15/2026 14:00:00" -i
ausearch -k ssh_key_tampering -ts "03/15/2026 14:00:00" -i

# Step 5e: Check for lateral movement (outbound connections)
ausearch -k network_connection -ts "03/15/2026 14:00:00" -i
```

### Paso 6: Envía registros de auditoría a SIEM

Configura `audisp-remote` o `auditbeat` para enviar los registros a un SIEM centralizado para correlación:

```bash
# Option A: Using audisp-remote plugin
# Edit /etc/audit/plugins.d/au-remote.conf
active = yes
direction = out
path = /sbin/audisp-remote
type = always

# Configure remote target in /etc/audit/audisp-remote.conf
remote_server = siem.internal.corp
port = 6514
transport = tcp

# Option B: Using Elastic Auditbeat
# Install auditbeat and configure /etc/auditbeat/auditbeat.yml
# Auditbeat reads directly from the kernel audit framework
```

## Conceptos clave

| Término | Definición |
|---------|------------|
| **auditd** | El demonio de auditoría Linux que recibe eventos de auditoría del kernel y los escribe en `/var/log/audit/audit.log` |
| **auditctl** | Utilidad de línea de comandos para controlar el sistema de auditoría: agregar/eliminar reglas, verificar estado, establecer tamaño de backlog |
| **ausearch** | Herramienta de consulta que busca registros de auditoría por tipo de mensaje, usuario, archivo, clave, rango de tiempo o ID del evento |
| **aureport** | Herramienta informativa que genera resúmenes agregados de eventos de auditoría para triage y cumplimiento |
| **clave de regla de auditoría (-k)** | Una etiqueta definida por el usuario asociada a una regla de auditoría, que permite filtrado rápido de eventos relacionados con ausearch y aureport |
| **auditoría de llamadas al sistema** | Supervisión al nivel del kernel de llamadas al sistema (execve, open, connect, ptrace) que captura la actividad de procesos y archivos |
| **augenrules** | Utilidad que fusiona todos los archivos en `/etc/audit/rules.d/` en `/etc/audit/audit.rules` y carga estos en el kernel |

## Verificación

- [ ] auditd está en ejecución y las reglas están cargadas (`auditctl -l` devuelve la cantidad esperada de reglas)
- [ ] No hay desbordamiento del backlog de auditoría (`auditctl -s` muestra `backlog: 0` o valor bajo, lost: 0)
- [ ] ausearch devuelve eventos para cada clave personalizada (`ausearch -k <key> -ts today` devuelve resultados)
- [ ] aureport genera resúmenes no vacíos para eventos de autenticación, ejecutables y archivos
- [ ] La reconstrucción de la cronología produce una secuencia coherente de acciones del atacante
- [ ] Las vigilancias de archivos críticos generan alertas al modificarlos (`touch /etc/shadow` genera un evento)
- [ ] Los registros se envían a un SIEM centralizado (verifica con un evento probatorio y confirma recepción)
- [ ] Las reglas de auditoría persisten tras reinicio (reglas en `/etc/audit/rules.d/`, no solo mediante `auditctl`)