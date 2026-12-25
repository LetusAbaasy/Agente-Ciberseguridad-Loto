---
name: analyzing-linux-kernel-rootkits
description: Detectar rootkits de nivel kernel en Linux mediante dumps de memoria usando Volatility3
  plugins linux (check_syscall, lsmod, hidden_modules), escaneo del sistema con rkhunter,
  y análisis de discrepancias entre /proc vs /sys para identificar hooks de syscalls,
  módulos ocultos del kernel y estructuras del sistema modificadas.
domain: cybersecurity
subdomain: digital-forensics
tags:
- rootkit
- linux
- kernel
- volatility3
- memory-forensics
- malware-analysis
- rkhunter
- forensics
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1014
- T1547.006
- T1564.001
---
# Análisis de Rootkits del Kernel Linux

## Descripción general

Los rootkits del kernel Linux operan en ring 0, modificando estructuras de datos del kernel para ocultar procesos, archivos, conexiones de red y módulos del kernel de las herramientas de userspace. La detección requiere análisis forense de memoria (analizando dumps físicos de memoria con Volatility3) o análisis cross-view (comparando /proc, /sys y estructuras de datos del kernel para inconsistencias). Esta habilidad cubre el uso de plugins Linux de Volatility3 para detectar hooks en la tabla de syscalls, módulos ocultos del kernel y punteros de funciones modificados, complementado con escaneo del sistema residente mediante rkhunter y chkrootkit.

## Cuándo usarlo

- Cuando se investiga incidentes de seguridad que requieren análisis de rootkits del kernel Linux
- Cuando se construyen reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas SOC necesitan procedimientos estructurados para este tipo de análisis
- Cuando se valida la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Volatility3 instalado (pip install volatility3)
- Dump de memoria Linux (adquirido mediante LiME, AVML o /proc/kcore)
- Tabla de símbolos Linux de Volatility3 (ISF) que coincida con la versión del kernel objetivo
- rkhunter y chkrootkit para escaneo del sistema residente
- Imagen conocida como buena del kernel para comparación

## Pasos

### Paso 1: Obtener dump de memoria
Captura la memoria física Linux mediante el módulo kernel LiME o AVML para instancias en la nube.

### Paso 2: Analizar con Volatility3
Ejecuta los plugins linux.check_syscall, linux.lsmod, linux.hidden_modules y linux.check_idt para detectar artefactos de rootkit.

### Paso 3: Análisis cross-view
Compara las listas de módulos de /proc/modules, lsmod y /sys/module para identificar módulos ocultos en una vista pero presentes en otra.

### Paso 4: Escaneo del sistema residente
Ejecuta rkhunter y chkrootkit para detectar firmas conocidas de rootkits, archivos sospechosos y binarios del sistema modificados.

## Salida esperada

Informe JSON que contiene hooks de syscalls detectados, módulos ocultos del kernel, entradas modificadas en IDT, discrepancias sospechosas en /proc y hallazgos de rkhunter.

## Ejemplo de salida

```text
$ sudo python3 rootkit_analyzer.py --memory /evidence/linux-mem.lime --profile Ubuntu2204

Linux Kernel Rootkit Analysis Report
=====================================
Memory Image: /evidence/linux-mem.lime
Kernel Version: 5.15.0-91-generic (Ubuntu 22.04 LTS)
Analysis Time: 2024-01-18 09:15:32 UTC

[+] Scanning syscall table for hooks...
    Syscall Table Base: 0xffffffff82200300
    Total syscalls checked: 449

    HOOKED SYSCALLS DETECTED:
    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
    â”‚ NR      â”‚ Syscall          â”‚ Expected Address     â”‚ Current Address      â”‚
    â”œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¤
    â”‚ 0       â”‚ sys_read         â”‚ 0xffffffff8139a0e0   â”‚ 0xffffffffc0a12000   â”‚
    â”‚ 2       â”‚ sys_open         â”‚ 0xffffffff8139b340   â”‚ 0xffffffffc0a12180   â”‚
    â”‚ 78      â”‚ sys_getdents64   â”‚ 0xffffffff813f5210   â”‚ 0xffffffffc0a12300   â”‚
    â”‚ 62      â”‚ sys_kill         â”‚ 0xffffffff8110c4a0   â”‚ 0xffffffffc0a12480   â”‚
    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
    WARNING: 4 syscall hooks detected - rootkit behavior confirmed

[+] Checking for hidden kernel modules...
    Loaded modules (lsmod):         147
    Modules in kobject list:        149
    HIDDEN MODULES:
      - "netfilter_helper" at 0xffffffffc0a10000 (size: 12288)
      - "kworker_sched"    at 0xffffffffc0a14000 (size: 8192)

[+] Scanning /proc for discrepancies...
    Processes in task_struct list: 234
    Processes visible in /proc:   231
    HIDDEN PROCESSES:
      - PID 31337  cmd: "[kworker/0:3]"   (disguised as kernel thread)
      - PID 31442  cmd: "rsyslogd"         (fake, real rsyslogd is PID 892)
      - PID 31500  cmd: ""                 (unnamed process)

[+] Checking IDT entries...
    IDT entries scanned: 256
    Modified entries: 0 (clean)

[+] Running rkhunter scan...
    Checking for known rootkits:        68 variants checked
    Diamorphine rootkit:                WARNING - signatures match
    System binary checks:
      /usr/bin/ps:     MODIFIED (SHA-256 mismatch)
      /usr/bin/netstat: MODIFIED (SHA-256 mismatch)
      /usr/bin/ls:     MODIFIED (SHA-256 mismatch)
      /usr/sbin/ss:    OK

[+] Network analysis...
    Hidden connections (not in /proc/net/tcp):
      ESTABLISHED  0.0.0.0:0 -> 198.51.100.47:4443 (PID 31337)
      ESTABLISHED  0.0.0.0:0 -> 198.51.100.47:8080 (PID 31442)

Summary:
  Rootkit Type:         Loadable Kernel Module (LKM)
  Probable Family:      Diamorphine variant
  Syscall Hooks:        4 (read, open, getdents64, kill)
  Hidden Modules:       2
  Hidden Processes:     3
  Hidden Connections:   2 (C2: 198.51.100.47)
  Modified Binaries:    3 (/usr/bin/ps, netstat, ls)
  Risk Level:           CRITICAL
```