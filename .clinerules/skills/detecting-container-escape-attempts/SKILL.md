---
name: deteccion-de-intentos-de-escape-de-contenedores
description: >-
  Detecta escapes de contenedores en tiempo de ejecución independientemente de la herramienta:
  manipulación de espacios de nombres, abuso de capacidades, exploits del kernel, montajes
  sensibles del host y llamadas al sistema anómalas, y explica qué señales importan sin importar
  si Falco, Sysdig, auditd o un EDR realiza la recolección. Úsese al decidir qué comportamiento
  de escape monitorear, investigar un sospechoso escape de Docker o Kubernetes o comparar la
  cobertura de escapes entre sensores en tiempo de ejecución. Palabras clave: escape de contenedor,
  breakout, namespaces, CAP_SYS_ADMIN, privileged, hostPath, exploit de kernel, syscall. No usar
  para sintaxis de reglas Falco en sí; use detecting-container-escape-with-falco-rules; para un
  barrido de configuración estática use performing-container-escape-detection.
domain: ciberseguridad
subdomain: seguridad-de-contenedores
tags:
- contenedores
- kubernetes
- docker
- seguridad
- seguridad-en-tiempo-de-ejecucion
- deteccion-de-escapes
d3fend_techniques:
- Platform Monitoring
- Process Code Segment Verification
- Stack Frame Canary Validation
- Segment Address Offset Randomization
- Process Analysis
nist_csf:
- PR.PS-01
- PR.IR-01
- ID.AM-08
- DE.CM-01
mitre_attack:
- T1610
- T1611
- T1609
- T1525
---
# Detección de intentos de escape de contenedores

## Descripción general

El escape de contenedor es una técnica de ataque crítica en la que un adversario rompe el aislamiento del contenedor para acceder al sistema anfitrión (host) o a otros contenedores. La detección implica monitorear indicadores de escape como la manipulación de espacios de nombres, abuso de capacidades, exploits del kernel, rutas sensibles montadas y patrones anómalos de llamadas al sistema (syscalls) utilizando herramientas de seguridad en tiempo de ejecución como Falco, Sysdig y reglas personalizadas de seccomp/auditoría.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar intentos de escape de contenedores
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Host Linux con kernel 5.10+ (soporte eBPF)
- Falco 0.37+ instalado (módulo de kernel o sonda eBPF)
- Tiempo de ejecución Docker Engine o containerd
- `auditd` configurado
- Acceso root para la carga de eBPF o módulo del kernel

## Conceptos fundamentales

### Vectores comunes de escape de contenedores

| Vector | Técnica | ID MITRE |
|--------|---------|----------|
| Contenedores privilegiados | Montar el sistema de archivos del host, cargar módulos del kernel | T1611 |
| Montaje del socket de Docker | Crear contenedor privilegiado desde adentro | T1610 |
| Exploits del kernel | CVE-2022-0185 (fsconfig), Dirty Pipe, CVEs de runc | T1068 |
| Abuso de capacidades | `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_NET_ADMIN` | T1548 |
| Montajes sensibles | `/proc/sysrq-trigger`, `/proc/kcore`, `cgroup release_agent` | T1611 |
| Escape de espacio de nombres | `nsenter`, `unshare` hacia espacios de nombres del host | T1611 |
| Enlace simbólico / bind mount | Escape a través de `/proc/self/root` | T1611 |

### Capas de detección

1. **Monitoreo de syscalls** - eBPF o módulo del kernel captura llamadas al sistema en tiempo real
2. **Integridad de archivos** - Detectar modificación de rutas que habilitan escapes
3. **Monitoreo de procesos** - Rastrear creación de procesos y cambios de espacio de nombres
4. **Monitoreo de red** - Detectar conexiones de contenedor a host
5. **Registro de auditoría** - `auditd` de Linux para operaciones de capacidades y montaje

## Flujo de trabajo

### Paso 1: Desplegar Falco para detección en tiempo de ejecución

```yaml
# falco-values.yaml for Helm deployment
falco:
  driver:
    kind: ebpf   # or modern_ebpf for kernel 5.8+
  rules_files:
    - /etc/falco/falco_rules.yaml
    - /etc/falco/falco_rules.local.yaml
    - /etc/falco/rules.d
  json_output: true
  json_include_output_property: true
  http_output:
    enabled: true
    url: "http://falcosidekick:2801"
  grpc:
    enabled: true
  priority: warning
```

```bash
# Install Falco via Helm
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco \
  --namespace falco-system --create-namespace \
  -f falco-values.yaml
```

### Paso 2: Reglas personalizadas de Falco para detección de escapes

```yaml
# /etc/falco/rules.d/container_escape.yaml

# Detect container escape via privileged container
- rule: Container Escape via Privileged Mode
  desc: Detect attempts to escape container using privileged capabilities
  condition: >
    spawned_process and container and
    (proc.name in (nsenter, unshare, mount, umount, modprobe, insmod) or
     (proc.name = chroot and proc.args contains "/host"))
  output: >
    Container escape attempt via privileged operation
    (user=%user.name container=%container.name image=%container.image.repository
     command=%proc.cmdline pid=%proc.pid %container.info)
  priority: CRITICAL
  tags: [container, escape, T1611]

# Detect Docker socket access from container
- rule: Container Access to Docker Socket
  desc: Detect container reading/writing to Docker socket
  condition: >
    (open_read or open_write) and container and
    fd.name = /var/run/docker.sock
  output: >
    Docker socket accessed from container
    (user=%user.name container=%container.name image=%container.image.repository
     fd=%fd.name command=%proc.cmdline %container.info)
  priority: CRITICAL
  tags: [container, escape, docker_socket]

# Detect sensitive proc filesystem access
- rule: Container Access to Sensitive Proc Paths
  desc: Detect container accessing host-sensitive proc paths
  condition: >
    open_read and container and
    (fd.name startswith /proc/sysrq-trigger or
     fd.name startswith /proc/kcore or
     fd.name startswith /proc/kmsg or
     fd.name startswith /proc/kallsyms or
     fd.name startswith /sys/kernel)
  output: >
    Sensitive proc/sys access from container
    (user=%user.name container=%container.name path=%fd.name
     command=%proc.cmdline %container.info)
  priority: CRITICAL
  tags: [container, escape, proc_access]

# Detect cgroup escape technique
- rule: Container Cgroup Escape Attempt
  desc: Detect writing to cgroup release_agent (escape technique)
  condition: >
    open_write and container and
    (fd.name contains release_agent or
     fd.name contains notify_on_release)
  output: >
    Cgroup escape attempt detected
    (user=%user.name container=%container.name path=%fd.name
     command=%proc.cmdline %container.info)
  priority: CRITICAL
  tags: [container, escape, cgroup]

# Detect kernel module loading from container
- rule: Container Loading Kernel Module
  desc: Detect container attempting to load kernel modules
  condition: >
    spawned_process and container and
    (proc.name in (modprobe, insmod, rmmod) or
     (evt.type = init_module or evt.type = finit_module))
  output: >
    Kernel module load attempt from container
    (user=%user.name container=%container.name command=%proc.cmdline
     %container.info)
  priority: CRITICAL
  tags: [container, escape, kernel_module]

# Detect namespace manipulation
- rule: Container Namespace Manipulation
  desc: Detect setns/unshare syscalls from container
  condition: >
    container and (evt.type = setns or evt.type = unshare) and
    not proc.name in (containerd-shim, runc)
  output: >
    Namespace manipulation from container
    (user=%user.name container=%container.name syscall=%evt.type
     command=%proc.cmdline %container.info)
  priority: CRITICAL
  tags: [container, escape, namespace]

# Detect mount operations from container
- rule: Container Mount Sensitive Filesystem
  desc: Detect container mounting host filesystems
  condition: >
    spawned_process and container and proc.name = mount and
    (proc.args contains "/dev/" or proc.args contains "proc" or
     proc.args contains "sysfs")
  output: >
    Sensitive mount operation from container
    (user=%user.name container=%container.name command=%proc.cmdline
     %container.info)
  priority: HIGH
  tags: [container, escape, mount]
```

### Paso 3: Configurar perfil Seccomp para prevención de escapes

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "archMap": [
    { "architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"] }
  ],
  "syscalls": [
    {
      "names": [
        "read", "write", "open", "close", "stat", "fstat", "lstat",
        "poll", "lseek", "mmap", "mprotect", "munmap", "brk",
        "rt_sigaction", "rt_sigprocmask", "ioctl", "access",
        "pipe", "select", "sched_yield", "dup", "dup2",
        "nanosleep", "getpid", "socket", "connect", "accept",
        "sendto", "recvfrom", "bind", "listen", "getsockname",
        "getpeername", "socketpair", "setsockopt", "getsockopt",
        "clone", "fork", "vfork", "execve", "exit", "wait4",
        "kill", "getuid", "getgid", "geteuid", "getegid",
        "epoll_create", "epoll_wait", "epoll_ctl", "epoll_create1",
        "futex", "set_tid_address", "set_robust_list",
        "openat", "newfstatat", "readlinkat", "fchownat",
        "clock_gettime", "clock_getres", "clock_nanosleep",
        "getrandom", "memfd_create", "statx", "rseq"
      ],
      "action": "SCMP_ACT_ALLOW"
    },
    {
      "names": ["unshare", "setns", "mount", "umount2", "pivot_root",
                "init_module", "finit_module", "delete_module",
                "kexec_load", "kexec_file_load", "ptrace",
                "reboot", "swapon", "swapoff", "sethostname",
                "setdomainname", "keyctl", "bpf"],
      "action": "SCMP_ACT_LOG",
      "comment": "Log escape-relevant syscalls for detection"
    }
  ]
}
```

### Paso 4: Reglas de auditoría para escape de contenedores

```bash
# /etc/audit/rules.d/container-escape.rules

# Monitor namespace operations
-a always,exit -F arch=b64 -S setns -S unshare -k container_escape
-a always,exit -F arch=b64 -S mount -S umount2 -k container_mount
-a always,exit -F arch=b64 -S init_module -S finit_module -S delete_module -k kernel_module
-a always,exit -F arch=b64 -S ptrace -k process_trace

# Monitor sensitive paths
-w /var/run/docker.sock -p rwxa -k docker_socket
-w /proc/sysrq-trigger -p w -k sysrq
-w /proc/kcore -p r -k kcore_read

# Monitor container runtime
-w /usr/bin/runc -p x -k container_runtime
-w /usr/bin/containerd -p x -k container_runtime
-w /usr/bin/docker -p x -k container_runtime
```

### Paso 5: Canalización de alertas en tiempo real

```yaml
# Falcosidekick configuration for alert routing
config:
  slack:
    webhookurl: "https://hooks.slack.com/services/xxx"
    minimumpriority: "critical"
    messageformat: |
      *Container Escape Alert*
      Rule: {{ .Rule }}
      Priority: {{ .Priority }}
      Output: {{ .Output }}

  elasticsearch:
    hostport: "https://elasticsearch:9200"
    index: "falco-alerts"
    minimumpriority: "warning"

  pagerduty:
    routingkey: "xxxx"
    minimumpriority: "critical"
```

## Comandos de validación

```bash
# Test Falco rules with event generator
kubectl run falco-event-generator \
  --image=falcosecurity/event-generator \
  --restart=Never \
  -- run syscall --action PtraceAttachContainer

# Check Falco alerts
kubectl logs -n falco-system -l app.kubernetes.io/name=falco --tail=50

# Verify seccomp profile is loaded
docker inspect --format '{{.HostConfig.SecurityOpt}}' <container-id>

# Check audit logs for escape-related events
ausearch -k container_escape --interpret
```

## Referencias

- [Falco Runtime Security](https://falco.org/docs/)
- [Container Escape Techniques - HackTricks](https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation)
- [MITRE ATT&CK T1611 - Escape to Host](https://attack.mitre.org/techniques/T1611/)
- [Sysdig Container Security](https://sysdig.com/products/secure/)
