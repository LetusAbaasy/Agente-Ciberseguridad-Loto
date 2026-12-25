---
name: deteccion-de-escape-de-contenedores-con-reglas-falco
description: >-
  Redacta y ajusta sintaxis de reglas de Falco para la detección de escape de contenedores
  (condiciones, macros, listas, prioridades y campos de salida) cubriendo montajes del sistema
  de archivos del host, acceso a rutas sensibles del host, carga de módulos del kernel y abuso
  de capacidades privilegiadas, incluyendo cómo reducir falsos positivos. Úsese al crear o
  ajustar una regla específica de Falco para comportamiento de escape o al clasificar una alerta
  ruidosa de Falco relacionada con escapes. Palabras clave: regla Falco, macro, list, condition,
  priority, falco_rules.local.yaml, ajuste, falso positivo. No usar para desplegar u operar Falco
  en sí; use detecting-container-runtime-threats-with-falco; para señales de escape independientes
  de la herramienta use detecting-container-escape-attempts.
domain: ciberseguridad
subdomain: seguridad-de-contenedores
tags:
- falco
- escape-de-contenedores
- seguridad-en-tiempo-de-ejecucion
- monitoreo-de-syscalls
- kubernetes
- deteccion
d3fend_techniques:
- Token Binding
- Execution Isolation
- File Metadata Consistency Validation
- Restore Access
- Application Protocol Command Analysis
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
- T1068
---

# Detección de escape de contenedores con reglas Falco

## Descripción general

Falco es una herramienta de seguridad en tiempo de ejecución graduada por CNCF que monitorea las llamadas al sistema (syscalls) de Linux para detectar comportamientos anómalos en contenedores. Utiliza un motor de reglas para identificar técnicas de escape de contenedor como montar sistemas de archivos del host, acceder a rutas sensibles del host, cargar módulos del kernel y explotar capacidades de contenedores privilegiados.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar escape de contenedores con reglas Falco
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Host Linux con kernel 5.8+ (para controlador eBPF) o soporte de módulo del kernel
- Clúster de Kubernetes (v1.24+) o Docker/containerd independiente
- Helm 3 para despliegue en Kubernetes
- Acceso root o privilegiado para la instalación del controlador

## Instalación de Falco

### Despliegue en Kubernetes con Helm

```bash
# Add Falco Helm chart
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update

# Install Falco with eBPF driver
helm install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --set falcosidekick.enabled=true \
  --set falcosidekick.webui.enabled=true \
  --set driver.kind=ebpf \
  --set collectors.containerd.enabled=true \
  --set collectors.containerd.socket=/run/containerd/containerd.sock

# Verify
kubectl get pods -n falco
kubectl logs -n falco -l app.kubernetes.io/name=falco --tail=20
```

### Instalación independiente (Debian/Ubuntu)

```bash
# Add Falco GPG key and repo
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | \
  sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg

echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" | \
  sudo tee /etc/apt/sources.list.d/falcosecurity.list

sudo apt-get update
sudo apt-get install -y falco

# Start Falco
sudo systemctl enable falco
sudo systemctl start falco
```

## Reglas de detección de escape de contenedores

### Regla 1: Detectar montaje del host desde un contenedor

```yaml
- rule: Container Mounting Host Filesystem
  desc: Detect a container attempting to mount the host filesystem
  condition: >
    spawned_process and container and
    proc.name = mount and
    (proc.args contains "/host" or proc.args contains "nsenter")
  output: >
    Container mounting host filesystem
    (user=%user.name container_id=%container.id container_name=%container.name
     image=%container.image.repository command=%proc.cmdline %evt.args)
  priority: CRITICAL
  tags: [container, escape, T1611]
```

### Regla 2: Detectar uso de nsenter (escape de espacio de nombres)

```yaml
- rule: Nsenter Execution in Container
  desc: Detect nsenter being used to escape container namespaces
  condition: >
    spawned_process and container and proc.name = nsenter
  output: >
    nsenter executed in container - potential escape attempt
    (user=%user.name container_id=%container.id image=%container.image.repository
     command=%proc.cmdline parent=%proc.pname)
  priority: CRITICAL
  tags: [container, escape, namespace, T1611]
```

### Regla 3: Detectar inicio de contenedor privilegiado

```yaml
- rule: Launch Privileged Container
  desc: Detect a privileged container being launched
  condition: >
    container_started and container and container.privileged=true
  output: >
    Privileged container started
    (user=%user.name container_id=%container.id container_name=%container.name
     image=%container.image.repository)
  priority: WARNING
  tags: [container, privileged, T1610]
```

### Regla 4: Detectar escritura en `/proc/sysrq-trigger`

```yaml
- rule: Write to Sysrq Trigger
  desc: Detect writes to /proc/sysrq-trigger which can crash or control the host
  condition: >
    open_write and container and fd.name = /proc/sysrq-trigger
  output: >
    Write to /proc/sysrq-trigger from container
    (user=%user.name container_id=%container.id image=%container.image.repository
     command=%proc.cmdline)
  priority: CRITICAL
  tags: [container, escape, host-manipulation]
```

### Regla 5: Detectar carga de módulo del kernel desde un contenedor

```yaml
- rule: Container Loading Kernel Module
  desc: Detect a container attempting to load a kernel module
  condition: >
    spawned_process and container and
    (proc.name in (insmod, modprobe) or
     (proc.name = init_module))
  output: >
    Kernel module loading from container
    (user=%user.name container_id=%container.id image=%container.image.repository
     command=%proc.cmdline)
  priority: CRITICAL
  tags: [container, escape, kernel, T1611]
```

### Regla 6: Detectar escape de contenedor mediante cgroups

```yaml
- rule: Write to Cgroup Release Agent
  desc: Detect writes to cgroup release_agent which is a known container escape vector
  condition: >
    open_write and container and
    fd.name endswith release_agent
  output: >
    Container writing to cgroup release_agent - escape attempt
    (user=%user.name container_id=%container.id image=%container.image.repository
     file=%fd.name command=%proc.cmdline)
  priority: CRITICAL
  tags: [container, escape, cgroup, CVE-2022-0492]
```

### Regla 7: Detectar acceso a `/etc/shadow` del host

```yaml
- rule: Container Reading Host Shadow File
  desc: Detect a container reading /etc/shadow on the host via mounted volume
  condition: >
    open_read and container and
    (fd.name = /etc/shadow or fd.name startswith /host/etc/shadow)
  output: >
    Container reading host shadow file
    (user=%user.name container_id=%container.id image=%container.image.repository
     file=%fd.name command=%proc.cmdline)
  priority: CRITICAL
  tags: [container, credential-access, T1003]
```

### Regla 8: Detectar acceso al socket de Docker

```yaml
- rule: Container Accessing Docker Socket
  desc: Detect a container accessing the Docker socket which allows host control
  condition: >
    (open_read or open_write) and container and
    fd.name = /var/run/docker.sock
  output: >
    Container accessing Docker socket
    (user=%user.name container_id=%container.id image=%container.image.repository
     command=%proc.cmdline)
  priority: CRITICAL
  tags: [container, escape, docker-socket, T1610]
```

## Archivo completo de reglas personalizadas

```yaml
# /etc/falco/rules.d/container-escape.yaml
- list: escape_binaries
  items: [nsenter, chroot, unshare, mount, umount, pivot_root]

- macro: container_escape_attempt
  condition: >
    spawned_process and container and
    proc.name in (escape_binaries)

- rule: Container Escape Binary Execution
  desc: Detect execution of binaries commonly used for container escape
  condition: container_escape_attempt
  output: >
    Escape-related binary executed in container
    (user=%user.name container=%container.name image=%container.image.repository
     command=%proc.cmdline parent=%proc.pname pid=%proc.pid)
  priority: CRITICAL
  tags: [container, escape, mitre_T1611]

- rule: Sensitive File Access from Container
  desc: Detect container access to sensitive host files
  condition: >
    (open_read or open_write) and container and
    (fd.name startswith /proc/1/ or
     fd.name = /etc/shadow or
     fd.name = /etc/kubernetes/admin.conf or
     fd.name startswith /var/lib/kubelet/)
  output: >
    Sensitive file accessed from container
    (container=%container.name image=%container.image.repository
     file=%fd.name command=%proc.cmdline user=%user.name)
  priority: CRITICAL
  tags: [container, sensitive-file, mitre_T1005]
```

## Configuración de Falco

```yaml
# /etc/falco/falco.yaml (key settings)
rules_files:
  - /etc/falco/falco_rules.yaml
  - /etc/falco/rules.d/container-escape.yaml

json_output: true
json_include_output_property: true
json_include_tags_property: true

log_stderr: true
log_syslog: true
log_level: info

priority: WARNING

stdout_output:
  enabled: true

syslog_output:
  enabled: true

http_output:
  enabled: true
  url: http://falcosidekick:2801
  insecure: true

grpc:
  enabled: true
  bind_address: "unix:///run/falco/falco.sock"
  threadiness: 8

grpc_output:
  enabled: true
```

## Integración de alertas

### Reenviar a Slack mediante Falcosidekick

```yaml
# Falcosidekick values.yaml
config:
  slack:
    webhookurl: "https://hooks.slack.com/services/XXXXX"
    minimumpriority: "warning"
    messageformat: |
      *{{.Priority}}* - {{.Rule}}
      Container: {{.OutputFields.container_name}}
      Image: {{.OutputFields.container_image_repository}}
      Command: {{.OutputFields.proc_cmdline}}
```

## Prueba de reglas

```bash
# Simulate container escape attempt (in a test container)
kubectl run test-escape --image=alpine --restart=Never -- sh -c "cat /etc/shadow"

# Simulate nsenter
kubectl run test-nsenter --image=alpine --restart=Never --overrides='{"spec":{"hostPID":true}}' -- nsenter -t 1 -m -u -i -n -- cat /etc/hostname

# Check Falco alerts
kubectl logs -n falco -l app.kubernetes.io/name=falco --tail=50 | grep -i escape
```

## Mejores prácticas

1. **Despliegue Falco como DaemonSet** para garantizar cobertura en todos los nodos
2. **Use el controlador eBPF** sobre el módulo del kernel para una operación más segura
3. **Comience con reglas predeterminadas** (`maturity_stable`) y luego añada reglas personalizadas
4. **Reenvíe alertas** a SIEM/SOAR mediante Falcosidekick
5. **Etiquete reglas con IDs de técnicas MITRE ATT&CK** para correlación
6. **Pruebe las reglas** en modo permisivo antes de aplicarlas
7. **Ajuste falsos positivos** añadiendo listas de excepciones para procesos legítimos conocidos
8. **Monitoree la salud de Falco** con el endpoint de métricas de Prometheus
