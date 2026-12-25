---
name: deteccion-de-amenazas-en-tiempo-de-ejecucion-de-contenedores-con-falco
description: >-
  Despliega y opera Falco con el controlador eBPF moderno en Kubernetes y Docker, cubriendo
  la selección del controlador, instalación con Helm, canales de salida y el conjunto de reglas
  integrado que detecta escapes de contenedores, abuso de espacios de nombres, montajes privilegiados
  y llamadas al sistema (syscalls) anómalas. Úsese al levantar Falco en un clúster, elegir entre
  los controladores eBPF y módulo de kernel, enrutar alertas de Falco hacia un SIEM o Falcosidekick,
  o actualizar una implementación existente. Palabras clave: Falco, modern_ebpf, kernel module, Helm,
  Falcosidekick, seguridad en tiempo de ejecución, syscall. No usar para redactar reglas individuales
  de escape; use detecting-container-escape-with-falco-rules.
domain: ciberseguridad
subdomain: seguridad-de-contenedores
tags:
- falco
- seguridad-en-tiempo-de-ejecucion
- ebpf
- escape-de-contenedores
- monitoreo-de-syscalls
- ingenieria-de-deteccion
- kubernetes
- deteccion-de-amenazas
nist_csf:
- DE.CM-01
mitre_attack:
- T1611
---
# Detección de amenazas en tiempo de ejecución de contenedores con Falco

## Descripción general

Falco es el proyecto graduado de seguridad en tiempo de ejecución de CNCF (creado originalmente por Sysdig) que consume llamadas al sistema del kernel de Linux y eventos de auditoría de Kubernetes a través de un controlador, los evalúa mediante un motor de reglas YAML y emite alertas en tiempo real. Es la herramienta de detección de código abierto de facto para amenazas en tiempo de ejecución dentro de contenedores, incluyendo escapes de contenedor (MITRE ATT&CK T1611, Escape to Host), manipulación de espacios de nombres (`setns`), montajes privilegiados, shells inversas y conexiones salientes inesperadas.

Falco admite tres controladores: la sonda **modern eBPF** (opción predeterminada preferida, requiere kernel >= 5.8, incluida directamente dentro del binario de Falco por lo que no requiere un contenedor init), la sonda eBPF heredada y el módulo del kernel (`kmod`). La selección del controlador se gestiona con `falcoctl driver config --type {kmod|ebpf|modern_ebpf}` o `driver.kind=modern_ebpf` en el chart de Helm. En Kubernetes, Falco se ejecuta como un DaemonSet para monitorear cada nodo, y `falcoctl` instala y actualiza automáticamente los artefactos de reglas desde el registro de reglas de Falco.

Esta habilidad abarca la creación y el despliegue de reglas personalizadas de Falco para detectar las primitivas de escape de contenedor y las señales de comportamiento anómalo que producen las técnicas de evasión de esta colección. Cada regla de Falco tiene los campos `rule`, `desc`, `condition`, `output`, `priority` y `tags` opcionales; la lógica reutilizable se factoriza en objetos `macro` y `list`. Fuente: documentación oficial de falco.org; repositorio falcosecurity/rules; investigación de detección de Falco de Sysdig (p. ej., CVE-2025-22224).

## Cuándo usarlo

- Al construir detecciones en tiempo de ejecución para un entorno Kubernetes o Docker
- Al validar que los intentos de escape de contenedor y movimiento lateral generen alertas (purple team)
- Al añadir cobertura para un CVE en tiempo de ejecución recién divulgado
- Al endurecer la canalización de telemetría de contenedores de un SOC (Falco -> Falcosidekick -> SIEM)

## Requisitos previos

- Un host Linux (kernel >= 5.8 para eBPF moderno) o un clúster de Kubernetes que usted administre
- Instalación de Falco:
  ```bash
  # Helm (Kubernetes, modern eBPF, JSON output for SIEM ingest)
  helm repo add falcosecurity https://falcosecurity.github.io/charts
  helm repo update
  helm install falco falcosecurity/falco \
    --namespace falco --create-namespace \
    --set driver.kind=modern_ebpf \
    --set collectors.containerd.enabled=true \
    --set falco.json_output=true \
    --set tty=true

  # Linux package install (Debian/Ubuntu)
  curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | \
    sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] \
    https://download.falco.org/packages/deb stable main" | \
    sudo tee /etc/apt/sources.list.d/falcosecurity.list
  sudo apt-get update -y && sudo apt-get install -y falco
  ```
- Familiaridad básica con los campos de Falco (`evt.type`, `proc.name`, `container.id`, `fd.name`)

## Objetivos

- Instalar Falco con el controlador eBPF moderno
- Comprender el esquema de reglas/macros/listas y los campos de filtro clave de Falco
- Crear reglas personalizadas para escape de contenedor, `setns`, montajes privilegiados, lectura de archivos confidenciales y shells inversas
- Cargar reglas personalizadas y validar la sintaxis
- Activar y confirmar detecciones (validación purple team)
- Reenviar alertas a un SIEM mediante Falcosidekick

## Mapeo MITRE ATT&CK

| ID de técnica | Nombre | Táctica |
|---------------|--------|---------|
| T1611 | Escape to Host | Privilege Escalation |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Execution |
| T1610 | Deploy Container | Defense Evasion / Execution |
| T1543 | Create or Modify System Process | Persistence |
| T1071.001 | Application Layer Protocol: Web Protocols | Command and Control |

## Flujo de trabajo

### Paso 1: Instalar Falco y confirmar el controlador

```bash
# Kubernetes: confirm the DaemonSet is running on every node
kubectl get pods -n falco -o wide
kubectl logs -n falco -l app.kubernetes.io/name=falco | grep -i "driver"

# Linux host: configure driver and start
sudo falcoctl driver config --type modern_ebpf
sudo systemctl enable --now falco-modern-bpf.service
sudo systemctl status falco-modern-bpf.service
```

### Paso 2: Conocer el esquema de reglas, macros y listas

Las reglas personalizadas residen en `/etc/falco/falco_rules.local.yaml` o `/etc/falco/rules.d/`, referenciadas desde `rules_files` en `/etc/falco/falco.yaml`.

```yaml
# /etc/falco/rules.d/custom-escape.yaml
- list: shell_binaries
  items: [bash, sh, zsh, dash, ash, ksh]

- macro: spawned_process
  condition: evt.type in (execve, execveat) and evt.dir = <

- macro: container
  condition: container.id != host
```

### Paso 3: Escribir una regla de detección de escape de contenedor (release_agent / cgroup)

```yaml
- rule: Container Escape via cgroup release_agent
  desc: >
    Detect a process inside a container writing to a cgroup release_agent or
    notify_on_release file, a classic privileged-container breakout primitive.
  condition: >
    container
    and spawned_process
    and (evt.type in (open, openat, openat2) or evt.type=write)
    and (fd.name endswith "release_agent"
         or fd.name endswith "notify_on_release")
    and evt.is_open_write=true
  output: >
    Container escape attempt via cgroup release_agent
    (user=%user.name command=%proc.cmdline file=%fd.name
     container=%container.name image=%container.image.repository)
  priority: CRITICAL
  tags: [container, mitre_privilege_escalation, T1611]
```

### Paso 4: Detectar evasión de espacios de nombres (setns / nsenter)

```yaml
- rule: Namespace Change via setns to Host
  desc: >
    Detect setns/nsenter used to enter the host namespace (e.g. nsenter -t 1),
    a common container-to-host escape technique.
  condition: >
    evt.type = setns
    and container
    and proc.name in (nsenter, unshare)
  output: >
    Namespace breakout via setns/nsenter
    (user=%user.name proc=%proc.name cmd=%proc.cmdline
     container=%container.name image=%container.image.repository)
  priority: CRITICAL
  tags: [container, mitre_privilege_escalation, T1611]
```

### Paso 5: Detectar abuso de montaje privilegiado y socket de Docker

```yaml
- rule: Mount Launched in Privileged Container
  desc: Detect the mount binary running inside a privileged container.
  condition: >
    spawned_process
    and container
    and container.privileged = true
    and proc.name = mount
  output: >
    Mount executed in privileged container
    (cmd=%proc.cmdline container=%container.name image=%container.image.repository)
  priority: WARNING
  tags: [container, mitre_privilege_escalation, T1611]

- rule: Docker Socket Accessed From Container
  desc: A container process reads/writes the host Docker daemon socket.
  condition: >
    container
    and (evt.type in (open, openat, openat2, connect))
    and fd.name = /var/run/docker.sock
  output: >
    Container touched docker.sock - possible daemon-API escape
    (proc=%proc.name cmd=%proc.cmdline container=%container.name)
  priority: CRITICAL
  tags: [container, mitre_execution, T1610]
```

### Paso 6: Detectar shells inversas y lecturas de archivos confidenciales

```yaml
- rule: Reverse Shell From Container
  desc: A shell in a container with stdin/stdout wired to a network socket.
  condition: >
    spawned_process
    and container
    and proc.name in (shell_binaries)
    and (fd.num in (0, 1, 2))
    and fd.type in (ipv4, ipv6)
  output: >
    Reverse shell detected in container
    (proc=%proc.cmdline connection=%fd.name container=%container.name)
  priority: CRITICAL
  tags: [container, mitre_execution, T1059.004]

- rule: Read Sensitive Host File From Container
  desc: Container reads /etc/shadow or similar after a likely escape.
  condition: >
    container
    and (evt.type in (open, openat, openat2))
    and evt.is_open_read=true
    and fd.name in (/etc/shadow, /etc/sudoers, /root/.ssh/id_rsa)
  output: >
    Sensitive file read from container (file=%fd.name proc=%proc.cmdline
     container=%container.name)
  priority: WARNING
  tags: [container, mitre_credential_access]
```

### Paso 7: Validar sintaxis de reglas y cargar

```bash
# Dry-run validate a rules file without starting the engine
sudo falco --validate /etc/falco/rules.d/custom-escape.yaml

# Run Falco with only the custom rules to test
sudo falco -r /etc/falco/rules.d/custom-escape.yaml

# Helm: ship custom rules via values (mounted into /etc/falco/rules.d)
helm upgrade falco falcosecurity/falco -n falco --reuse-values \
  --set-file "customRules.custom-escape\.yaml"=./custom-escape.yaml
```

### Paso 8: Activar y confirmar (purple team)

```bash
# In a test container, trigger the setns rule
kubectl run pwn --rm -it --image=alpine --overrides='
{"spec":{"hostPID":true,"containers":[{"name":"pwn","image":"alpine",
"securityContext":{"privileged":true},"stdin":true,"tty":true,
"command":["sh"]}]}}' -- sh -c 'nsenter -t 1 -m -u -i -n -p -- id'

# Confirm the alert fired
kubectl logs -n falco -l app.kubernetes.io/name=falco | grep -i "Namespace breakout"
```

### Paso 9: Reenviar alertas a un SIEM

```bash
# Deploy Falcosidekick to fan out alerts (Elastic, Slack, Splunk, etc.)
helm upgrade falco falcosecurity/falco -n falco --reuse-values \
  --set falcosidekick.enabled=true \
  --set falcosidekick.config.elasticsearch.hostport=https://elastic:9200 \
  --set falcosidekick.config.elasticsearch.index=falco
```

## Herramientas y recursos

| Herramienta | Propósito | Fuente |
|-------------|-----------|--------|
| Falco | Motor de detección de syscalls en tiempo de ejecución | https://falco.org |
| falcoctl | Gestor de artefactos de controlador y reglas | https://github.com/falcosecurity/falcoctl |
| falcosecurity/rules | Conjunto de reglas predeterminado mantenido | https://github.com/falcosecurity/rules |
| Falcosidekick | Distribución de alertas hacia SIEM/chat | https://github.com/falcosecurity/falcosidekick |
| Falco Helm chart | Despliegue de DaemonSet en Kubernetes | https://github.com/falcosecurity/charts |

## Campos de filtro clave de Falco

| Campo | Significado |
|-------|-------------|
| `evt.type` | Nombre de syscall (`execve`, `setns`, `open`, `connect`) |
| `evt.dir` | Dirección del evento (`<` salida, `>` entrada) |
| `proc.name` / `proc.cmdline` | Nombre del proceso / línea de comandos completa |
| `container.id` / `container.privileged` | Identidad del contenedor / indicador privilegiado |
| `container.image.repository` | Nombre de la imagen |
| `fd.name` / `fd.type` | Ruta del archivo/socket / tipo (`ipv4`, `ipv6`) |
| `evt.is_open_write` / `evt.is_open_read` | Intención de apertura |
| `user.name` | Usuario ejecutor |

## Criterios de validación

- [ ] Falco instalado con el controlador eBPF moderno (DaemonSet en todos los nodos)
- [ ] Archivo de reglas personalizadas validado con `falco --validate`
- [ ] Reglas `release_agent` / `setns` / montaje privilegiado / `docker.sock` cargadas
- [ ] Reglas de shell inversa y lectura de archivos confidenciales cargadas
- [ ] Cada regla activada en laboratorio y alerta confirmada en registros
- [ ] Prioridades configuradas adecuadamente (`CRITICAL` para primitivas de escape)
- [ ] Alertas reenviadas al SIEM mediante Falcosidekick
- [ ] Las etiquetas de regla incluyen los IDs de técnica MITRE relevantes
