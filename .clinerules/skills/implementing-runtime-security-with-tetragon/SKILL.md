---
name: implementando-seguridad-en-tiempo-de-ejecucion-con-tetragon
description: >-
  Implementa observabilidad en tiempo de ejecución basada en eBPF y aplicación de políticas en el kernel
  en Kubernetes con Cilium Tetragon, supervisando la ejecución de procesos, acceso a archivos, conexiones de red
  y llamadas al sistema, y bloqueando llamadas peligrosas a nivel de kernel. Úsalo al desplegar Tetragon para
  detectar o bloquear llamadas al sistema como ptrace, mount y unshare, hacer cumplir políticas a nivel de kernel
  o añadir detección en tiempo de ejecución de baja sobrecarga a un clúster. Palabras clave: Tetragon, Cilium, eBPF,
  TracingPolicy, kprobe, enforcement, process lineage. No utilizar para detección basada en Falco:
  usar detecting-container-runtime-threats-with-falco.
domain: cybersecurity
subdomain: container-security
tags:
- tetragon
- ebpf
- runtime-security
- kubernetes
- cilium
- container-security
- observability
- kernel-security
- cncf
nist_ai_rmf:
- MEASURE-2.7
- MAP-5.1
- MANAGE-2.4
atlas_techniques:
- AML.T0070
- AML.T0066
- AML.T0082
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


# Implementación de seguridad en tiempo de ejecución con Tetragon

## Descripción general

Tetragon es un proyecto de CNCF bajo Cilium que ofrece observabilidad de seguridad flexible y consciente de Kubernetes junto con aplicación de políticas en tiempo de ejecución mediante eBPF. Al operar a nivel del kernel de Linux, Tetragon puede supervisar y aplicar políticas sobre ejecución de procesos, acceso a archivos, conexiones de red y llamadas al sistema con menos del 1 % de sobrecarga de rendimiento, resultando mucho más eficiente que los agentes de seguridad tradicionales en espacio de usuario.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de seguridad en tiempo de ejecución con Tetragon en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Clúster de Kubernetes v1.24+ con Helm 3.x instalado
- Kernel de Linux 5.4+ (se recomienda 5.10+ para compatibilidad completa con eBPF)
- Acceso con `kubectl` y privilegios `cluster-admin`
- Familiaridad con conceptos de eBPF y primitivas de seguridad de Kubernetes

## Conceptos clave

### Seguridad basada en eBPF

Tetragon acopla programas eBPF directamente a funciones del kernel, permitiendo:

- **Seguimiento del ciclo de vida de procesos**: Supervisa la creación, ejecución y terminación de cada proceso en todos los pods
- **Monitoreo de integridad de archivos**: Detecta lecturas o escrituras no autorizadas en archivos sensibles
- **Observabilidad de red**: Rastrea todas las conexiones TCP/UDP con contexto completo de pods
- **Filtrado de llamadas al sistema**: Aplica políticas sobre llamadas peligrosas como `ptrace`, `mount` o `unshare`

### Recursos personalizados `TracingPolicy`

Tetragon utiliza CRD de tipo `TracingPolicy` para definir qué eventos del kernel observar y qué acciones tomar:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: detect-privilege-escalation
spec:
  kprobes:
    - call: "security_bprm_check"
      syscall: false
      args:
        - index: 0
          type: "linux_binprm"
      selectors:
        - matchBinaries:
            - operator: "In"
              values:
                - "/bin/su"
                - "/usr/bin/sudo"
                - "/usr/bin/passwd"
          matchNamespaces:
            - namespace: Pid
              operator: NotIn
              values:
                - "host_ns"
          matchActions:
            - action: Post
```

### Acciones de aplicación de políticas

Tetragon puede ejecutar tres tipos de acciones directamente en el kernel:

1. **Sigkill**: Termina de inmediato el proceso infractor
2. **Signal**: Envía una señal configurable al proceso
3. **Override**: Sobrescribe el valor de retorno de una función del kernel para denegar una operación

## Instalación y configuración

### Paso 1: Instalar Tetragon con Helm

```bash
helm repo add cilium https://helm.cilium.io
helm repo update

helm install tetragon cilium/tetragon \
  --namespace kube-system \
  --set tetragon.enableProcessCred=true \
  --set tetragon.enableProcessNs=true \
  --set tetragon.grpc.address="localhost:54321"
```

### Paso 2: Instalar la CLI de Tetragon

```bash
GOOS=$(go env GOOS)
GOARCH=$(go env GOARCH)
curl -L --remote-name-all \
  https://github.com/cilium/tetragon/releases/latest/download/tetra-${GOOS}-${GOARCH}.tar.gz
tar -xzvf tetra-${GOOS}-${GOARCH}.tar.gz
sudo install tetra /usr/local/bin/
```

### Paso 3: Verificar la instalación

```bash
kubectl get pods -n kube-system -l app.kubernetes.io/name=tetragon
tetra status
```

## Implementación práctica

### Detección de intentos de escape de contenedor

Crea un recurso `TracingPolicy` para detectar procesos que intenten escapar de los espacios de nombres del contenedor:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: detect-container-escape
spec:
  kprobes:
    - call: "__x64_sys_setns"
      syscall: true
      args:
        - index: 0
          type: "int"
        - index: 1
          type: "int"
      selectors:
        - matchNamespaces:
            - namespace: Pid
              operator: NotIn
              values:
                - "host_ns"
          matchActions:
            - action: Sigkill
```

### Supervisión de acceso a archivos sensibles

Detecta lecturas de credenciales sensibles:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: monitor-sensitive-files
spec:
  kprobes:
    - call: "security_file_open"
      syscall: false
      args:
        - index: 0
          type: "file"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
                - "/etc/shadow"
                - "/etc/kubernetes/pki"
                - "/var/run/secrets/kubernetes.io"
          matchActions:
            - action: Post
```

### Bloqueo de ejecución de criptomineros

Impide la ejecución de binarios conocidos de criptominería:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: block-cryptominers
spec:
  kprobes:
    - call: "security_bprm_check"
      syscall: false
      args:
        - index: 0
          type: "linux_binprm"
      selectors:
        - matchBinaries:
            - operator: "In"
              values:
                - "/usr/bin/xmrig"
                - "/tmp/xmrig"
                - "/usr/bin/minerd"
          matchActions:
            - action: Sigkill
```

### Observación de eventos con Tetra CLI

Transmite eventos en tiempo de ejecución en tiempo real:

```bash
# Watch all process execution events
kubectl exec -n kube-system ds/tetragon -c tetragon -- \
  tetra getevents -o compact --process-only

# Filter events for a specific namespace
kubectl exec -n kube-system ds/tetragon -c tetragon -- \
  tetra getevents -o compact --namespace production

# Export events in JSON for SIEM integration
kubectl exec -n kube-system ds/tetragon -c tetragon -- \
  tetra getevents -o json | tee /var/log/tetragon-events.json
```

## Integración con SIEM y alertas

### Exportación a Elasticsearch

```yaml
# tetragon-helm-values.yaml
export:
  stdout:
    enabledCommand: true
    enabledArgs: true
  filenames:
    - /var/log/tetragon/tetragon.log
  elasticsearch:
    enabled: true
    url: "https://elasticsearch.monitoring:9200"
    index: "tetragon-events"
```

### Métricas de Prometheus

Tetragon expone métricas en `:2112/metrics`:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: tetragon-metrics
  namespace: kube-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: tetragon
  endpoints:
    - port: metrics
      interval: 15s
```

## Métricas clave y alertas

| Métrica | Descripción | Umbral de alerta |
|--------|-------------|-----------------|
| `tetragon_events_total` | Total de eventos de seguridad observados | Pico > 3x la línea base |
| `tetragon_policy_events_total` | Eventos que coinciden con `TracingPolicies` | Cualquier acción `Sigkill` |
| `tetragon_process_exec_total` | Ejecuciones de procesos rastreadas | Nuevos binarios anómalos |
| `tetragon_missed_events_total` | Eventos perdidos por desbordamiento de búfer | > 0 sostenido |

## Referencias

- [Documentación oficial de Tetragon](https://tetragon.io/docs/)
- [Repositorio GitHub de Cilium Tetragon](https://github.com/cilium/tetragon)
- [Página del proyecto CNCF Tetragon](https://www.cncf.io/projects/tetragon/)
- [Observabilidad de seguridad eBPF con Tetragon - CoreWeave](https://docs.coreweave.com/security/tutorials/ebpf-observability)
- [Seguridad en Kubernetes: eBPF y Tetragon para monitoreo en tiempo de ejecución](https://medium.com/@noah_h/kubernetes-security-ebpf-tetragon-for-runtime-monitoring-policy-enforcement-819b6ed97953)