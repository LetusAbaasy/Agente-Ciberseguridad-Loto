---
name: performing-container-escape-detection
description: >-
  Audita la configuración de contenedores y pods en busca de errores de configuración que permitan escapes mediante el
  cliente Python de Kubernetes: indicadores de privilegios, concesiones de capacidades peligrosas, montajes de rutas del
  host, espacios de nombres compartidos y abuso de cgroups al estilo de CVE-2022-0492. Utilícelo al inspeccionar un
  clúster en busca de cargas de trabajo que puedan escapar, elaborar un informe de postura o comprobar la configuración
  antes de activar la aplicación de políticas. Palabras clave: privileged, hostPath, hostPID, capabilities,
  CVE-2022-0492, cgroup, kubernetes python client, posture audit. No lo utilice para la detección basada en llamadas
  syscall durante la ejecución; use detecting-container-escape-attempts.

  '
domain: cybersecurity
subdomain: container-security
tags:
- container-security
- container-escape
- privileged-container
- namespace-analysis
- linux-capabilities
- threat-detection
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

# Detección de escapes de contenedores


## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que impliquen detectar escapes de contenedores
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar actividades programadas de pruebas o auditoría de seguridad
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de seguridad de contenedores
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Audite los pods de Kubernetes en busca de vectores de escape de contenedores, incluidos el modo privilegiado,
las capacidades peligrosas, el uso compartido de espacios de nombres del host y los montajes hostPath con permisos de escritura.

```python
from kubernetes import client, config
config.load_kube_config()
v1 = client.CoreV1Api()

pods = v1.list_pod_for_all_namespaces()
for pod in pods.items:
    for container in pod.spec.containers:
        sc = container.security_context
        if sc and sc.privileged:
            print(f"PRIVILEGED: {pod.metadata.namespace}/{pod.metadata.name}")
```


Vectores de escape clave:
1. Contenedores privilegiados (acceso completo al host)
2. Capacidad CAP_SYS_ADMIN
3. Uso compartido de los espacios de nombres PID, red e IPC del host
4. Montajes hostPath con permisos de escritura en / o /etc
5. Montaje del socket de Docker (/var/run/docker.sock)

## Ejemplos

```python
# Check for docker socket mounts
for vol in pod.spec.volumes or []:
    if vol.host_path and "docker.sock" in (vol.host_path.path or ""):
        print(f"Docker socket exposed: {pod.metadata.name}")
```

