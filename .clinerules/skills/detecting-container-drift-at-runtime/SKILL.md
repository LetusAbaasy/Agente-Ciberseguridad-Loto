---
name: deteccion-de-desviacion-de-contenedores-en-tiempo-de-ejecucion
description: >-
  Detecta desviaciones (drift) no autorizadas en tiempo de ejecución en contenedores monitoreando
  la ejecución de binarios, cambios en el sistema de archivos y desviaciones de configuración
  respecto a la imagen inmutable original, utilizando Falco y Microsoft Defender for Containers.
  Úsese al validar controles de infraestructura inmutable, buscar instalaciones inesperadas de
  paquetes o binarios escritos dentro de un contenedor en ejecución o determinar si un contenedor
  se desvió de la imagen desde la que fue construido. Palabras clave: drift, infraestructura
  inmutable, nuevo binario ejecutado, instalación de paquetes, discrepancia de imagen, Falco.
  No usar para detectar escapes del contenedor hacia el host; use detecting-container-escape-attempts.
domain: ciberseguridad
subdomain: seguridad-de-contenedores
tags:
- desviacion-de-contenedores
- seguridad-en-tiempo-de-ejecucion
- contenedores-inmutables
- falco
- kubernetes
- seguridad-de-contenedores
- deteccion-de-drift
- microsoft-defender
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

# Detección de desviación de contenedores en tiempo de ejecución

## Descripción general

La desviación (drift) de contenedores ocurre cuando los contenedores en ejecución se desvían del estado original de su imagen mediante modificaciones no autorizadas de archivos, ejecución inesperada de binarios, cambios de configuración o instalación de paquetes. Dado que los contenedores deben tratarse como infraestructura inmutable, cualquier desviación es un indicador potencial de compromiso. Las técnicas de detección aprovechan el modelo DIE (Detect, Isolate, Evict): una carga de trabajo inmutable no debería cambiar durante su ejecución, por lo que cualquier cambio observado es potencialmente evidencia de actividad maliciosa.


## Cuándo usarlo

- Al investigar incidentes de seguridad que requieran detectar desviaciones de contenedores en tiempo de ejecución
- Al crear reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas del SOC necesiten procedimientos estructurados para este tipo de análisis
- Al validar la cobertura de monitoreo de seguridad para técnicas de ataque relacionadas

## Requisitos previos

- Clúster de Kubernetes v1.24+ con herramientas de seguridad en tiempo de ejecución
- Falco o Sysdig para detección de desviaciones en tiempo de ejecución
- Registro de imágenes de contenedores con manifiestos de imagen disponibles
- Familiaridad con las capas del sistema de archivos de Linux y OverlayFS

## Conceptos fundamentales

### Tipos de desviación de contenedores

1. **Desviación de binarios**: Ejecución de binarios no presentes en la imagen original (malware descargado, herramientas compiladas)
2. **Desviación de archivos**: Creación, modificación o eliminación de archivos en el sistema de archivos del contenedor
3. **Desviación de configuración**: Cambios en variables de entorno, secretos montados o parámetros en tiempo de ejecución
4. **Desviación de paquetes**: Instalación de nuevos paquetes mediante `apt`, `yum`, `pip` o `npm` en tiempo de ejecución
5. **Desviación de red**: Nuevos puertos en escucha o conexiones salientes no esperadas para la carga de trabajo

### Métodos de detección

**Comparación basada en imagen**: Compare el sistema de archivos del contenedor en ejecución con su imagen de origen para identificar archivos agregados, modificados o eliminados.

**Monitoreo conductual**: Utilice eBPF o monitoreo a nivel de kernel para detectar ejecución de procesos, acceso a archivos y actividad de red que se desvíen del comportamiento esperado.

**Verificación de digest**: Verifique continuamente que los digests de las imágenes de los contenedores en ejecución coincidan con los manifiestos de despliegue aprobados.

## Implementación con Falco

### Detección de ejecución de nuevos binarios

```yaml
- rule: Drift Detected (Container Image Modified Binary)
  desc: Detect execution of a binary not present in the original container image
  condition: >
    spawned_process and
    container and
    not proc.pname in (container_entrypoint) and
    proc.is_exe_upper_layer = true
  output: >
    Drift detected: new binary executed in container
    (user=%user.name command=%proc.cmdline container=%container.name
     image=%container.image.repository:%container.image.tag
     exe_path=%proc.exepath)
  priority: WARNING
  tags: [container, drift]

- rule: Container Shell Spawned
  desc: Detect interactive shell in a container that should be immutable
  condition: >
    spawned_process and
    container and
    proc.name in (bash, sh, dash, zsh, csh, ksh) and
    not proc.pname in (container_entrypoint)
  output: >
    Shell spawned in container (user=%user.name shell=%proc.name
     container=%container.name image=%container.image.repository)
  priority: WARNING
  tags: [container, drift, shell]
```

### Detección de uso de gestores de paquetes

```yaml
- rule: Package Manager Execution in Container
  desc: Detect use of package managers indicating drift
  condition: >
    spawned_process and
    container and
    proc.name in (apt, apt-get, yum, dnf, apk, pip, pip3, npm, gem, cargo)
  output: >
    Package manager executed in container (user=%user.name
     command=%proc.cmdline container=%container.name
     image=%container.image.repository)
  priority: ERROR
  tags: [container, drift, package-manager]
```

### Detección de modificaciones en el sistema de archivos

```yaml
- rule: Container File System Write
  desc: Detect writes to container upper layer filesystem
  condition: >
    open_write and
    container and
    fd.typechar = 'f' and
    not fd.name startswith /tmp and
    not fd.name startswith /var/log and
    not fd.name startswith /proc
  output: >
    File write in container (user=%user.name file=%fd.name
     container=%container.name)
  priority: NOTICE
  tags: [container, drift, filesystem]
```

## Implementación con aplicación de políticas en Kubernetes

### Sistema de archivos raíz de solo lectura

Prevenga desviaciones haciendo que los sistemas de archivos de los contenedores sean inmutables:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: immutable-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: app:v1.0@sha256:abc123...
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            runAsNonRoot: true
          volumeMounts:
            - name: tmp
              mountPath: /tmp
            - name: cache
              mountPath: /var/cache
      volumes:
        - name: tmp
          emptyDir:
            sizeLimit: 100Mi
        - name: cache
          emptyDir:
            sizeLimit: 50Mi
```

### Aplicación de Pod Security Standards

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

## Verificación de digest de imagen

### Monitoreo continuo de digests

```bash
#!/bin/bash
# Compare running container digests against approved manifest

NAMESPACE="production"

kubectl get pods -n "$NAMESPACE" -o json | jq -r '
  .items[] |
  .spec.containers[] |
  "\(.image) \(.imageID)"
' | while read IMAGE IMAGE_ID; do
  APPROVED_DIGEST=$(kubectl get deploy -n "$NAMESPACE" -o json | \
    jq -r ".items[].spec.template.spec.containers[] | select(.image==\"$IMAGE\") | .image")

  if [[ "$IMAGE" != *"@sha256:"* ]]; then
    echo "[WARN] Container using mutable tag: $IMAGE"
  fi
done
```

## Integración con Microsoft Defender for Containers

Para entornos de Azure Kubernetes, Microsoft Defender proporciona detección integrada de desviaciones de binarios:

```json
{
  "alertType": "K8S.NODE_ImageBinaryDrift",
  "severity": "Medium",
  "description": "Binary executed that was not part of the original container image",
  "remediationSteps": [
    "Investigate the binary origin and purpose",
    "Check if the container was compromised",
    "Rebuild the container from a clean image",
    "Enable readOnlyRootFilesystem"
  ]
}
```

## Manual de respuesta ante desviaciones

1. **Detectar**: La alerta se activa ante un evento de desviación (Falco, Defender, Sysdig)
2. **Validar**: Confirme que la desviación no provenga de un proceso aprobado (contenedores init, recargas de configuración)
3. **Aislar**: Aplique una `NetworkPolicy` de denegación total al pod afectado
4. **Investigar**: Capture las diferencias del sistema de archivos del contenedor y la lista de procesos
5. **Expulsar (Evict)**: Elimine el pod desviado (ReplicaSet lo recreará desde la imagen limpia)
6. **Remediar**: Corrija la causa raíz (parchee la vulnerabilidad, actualice la imagen, restrinja RBAC)

## Referencias

- [Container Drift Detection with Falco - Sysdig](https://www.sysdig.com/blog/container-drift-detection-with-falco)
- [Microsoft Defender for Containers Drift Detection](https://techcommunity.microsoft.com/blog/microsoftdefendercloudblog/detect-container-drift-with-microsoft-defender-for-containers/4232044)
- [Ensure Immutability of Containers at Runtime](https://notes.kodekloud.com/docs/Certified-Kubernetes-Security-Specialist-CKS/Monitoring-Logging-and-Runtime-Security/Ensure-Immutability-of-Containers-at-Runtime/)
- [Falco Runtime Security](https://falco.org/)
