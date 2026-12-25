---`r`n---
name: benchmarking-kubernetes-with-kube-bench
description: >-
  Instala y ejecuta la herramienta kube-bench contra un clúster de Kubernetes como un Job, DaemonSet o
  binario independiente, seleccionando la versión correcta del benchmark y los objetivos (plano de control, etcd,
  kubelet, nodos trabajadores) y emitiendo salida en formato JSON o JUnit para pipelines. Usar cuando se configura
  kube-bench por primera vez, eligiendo qué versión del benchmark y nodos objetivo ejecutar,
  integrándolo en CI, o solucionando checks omitidos o mal detectados. Palabras clave: kube-bench,
  DaemonSet, --benchmark, --targets, salida JSON, JUnit, integración CI. No usar para
  interpretar hallazgos ni generar informes de auditoría - usar
  performing-kubernetes-cis-benchmark-with-kube-bench.
domain: cybersecurity
subdomain: container-security
tags:
- kubernetes
- kube-bench
- cis-benchmark
- container-security
- hardening
- compliance
- cluster-security
nist_csf:
- PR.PS-01
mitre_attack:
- T1610
---`r`n# Benchmarking Kubernetes con kube-bench

## Descripción general

kube-bench (por Aqua Security) es una herramienta de código abierto que verifica si un clúster de Kubernetes está desplegado de forma segura ejecutando las comprobaciones documentadas en el **CIS Kubernetes Benchmark**. Inspecciona los componentes del plano de control (API server, controller manager, scheduler, etcd), la configuración de kubelet y nodos trabajadores, así como las políticas globales del clúster, e informa sobre cada comprobación como PASS, FAIL, WARN o INFO junto con recomendaciones de remediación extraídas directamente de la guía CIS. Las pruebas se basan en archivos YAML de configuración, por lo que kube-bench sigue las nuevas versiones de Kubernetes y revisiones del benchmark, y admite distribuciones gestionadas (EKS, GKE, AKS, ACK, OpenShift, RKE, k3s).

Asegurar un clúster contra el CIS Benchmark reduce directamente la superficie de ataque para **T1610 (Desplegar Container)**, donde un adversario despliega un contenedor para ejecutar código o evadir defensas — por ejemplo, abusando de contenedores privilegiados, namespaces del host, acceso API anónimo o configuraciones inseguras de kubelet que un clúster no endurecido deja expuestas.

kube-bench puede ejecutarse como binario independiente en un nodo, dentro de un contenedor, o — más comúnmente — como un Job de Kubernetes cuyo pod tiene montado el sistema de archivos del host para poder leer los archivos de configuración pertinentes. La salida está disponible en formato texto legible por humanos, JSON, JUnit o AWS Security Finding Format (ASFF) y puede ser enviada a una base de datos PostgreSQL para seguimiento de tendencias.

## Cuándo usar

- Cuando se establece una base de seguridad para un nuevo clúster de Kubernetes según el CIS Kubernetes Benchmark.
- Cuando se realizan auditorías periódicas de cumplimiento del endurecimiento del plano de control y nodos.
- Cuando se valida la remediación tras aplicar cambios de endurecimiento (re-ejecutar para confirmar que las comprobaciones ahora PASAN).
- Cuando se integra el escaneo de cumplimiento del clúster en pipelines CI/CD o monitoreo continuo.
- Cuando se prepara evidencia para SOC 2, PCI DSS u otros requisitos internos de endurecimiento.

## Requisitos previos

- Acceso al clúster: ya sea acceso SSH a un nodo plano de control/nodo trabajador (modo binario) o `kubectl` con permisos para crear Jobs (modo en el clúster).
- Conocimiento de la versión de Kubernetes del clúster (kube-bench lo detecta automáticamente, o especificar con `--version` / `--benchmark`).
- Instalar kube-bench (métodos oficiales de Aqua Security):

```bash
# Binary release (Linux)
KB_VERSION=0.10.7
curl -L -o kube-bench.tgz \
  "https://github.com/aquasecurity/kube-bench/releases/download/v${KB_VERSION}/kube-bench_${KB_VERSION}_linux_amd64.tar.gz"
tar -xzf kube-bench.tgz
sudo mv kube-bench /usr/local/bin/
sudo cp -R cfg /etc/kube-bench/cfg

# Via Go install
go install github.com/aquasecurity/kube-bench@latest

# Run as a one-off container directly on a node (mounts host config)
docker run --rm --pid=host \
  -v /etc:/etc:ro -v /var:/var:ro \
  -t docker.io/aquasec/kube-bench:latest run --targets node

# Verify
kube-bench version
```

## Objetivos

- Ejecutar kube-bench contra el benchmark adecuado para la versión de Kubernetes del clúster.
- Escanear componentes del plano de control (master), nodos, etcd, políticas del plano de control y objetivos de servicios gestionados.
- Generar salida en formato JSON/JUnit para pipelines y dashboards.
- Priorizar hallazgos FAIL y WARN y aplicar la guía de remediación CIS.
- Re-ejecutar para validar que las remediation ahora PASAN.

## Mapeo MITRE ATT&CK

| ID Técnica | Nombre | Táctica | Relevancia |
|------------|--------|---------|-----------|
| T1610 | Desplegar Container | Ejecución / Evasión de Defensas | El endurecimiento según el CIS Benchmark, forzado por kube-bench, restringe despliegues privilegiados/espacios del host, acceso API anónimo y configuraciones inseguras de kubelet que los adversarios abusan al desplegar contenedores maliciosos. |

## Flujo de trabajo

### 1. Ejecutar el escaneo predeterminado (auto-detección)

Ejecutar todos los objetivos aplicables, permitiendo que kube-bench detecte la versión de Kubernetes y el benchmark:

```bash
sudo kube-bench
```

### 2. Ejecutar como un Job de Kubernetes (en el clúster)

Aplicar el manifiesto de Job proporcionado en el repositorio de kube-bench y leer los resultados desde los logs del pod:

```bash
# General-purpose job
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml

# Wait, then retrieve results
kubectl get pods -l app=kube-bench
kubectl logs -l app=kube-bench

# Platform-specific jobs are available, e.g. EKS:
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job-eks.yaml
```

### 3. Enfocarse en componentes específicos

Usar `run --targets` para limitar el escaneo a grupos de componentes particulares:

```bash
# Control-plane (API server, scheduler, controller manager)
sudo kube-bench run --targets master

# Worker node (kubelet, proxy)
sudo kube-bench run --targets node

# etcd datastore
sudo kube-bench run --targets etcd

# Cluster-wide policies (RBAC, pod security, network policy)
sudo kube-bench run --targets policies

# Combine multiple targets
sudo kube-bench run --targets master,node,etcd,policies
```

### 4. Especificar un benchmark o versión de Kubernetes específica

Cuando la detección automática es incorrecta o se debe auditar contra una revisión específica, especificar explícitamente el benchmark:

```bash
# Pin to a specific CIS benchmark revision
sudo kube-bench run --benchmark cis-1.8

# Or map by Kubernetes version
sudo kube-bench --version 1.27

# Managed/distribution-specific benchmarks
sudo kube-bench run --benchmark eks-1.5.0
sudo kube-bench run --benchmark gke-1.6.0
sudo kube-bench run --benchmark rke2-cis-1.7
```

### 5. Ejecutar o omitir comprobaciones individuales

Enfocarse en o excluir IDs de comprobación específicas durante ciclos de remediación:

```bash
# Run only specific checks
sudo kube-bench run --targets master --check 1.2.1,1.2.2

# Skip noisy/known-accepted checks
sudo kube-bench run --targets node --skip 4.2.6
```

### 6. Generar salida compatible con máquinas

Emitir JSON o JUnit para ingestión en pipelines, SIEM u otros dashboards, y escribir a un archivo:

```bash
# JSON to a file
sudo kube-bench run --targets master,node --json --outputfile kube-bench-report.json

# JUnit (for CI test reporting)
sudo kube-bench --junit --outputfile kube-bench-junit.xml

# AWS Security Finding Format (for Security Hub)
sudo kube-bench run --targets node --asff
```

### 7. Priorizar y remediar hallazgos FAIL/WARN

Cada comprobación fallida imprime una recomendación de remediación. Aplicar la corrección CIS recomendada en los manifiestos del plano de control o configuraciones de nodos, por ejemplo, ajustando flags del servidor API en el manifiesto estático:

```bash
# Example remediation for a common control-plane FAIL:
# CIS 1.2.x â€” ensure anonymous-auth is disabled on the API server.
# Edit the static pod manifest and set the flag:
sudo vi /etc/kubernetes/manifests/kube-apiserver.yaml
#   - --anonymous-auth=false
# The kubelet restarts the static pod automatically.

# Example node remediation â€” kubelet config file permissions (CIS 4.1.x):
sudo chmod 600 /etc/kubernetes/kubelet/kubelet-config.json
sudo chown root:root /etc/kubernetes/kubelet/kubelet-config.json
```

### 8. Revalidar tras la remediación

Re-ejecutar el objetivo pertinente y confirmar que las comprobaciones previamente fallidas ahora PASAN, luego rastrear el puntaje con el tiempo:

```bash
sudo kube-bench run --targets master --check 1.2.1 --json --outputfile recheck.json

# Optional: persist results to PostgreSQL for trend tracking
sudo kube-bench run --targets master,node --pgsql
```

## Herramientas y Recursos

| Herramienta / Recurso | Propósito | Enlace |
|------------------------|-----------|--------|
| kube-bench | Verificador del CIS Kubernetes Benchmark | https://github.com/aquasecurity/kube-bench |
| Documentación de kube-bench | Ejecución / plataformas / flags | https://aquasecurity.github.io/kube-bench/ |
| CIS Kubernetes Benchmark | Estándar de endurecimiento fuente | https://www.cisecurity.org/benchmark/kubernetes |
| Trivy Operaa | Escaneo continuo de cumplimiento y vulnerabilidades en el clúster | https://github.com/aquasecurity/trivy-operator |
| kube-hunter | Herramienta complementaria para pruebas de penetración | https://github.com/aquasecurity/kube-hunter |

## Criterios de Validación

- [ ] kube-bench instalado (`kube-bench version`) o ejecutándose como un Job.
- [ ] Escaneo realizado contra el benchmark correcto para la versión de Kubernetes del clúster.
- [ ] Objetivos master, nodo, etcd y políticas cada uno escaneados.
- [ ] Salida JSON/JUnit generada para ingestión en pipelines o dashboards.
- [ ] Hallazgos FAIL y WARN priorizados y clasificados.
- [ ] Aplicación de la remediación CIS a manifiestos del plano de control y configuraciones de nodos.
- [ ] Re-ejecución confirma que las comprobaciones previamente fallidas ahora PASAN.
- [ ] Resultados rastreados con el tiempo (archivo archivado o PostgreSQL).