---
name: realizacion-cis-benchmark-kubernetes-con-kube-bench
description: >-
  Convierte la salida de kube-bench en una auditoría completa de CIS Kubernetes
  Benchmark: interpretando PASS/FAIL/WARN por control, determinando qué fallos son
  genuinos en un clúster administrado, redactando la remediación y empaquetando evidencia
  para SOC 2 o PCI DSS. Úsalo al realizar una auditoría de cumplimiento programada,
  clasificar resultados de kube-bench, decidir qué controles no aplican en EKS, GKE o
  AKS, o generar evidencia de endurecimiento para un auditor. Palabras clave: CIS
  Kubernetes Benchmark, plano de control, remediación, evidencia de cumplimiento, SOC 2,
  PCI DSS, excepción de clúster administrado. No usar para instalar y ejecutar la
  herramienta; usa benchmarking-kubernetes-with-kube-bench.
domain: cybersecurity
subdomain: container-security
tags:
- kube-bench
- cis-benchmark
- kubernetes
- cumplimiento
- endurecimiento
- aquasecurity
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

# Realización de CIS Benchmark de Kubernetes con kube-bench

## Descripción General

`kube-bench` es una herramienta de código abierto en Go desarrollada por Aqua Security que ejecuta las comprobaciones de CIS Kubernetes Benchmark. Verifica las configuraciones del plano de control, etcd, nodos de trabajo y políticas frente a las mejores prácticas de seguridad, generando informes accionables de aprobación, fallo y advertencia (pass/fail/warn).

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen la ejecución de CIS Kubernetes Benchmark con kube-bench
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Clúster de Kubernetes (v1.24+)
- `kubectl` con acceso `cluster-admin`
- Acceso al nodo para ejecuciones directas o acceso a pod privilegiado

## Instalación

```bash
# Binary installation
curl -L https://github.com/aquasecurity/kube-bench/releases/download/v0.7.3/kube-bench_0.7.3_linux_amd64.tar.gz | tar xz
sudo mv kube-bench /usr/local/bin/

# Run as Kubernetes Job
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl logs job/kube-bench

# Run as a pod with host access
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job-master.yaml
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job-node.yaml
```

## Ejecución de Benchmarks

### Benchmark Completo

```bash
# Run all checks (auto-detects node type)
kube-bench run

# Run with JSON output
kube-bench run --json > kube-bench-results.json

# Run with JUnit output for CI
kube-bench run --junit > kube-bench-results.xml
```

### Comprobaciones Específicas por Componente

```bash
# Control plane (master) checks
kube-bench run --targets master

# Worker node checks
kube-bench run --targets node

# etcd checks
kube-bench run --targets etcd

# Policies checks
kube-bench run --targets policies

# Control plane + etcd
kube-bench run --targets master,etcd
```

### Kubernetes Administrado

```bash
# Amazon EKS
kube-bench run --benchmark eks-1.2.0

# Google GKE
kube-bench run --benchmark gke-1.4.0

# Azure AKS
kube-bench run --benchmark aks-1.0

# Red Hat OpenShift
kube-bench run --benchmark rh-1.0
```

### Filtrado de Resultados

```bash
# Show only failures
kube-bench run --targets master | grep "\[FAIL\]"

# Run specific check
kube-bench run --check 1.2.1

# Run check group
kube-bench run --group 1.2
```

## Secciones de CIS Benchmark

| Sección | Componente | Comprobaciones Clave |
|---------|------------|----------------------|
| 1.1 | Plano de Control - API Server | Autenticación anónima, RBAC, registro de auditoría |
| 1.2 | Plano de Control - API Server | Controladores de admisión, cifrado |
| 1.3 | Plano de Control - Controller Manager | Tokens de cuenta de servicio, dirección de enlace |
| 1.4 | Plano de Control - Scheduler | Perfilado, dirección de enlace |
| 2.1 | etcd | Autenticación por certificado de cliente, cifrado entre pares |
| 3.1 | Plano de Control - Autenticación | OIDC, certificados de cliente |
| 4.1 | Nodo de Trabajo - kubelet | Autenticación anónima, autorización |
| 4.2 | Nodo de Trabajo - kubelet | TLS, puerto de solo lectura |
| 5.1 | Políticas - RBAC | Uso de cluster-admin, cuentas de servicio |
| 5.2 | Políticas - Seguridad de Pods | Privilegiado, namespaces del host |
| 5.3 | Políticas - Red | Políticas de red por namespace |
| 5.7 | Políticas - General | Secretos, contexto de seguridad |

## Ejemplo de Salida

```
[INFO] 1 Control Plane Security Configuration
[INFO] 1.1 Control Plane Node Configuration Files
[PASS] 1.1.1 Ensure that the API server pod specification file permissions are set to 600
[PASS] 1.1.2 Ensure that the API server pod specification file ownership is set to root:root
[FAIL] 1.1.3 Ensure that the controller manager pod specification file permissions are set to 600
[WARN] 1.1.4 Ensure that the scheduler pod specification file permissions are set to 600

== Summary ==
45 checks PASS
12 checks FAIL
8 checks WARN
0 checks INFO
```

## Integración en CI/CD

### GitHub Actions

```yaml
name: CIS Benchmark
on:
  schedule:
    - cron: '0 6 * * 1'

jobs:
  kube-bench:
    runs-on: ubuntu-latest
    steps:
      - name: Configure kubectl
        uses: azure/setup-kubectl@v3

      - name: Run kube-bench
        run: |
          kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
          kubectl wait --for=condition=complete job/kube-bench --timeout=120s
          kubectl logs job/kube-bench > kube-bench-report.txt

      - name: Check for failures
        run: |
          FAILS=$(grep -c "\[FAIL\]" kube-bench-report.txt || true)
          echo "Failed checks: $FAILS"
          if [ "$FAILS" -gt 0 ]; then
            echo "::warning::$FAILS CIS benchmark checks failed"
          fi

      - name: Upload report
        uses: actions/upload-artifact@v4
        with:
          name: kube-bench-report
          path: kube-bench-report.txt
```

## Ejemplos de Remediación

### 1.2.1 - Asegurar que --anonymous-auth esté establecido en false
```yaml
# /etc/kubernetes/manifests/kube-apiserver.yaml
spec:
  containers:
  - command:
    - kube-apiserver
    - --anonymous-auth=false
```

### 4.2.1 - Asegurar que --anonymous-auth esté establecido en false en kubelet
```yaml
# /var/lib/kubelet/config.yaml
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
```

### 5.2.1 - Minimizar comodines en RBAC
```bash
# Find roles with wildcard permissions
kubectl get clusterroles -o json | jq '.items[] | select(.rules[].resources[] == "*") | .metadata.name'
```

## Mejores Prácticas

1. **Ejecuta kube-bench antes y después** del aprovisionamiento del clúster
2. **Programa escaneos semanales** mediante CronJob para detección de desviaciones
3. **Exporta en JSON** para informes de SIEM y cumplimiento
4. **Corrige primero los elementos FAIL**, luego aborda los elementos WARN
5. **Usa perfiles de benchmark** que coincidan con tu distribución de Kubernetes
6. **Rastrea la puntuación a lo largo del tiempo** para medir la mejora de la postura de seguridad
7. **Combina con controladores de admisión** para evitar desviaciones
