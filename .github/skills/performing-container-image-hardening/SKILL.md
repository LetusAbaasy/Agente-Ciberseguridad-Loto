---
name: performing-container-image-hardening
description: 'Refuerce las imágenes de contenedor minimizando la superficie de ataque, eliminando paquetes innecesarios,
  implementando compilaciones multietapa, configurando usuarios sin privilegios y aplicando
  las recomendaciones del CIS Docker Benchmark para producir imágenes seguras y listas para producción.
  Utilícelo al crear imágenes de contenedor para producción, cuando el cumplimiento requiera seguir el CIS Docker
  Benchmark o al reducir el tamaño de la imagen para disminuir la exposición a vulnerabilidades
  derivada de paquetes sin uso.

  '
domain: cybersecurity
subdomain: devsecops
tags:
- devsecops
- cicd
- container-hardening
- docker
- cis-benchmark
- secure-sdlc
nist_csf:
- PR.PS-01
- GV.SC-07
- ID.IM-04
- PR.PS-04
mitre_attack:
- T1195
- T1554
- T1059.004
- T1610
- T1611
---

# Refuerzo de imágenes de contenedor

## Cuándo utilizarlo

- Al crear imágenes de contenedor para producción que necesiten una superficie de ataque mínima
- Cuando el cumplimiento requiera seguir el CIS Docker Benchmark para las configuraciones de contenedor
- Al reducir el tamaño de la imagen para minimizar la exposición a vulnerabilidades derivada de paquetes sin uso
- Al implementar defensa en profundidad para cargas de trabajo en contenedores
- Al migrar de imágenes base grandes a imágenes distroless o mínimas

**No utilizar** para la supervisión de seguridad de contenedores en tiempo de ejecución (utilice Falco), para el refuerzo del demonio Docker a nivel de host (utilice las comprobaciones del host del CIS Docker Benchmark) ni para la seguridad de la orquestación de contenedores (utilice el análisis de seguridad de Kubernetes).

## Requisitos previos

- Docker o BuildKit para compilaciones multietapa
- Opciones de imagen base: distroless, Alpine, slim o scratch
- Herramienta de análisis de contenedores (Trivy) para la validación
- Referencia del CIS Docker Benchmark

## Flujo de trabajo

### Paso 1: Usar compilaciones multietapa para minimizar el tamaño de la imagen

```dockerfile
# Build stage with all dependencies
FROM python:3.12-bookworm AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt
COPY src/ ./src/
RUN python -m compileall src/

# Production stage with minimal base
FROM python:3.12-slim-bookworm AS production
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpq5 && \
    rm -rf /var/lib/apt/lists/* && \
    apt-get purge -y --auto-remove -o APT::AutoRemove::RecommendsImportant=false

COPY --from=builder /install /usr/local
COPY --from=builder /build/src /app/src

RUN groupadd -r appuser && useradd -r -g appuser -d /app -s /sbin/nologin appuser
RUN chown -R appuser:appuser /app

USER appuser
WORKDIR /app

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')" || exit 1

EXPOSE 8080
ENTRYPOINT ["python", "-m", "src.main"]
```


### Paso 2: Usar imágenes base distroless

```dockerfile
# Go application with distroless
FROM golang:1.22 AS builder
WORKDIR /app
COPY go.* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /server .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /server /server
USER nonroot:nonroot
ENTRYPOINT ["/server"]
```


### Paso 3: Eliminar componentes innecesarios

```dockerfile
# Hardened image checklist
FROM ubuntu:24.04 AS base

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      libssl3 && \
    # Remove package manager to prevent runtime package installation
    apt-get purge -y --auto-remove apt dpkg && \
    rm -rf /var/lib/apt/lists/* \
           /var/cache/apt/* \
           /tmp/* \
           /var/tmp/* \
           /usr/share/doc/* \
           /usr/share/man/* \
           /usr/share/info/* \
           /root/.cache

# Remove shells if not needed
RUN rm -f /bin/sh /bin/bash /usr/bin/sh 2>/dev/null || true

# Remove setuid/setgid binaries
RUN find / -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true
```


### Paso 4: Configurar un sistema de archivos de solo lectura

```yaml
# Kubernetes deployment with read-only root filesystem
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-app
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65534
        fsGroup: 65534
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: app:hardened
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: tmp
              mountPath: /tmp
            - name: cache
              mountPath: /app/cache
      volumes:
        - name: tmp
          emptyDir:
            sizeLimit: 100Mi
        - name: cache
          emptyDir:
            sizeLimit: 50Mi
```


### Paso 5: Fijar la imagen base mediante un digest

```dockerfile
# Pin to exact image digest for reproducibility
FROM python:3.12-slim-bookworm@sha256:abcdef1234567890 AS production
# This ensures the exact same base image is used every time
```


### Paso 6: Validar el refuerzo mediante análisis automatizado

```bash
# Scan hardened image with Trivy
trivy image --severity HIGH,CRITICAL hardened-app:latest

# Check CIS Docker Benchmark compliance
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/docker-bench-security

# Verify no root processes
docker run --rm hardened-app:latest whoami
# Expected: appuser (NOT root)

# Verify read-only filesystem
docker run --rm hardened-app:latest touch /test 2>&1
# Expected: Read-only file system error
```


## Conceptos clave

| Término | Definición |
|------|------------|
| Compilación multietapa | Técnica de compilación de Docker que utiliza varias etapas FROM para separar la compilación y el tiempo de ejecución, reduciendo el tamaño final de la imagen |
| Distroless | Imágenes de contenedor mínimas mantenidas por Google que contienen únicamente la aplicación y sus dependencias de ejecución |
| Usuario sin privilegios | Ejecutar los procesos del contenedor como un usuario sin privilegios para limitar el impacto de los exploits de escape del contenedor |
| Raíz de solo lectura | Montar el sistema de archivos raíz del contenedor como de solo lectura para impedir modificaciones durante la ejecución |
| Digest de imagen | Hash SHA256 que identifica de forma única una versión exacta de la imagen, con mayor precisión que las etiquetas mutables |
| Imagen scratch | Imagen base de Docker vacía utilizada para binarios compilados estáticamente que no requieren un sistema operativo |
| Contexto de seguridad | Configuración de seguridad a nivel de pod o contenedor de Kubernetes que controla privilegios, sistema de archivos y capacidades |

## Herramientas y sistemas

- **Docker BuildKit**: Motor avanzado de compilación de Docker compatible con compilaciones multietapa y secretos de compilación
- **Imágenes Distroless**: Imágenes base mínimas de contenedor de Google (static, base, java, python, nodejs)
- **docker-bench-security**: Script que comprueba el cumplimiento del CIS Docker Benchmark
- **Trivy**: Escáner de vulnerabilidades y errores de configuración de imágenes de contenedor
- **Hadolint**: Linter de Dockerfiles que exige buenas prácticas

## Escenarios comunes

### Escenario: Reducir una imagen de Python de 1,2 GB a menos de 150 MB

**Contexto**: Un equipo de ciencia de datos utiliza `python:3.12` como imagen base (1,2 GB) con paquetes de computación científica. La imagen tiene más de 200 CVE conocidos debido a paquetes de sistema innecesarios.

**Enfoque**:
1. Cambiar a `python:3.12-slim-bookworm` como base (150 MB) e instalar únicamente las bibliotecas de sistema necesarias
2. Usar una compilación multietapa: compilar las extensiones C en la etapa de compilación y copiar las wheels a producción
3. Fijar numpy, pandas y scipy a wheels precompiladas para evitar dependencias de compilación en producción
4. Eliminar pip, setuptools y wheel de la imagen final
5. Crear un usuario sin privilegios y establecer los permisos del sistema de archivos
6. Validar con Trivy: esperar que el número de CVE baje de más de 200 a menos de 20

**Problemas potenciales**: Algunos paquetes de Python requieren bibliotecas compartidas durante la ejecución (libgomp, libstdc++). Pruebe exhaustivamente la aplicación después de eliminar los paquetes del sistema. Las imágenes basadas en Alpine utilizan musl libc, lo que puede causar problemas de compatibilidad con numpy y pandas.

## Formato de salida

```
Container Image Hardening Report
==================================
Image: app:hardened
Base: python:3.12-slim-bookworm
Date: 2026-02-23

SIZE COMPARISON:
  Before hardening: 1,247 MB (python:3.12)
  After hardening:  143 MB  (python:3.12-slim + multi-stage)
  Reduction: 88.5%

SECURITY CHECKS:
  [PASS] Non-root user configured (appuser:1000)
  [PASS] HEALTHCHECK instruction present
  [PASS] No setuid/setgid binaries found
  [PASS] Package manager removed
  [PASS] Base image pinned by digest
  [PASS] No shell access (/bin/sh removed)
  [WARN] /tmp writable (emptyDir mounted)

VULNERABILITY COMPARISON:
  Before: 234 CVEs (12 Critical, 45 High)
  After:  18 CVEs (0 Critical, 3 High)
  Reduction: 92.3%
```

