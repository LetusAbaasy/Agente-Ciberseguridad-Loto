---
name: implementing-container-image-minimal-base-with-distroless
description: >-
  Reduce la superficie de ataque de contenedores construyendo imágenes de aplicación
  sobre imágenes base distroless de Google que incluyen únicamente el entorno de ejecución
  de la aplicación —sin shell, gestor de paquetes ni utilidades del SO— usando patrones
  de compilación multietapa además de técnicas de depuración y escaneo adaptadas a
  distroless. Usar al endurecer imágenes de contenedores, reducir la superficie de
  ataque en una arquitectura de contenedores o responder a un hallazgo de evaluación
  sobre imágenes base infladas. Palabras clave: distroless, multi-stage build, no
  shell, nonroot tag, debug image, scratch, attack surface. No usar para escanear
  una imagen en busca de CVEs conocidos: usar scanning-docker-images-with-trivy.
domain: cybersecurity
subdomain: container-security
tags:
- distroless
- container-images
- minimal-base
- attack-surface
- docker
- security-hardening
- supply-chain
- kubernetes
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
- T1195
---

# Implementar Base Mínima de Imagen de Contenedor con Distroless

## Descripción General

Las imágenes distroless de Google contienen únicamente tu aplicación y sus dependencias de ejecución, sin gestores de paquetes, shells ni otros programas que se encuentran en distribuciones Linux estándar. Al eliminar componentes innecesarios del sistema operativo, las imágenes distroless logran hasta un 95% de reducción en la superficie de ataque en comparación con imágenes base tradicionales como ubuntu o debian. Proyectos importantes como el propio Kubernetes, Knative y Tekton usan imágenes distroless en producción. A partir de 2025, Docker también ofrece Hardened Images (DHI) como una alternativa de código abierto para bases mínimas de contenedores.


## Cuándo Usar

- Al desplegar o configurar capacidades de imágenes base mínimas de contenedores con distroless en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Docker 20.10+ o herramienta de construcción de contenedores compatible (Buildah, Kaniko)
- Conocimiento de Dockerfile multietapa
- Aplicación compilada como binario estático o con entorno de ejecución empaquetado
- Registro de contenedores para almacenamiento de imágenes

## Imágenes Distroless Disponibles

| Imagen | Caso de Uso | Tamaño |
|--------|-------------|--------|
| `gcr.io/distroless/static-debian12` | Binarios compilados estáticamente (Go, Rust) | ~2MB |
| `gcr.io/distroless/base-debian12` | Binarios enlazados dinámicamente que necesitan glibc | ~20MB |
| `gcr.io/distroless/cc-debian12` | Aplicaciones C/C++ que necesitan libstdc++ | ~25MB |
| `gcr.io/distroless/java21-debian12` | Aplicaciones Java 21 | ~220MB |
| `gcr.io/distroless/python3-debian12` | Aplicaciones Python 3 | ~50MB |
| `gcr.io/distroless/nodejs22-debian12` | Aplicaciones Node.js 22 | ~130MB |

## Patrones de Compilación Multietapa

### Aplicación Go

```dockerfile
# Build stage
FROM golang:1.22-bookworm AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /server ./cmd/server

# Runtime stage - static distroless
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /server /server
USER nonroot:nonroot
ENTRYPOINT ["/server"]
```

### Aplicación Java

```dockerfile
# Build stage
FROM maven:3.9-eclipse-temurin-21 AS builder
WORKDIR /app
COPY pom.xml .
RUN mvn dependency:go-offline
COPY src ./src
RUN mvn package -DskipTests

# Runtime stage - Java distroless
FROM gcr.io/distroless/java21-debian12:nonroot
COPY --from=builder /app/target/app.jar /app.jar
USER nonroot:nonroot
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

### Aplicación Python

```dockerfile
# Build stage
FROM python:3.12-bookworm AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --target=/deps -r requirements.txt
COPY . .

# Runtime stage - Python distroless
FROM gcr.io/distroless/python3-debian12:nonroot
WORKDIR /app
COPY --from=builder /deps /deps
COPY --from=builder /app /app
ENV PYTHONPATH=/deps
USER nonroot:nonroot
ENTRYPOINT ["python3", "/app/main.py"]
```

### Aplicación Node.js

```dockerfile
# Build stage
FROM node:22-bookworm AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --production
COPY . .

# Runtime stage - Node distroless
FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
COPY --from=builder /app .
USER nonroot:nonroot
CMD ["server.js"]
```

## Beneficios de Seguridad

### Comparación de Superficie de Ataque

| Componente | Ubuntu | Alpine | Distroless |
|------------|--------|--------|------------|
| Shell (bash/sh) | Sí | Sí | No |
| Gestor de paquetes | apt | apk | No |
| coreutils | Completo | BusyBox | No |
| curl/wget | Sí | Sí | No |
| Gestión de usuarios | Sí | Sí | No |
| CVEs conocidos (típico) | 50-200+ | 5-20 | 0-5 |
| Tamaño de imagen (base) | ~77MB | ~7MB | ~2-20MB |

### Implicaciones de Seguridad

- **Sin shell**: Los atacantes no pueden hacer exec en los contenedores para ejecutar comandos
- **Sin gestor de paquetes**: No se pueden instalar herramientas adicionales ni malware
- **Sin coreutils**: No hay `cat`, `ls`, `find`, `curl` para reconocimiento
- **CVEs mínimos**: Menos paquetes significa menos vulnerabilidades que parchear
- **No root por defecto**: La etiqueta `:nonroot` se ejecuta como UID 65534

## Depuración de Contenedores Distroless

Como distroless no tiene shell, usa estas técnicas para depurar:

### Variante de Imagen de Depuración

```dockerfile
# Use debug variant in non-production environments only
FROM gcr.io/distroless/base-debian12:debug
# Includes busybox shell at /busybox/sh
```

```bash
# Exec into debug variant
kubectl exec -it pod-name -- /busybox/sh
```

### Contenedores de Depuración Efímeros (Kubernetes 1.25+)

```bash
# Attach a debug container with full tooling
kubectl debug -it pod-name --image=busybox:1.36 --target=app-container
```

### Crane/Dive para Inspección de Imágenes

```bash
# Inspect image layers without running
crane export gcr.io/distroless/static-debian12 - | tar -tf - | head -50

# Analyze image layers
dive gcr.io/distroless/static-debian12
```

## Resultados de Escaneo de Imágenes

Comparación típica de vulnerabilidades usando Trivy:

```bash
# Scan Ubuntu-based image
trivy image myapp:ubuntu
# Result: 47 vulnerabilities (3 CRITICAL, 12 HIGH)

# Scan Distroless-based image
trivy image myapp:distroless
# Result: 2 vulnerabilities (0 CRITICAL, 0 HIGH)
```

## Referencias

- [GoogleContainerTools/distroless GitHub](https://github.com/GoogleContainerTools/distroless)
- [Distroless Images - Documentación de Docker](https://docs.docker.com/dhi/core-concepts/distroless/)
- [Alpine, Distroless, or Scratch? - Google Cloud](https://medium.com/google-cloud/alpine-distroless-or-scratch-caac35250e0b)
- [Docker Hardened Images](https://www.infoq.com/news/2025/12/docker-hardened-images/)