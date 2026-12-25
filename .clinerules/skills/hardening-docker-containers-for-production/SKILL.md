---
name: hardening-docker-containers-for-production
description: 'Endurece Dockerfiles, imágenes y configuraciones de ejecución por contenedor frente al Benchmark CIS de Docker v1.8.0: usuarios no root, eliminación de capacidades, sistema de archivos raíz de solo lectura, perfiles seccomp y AppArmor y compilaciones multietapa mínimas, validado con docker-bench-security, Hadolint y Dockle. Usar al preparar un contenedor o Dockerfile para producción o auditar imágenes y flags de ejecución frente a controles CIS de Docker. Palabras clave: Dockerfile, USER, --cap-drop, read-only rootfs, seccomp, AppArmor, multi-stage, Hadolint, Dockle. No usar para la configuración del daemon de Docker; usar hardening-docker-daemon-configuration.'
domain: cybersecurity
subdomain: container-security
tags:
- containers
- docker
- security
- hardening
- CIS-benchmark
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
# Endurecimiento de Contenedores Docker para Producción

## Descripción General

El endurecimiento de contenedores Docker para producción implica aplicar mejores prácticas de seguridad alineadas con el Benchmark CIS de Docker v1.8.0 para minimizar la superficie de ataque, prevenir el escalamiento de privilegios y aplicar principios de mínimo privilegio en el daemon de Docker, imágenes, contenedores y configuraciones de ejecución.


## Cuándo Usar

- Al desplegar o configurar capacidades de endurecimiento de contenedores Docker para producción en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Docker Engine 24.0+ instalado
- Docker Compose v2
- Host Linux con kernel 5.10+
- Acceso root o sudo en el host Docker
- Herramienta `docker-bench-security`
- Hadolint para análisis estático (*linting*) de Dockerfiles
- Dockle para análisis estático (*linting*) de imágenes

## Conceptos Clave

### Secciones del Benchmark CIS de Docker

1. **Configuración del Host** - Auditar archivos del daemon de Docker y restringir acceso a `/var/run/docker.sock`
2. **Configuración del Daemon de Docker** - Habilitar TLS, restringir comunicación entre contenedores y configurar registro de logs
3. **Archivos de Configuración del Daemon de Docker** - Establecer propietario y permisos en `daemon.json`
4. **Imágenes de Contenedores y Archivo de Compilación** - Usar imágenes base de confianza, escanear vulnerabilidades y usar compilaciones multietapa
5. **Entorno de Ejecución del Contenedor** - Eliminar capacidades, usar sistema de archivos raíz de solo lectura y restringir llamadas al sistema
6. **Operaciones de Seguridad de Docker** - Monitorear, auditar y rotar credenciales

### Principios Clave de Endurecimiento

- **Mínimo Privilegio**: Ejecutar contenedores como usuario no root y eliminar todas las capacidades excepto las necesarias
- **Inmutabilidad**: Utilizar un sistema de archivos raíz de solo lectura y `tmpfs` para directorios escribibles
- **Minimalismo**: Usar imágenes base *distroless* o Alpine y compilaciones multietapa
- **Aislamiento**: Aplicar perfiles seccomp, AppArmor/SELinux y restricciones de *namespaces*
- **Auditabilidad**: Habilitar Content Trust y registrar toda la actividad de los contenedores

## Flujo de Trabajo

### Paso 1: Endurecer el Dockerfile

```dockerfile
# Use specific digest for reproducibility
FROM python:3.12-slim@sha256:abc123... AS builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Production stage - minimal image
FROM gcr.io/distroless/python3-debian12

# Copy only necessary artifacts
COPY --from=builder /root/.local /root/.local
COPY --from=builder /app /app

WORKDIR /app

# Create non-root user
USER 65534:65534

# Set read-only filesystem expectation
LABEL org.opencontainers.image.source="https://github.com/org/app"

ENTRYPOINT ["python", "app.py"]
```

### Paso 2: Endurecer la Configuración del Daemon de Docker

```json
{
  "icc": false,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "live-restore": true,
  "userland-proxy": false,
  "no-new-privileges": true,
  "default-ulimits": {
    "nofile": {
      "Name": "nofile",
      "Hard": 64000,
      "Soft": 64000
    },
    "nproc": {
      "Name": "nproc",
      "Hard": 1024,
      "Soft": 1024
    }
  },
  "seccomp-profile": "/etc/docker/seccomp-default.json",
  "tls": true,
  "tlscacert": "/etc/docker/tls/ca.pem",
  "tlscert": "/etc/docker/tls/server-cert.pem",
  "tlskey": "/etc/docker/tls/server-key.pem",
  "tlsverify": true
}
```

### Paso 3: Endurecer el Entorno de Ejecución del Contenedor

```bash
docker run -d \
  --name production-app \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=100m \
  --tmpfs /var/run:rw,noexec,nosuid,size=10m \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true \
  --security-opt seccomp=/etc/docker/seccomp-default.json \
  --security-opt apparmor=docker-default \
  --pids-limit 100 \
  --memory 512m \
  --memory-swap 512m \
  --cpus 1.0 \
  --user 65534:65534 \
  --network custom-bridge \
  --restart on-failure:3 \
  --health-cmd "curl -f http://localhost:8080/health || exit 1" \
  --health-interval 30s \
  --health-timeout 10s \
  --health-retries 3 \
  myapp:latest
```

### Paso 4: Habilitar Docker Content Trust

```bash
export DOCKER_CONTENT_TRUST=1
export DOCKER_CONTENT_TRUST_SERVER=https://notary.example.com

# Sign and push image
docker trust sign myregistry.com/myapp:v1.0.0

# Verify image signature before pull
docker trust inspect --pretty myregistry.com/myapp:v1.0.0
```

### Paso 5: Configurar Auditoría a Nivel de Host

```bash
# Add audit rules for Docker files and directories
cat >> /etc/audit/rules.d/docker.rules << 'EOF'
-w /usr/bin/docker -k docker
-w /var/lib/docker -k docker
-w /etc/docker -k docker
-w /lib/systemd/system/docker.service -k docker
-w /lib/systemd/system/docker.socket -k docker
-w /etc/default/docker -k docker
-w /etc/docker/daemon.json -k docker
-w /usr/bin/containerd -k docker
-w /usr/bin/runc -k docker
EOF

systemctl restart auditd
```

## Comandos de Validación

```bash
# Run Docker Bench Security
docker run --rm --net host --pid host \
  --userns host --cap-add audit_control \
  -e DOCKER_CONTENT_TRUST=$DOCKER_CONTENT_TRUST \
  -v /etc:/etc:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker/docker-bench-security

# Lint Dockerfile
hadolint Dockerfile

# Lint built image
dockle myapp:latest

# Verify no containers running as root
docker ps -q | xargs docker inspect --format '{{.Id}}: User={{.Config.User}}'
```

## Controles Clave de Seguridad

| Control | Implementación | Sección CIS |
|---------|----------------|-------------|
| Usuario no root | Instrucción `USER` en Dockerfile | 4.1 |
| Raíz de solo lectura | Flag `--read-only` | 5.12 |
| Eliminar capacidades | `--cap-drop ALL` | 5.3 |
| Límites de recursos | `--memory`, `--cpus`, `--pids-limit` | 5.10 |
| Sin nuevos privilegios | `--security-opt no-new-privileges` | 5.25 |
| Content trust | `DOCKER_CONTENT_TRUST=1` | 4.5 |
| TLS para daemon | Configuración TLS en `daemon.json` | 2.6 |
| Registro de auditoría | Reglas de `auditd` | 1.1 |

## Referencias

- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [Docker Security Best Practices](https://docs.docker.com/engine/security/)
- [Docker Bench Security Tool](https://github.com/docker/docker-bench-security)
- [Hadolint - Dockerfile Linter](https://github.com/hadolint/hadolint)
