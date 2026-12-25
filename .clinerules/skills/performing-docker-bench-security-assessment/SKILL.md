---
name: performing-docker-bench-security-assessment
description: >-
  Ejecuta Docker Bench for Security, el script de auditoría de código abierto del CIS Docker Benchmark, en la
  configuración del host, la configuración del daemon, las imágenes y la configuración del tiempo de ejecución;
  después interpreta los resultados pass/fail/warn y corrige los fallos comunes. Úsalo al auditar hosts Docker para
  el cumplimiento del CIS, programar evaluaciones recurrentes de contenedores o validar los controles de
  endurecimiento del tiempo de ejecución después de un cambio. Palabras clave: docker-bench-security, CIS Docker
  Benchmark, script de auditoría, pass fail warn, configuración del host, corrección. No lo uses para aplicar el
  endurecimiento del daemon; usa hardening-docker-daemon-configuration.
domain: cybersecurity
subdomain: container-security
tags:
- containers
- docker
- security
- CIS-benchmark
- assessment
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
# Realizar una evaluación de seguridad con Docker Bench

## Descripción general

Docker Bench for Security es un script de código abierto que comprueba docenas de prácticas recomendadas comunes para desplegar contenedores Docker en producción. Basado en el CIS Docker Benchmark, audita la configuración del host, la configuración del daemon de Docker, las imágenes de contenedor, las configuraciones del tiempo de ejecución y las operaciones de seguridad para generar un informe de cumplimiento con resultados pass/fail/warn.


## Cuándo usarlo

- Al realizar evaluaciones de seguridad que incluyan una evaluación de seguridad con Docker Bench
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar actividades programadas de pruebas o auditorías de seguridad
- Al validar controles de seguridad mediante pruebas prácticas

## Prerrequisitos

- Docker Engine instalado y en ejecución
- Acceso de root o sudo en el host Docker
- Script o imagen de contenedor de Docker Bench Security

## Flujo de trabajo

### Paso 1: Ejecutar Docker Bench Security

```bash
# Run as a container (recommended)
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -e DOCKER_CONTENT_TRUST=$DOCKER_CONTENT_TRUST \
  -v /etc:/etc:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --label docker_bench_security \
  docker/docker-bench-security

# Run with JSON output
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -v /etc:/etc:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker/docker-bench-security -l /dev/stdout 2>/dev/null | tee docker-bench-results.json

# Run specific sections only
docker run --rm --net host --pid host --userns host \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker/docker-bench-security -c container_images,container_runtime
```

### Paso 2: Interpretar los resultados

```
[INFO] 1 - Host Configuration
[PASS] 1.1.1 - Ensure a separate partition for containers has been created
[WARN] 1.1.2 - Ensure only trusted users are allowed to control Docker daemon
[PASS] 1.1.3 - Ensure auditing is configured for the Docker daemon

[INFO] 2 - Docker daemon configuration
[FAIL] 2.1 - Run the Docker daemon as a non-root user
[PASS] 2.2 - Ensure network traffic is restricted between containers on the default bridge
```

### Paso 3: Corregir los fallos comunes

```bash
# Fix 2.2: Restrict inter-container communication
echo '{"icc": false}' | sudo tee /etc/docker/daemon.json

# Fix 2.17: Restrict containers from acquiring new privileges
echo '{"no-new-privileges": true}' | sudo tee -a /etc/docker/daemon.json

# Fix 5.3: Restrict Linux kernel capabilities
# Use --cap-drop ALL in docker run commands

# Fix 5.12: Mount container's root filesystem as read only
# Use --read-only flag in docker run commands

# Restart Docker daemon after configuration changes
sudo systemctl restart docker
```

### Paso 4: Automatizar las evaluaciones programadas

```yaml
# docker-compose for scheduled assessment
services:
  bench-security:
    image: docker/docker-bench-security
    network_mode: host
    pid: host
    userns_mode: host
    cap_add:
      - audit_control
    volumes:
      - /etc:/etc:ro
      - /var/lib:/var/lib:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./results:/results
    command: -l /results/bench-$(date +%Y%m%d).log
    deploy:
      restart_policy:
        condition: none
```

## Comandos de validación

```bash
# Verify remediation
docker run --rm docker/docker-bench-security 2>&1 | grep -E "(PASS|FAIL|WARN)" | sort | uniq -c

# Count results by type
docker run --rm docker/docker-bench-security 2>&1 | grep -c "PASS"
docker run --rm docker/docker-bench-security 2>&1 | grep -c "FAIL"
docker run --rm docker/docker-bench-security 2>&1 | grep -c "WARN"
```

## Referencias

- [Docker Bench Security](https://github.com/docker/docker-bench-security)
- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [Prácticas recomendadas de seguridad de Docker](https://docs.docker.com/engine/security/)