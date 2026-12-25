---
name: analyzing-docker-container-forensics
description: Investiga compromised Docker containers por análisis images, layers,
  volumes, registros, y runtime artifacts a identificar malicious actividad y evidencia.
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- docker
- container-forensics
- container-security
- image-analysis
- runtime-investigation
nist_csf:
- RS.AN-03
- DE.AE-02
- RS.MA-01
mitre_attack:
- T1610
- T1611
- T1613
- T1612
---
# Análisis forense de contenedores Docker

## Cuándo usarlo
- Cuando se investiga un contenedor Docker comprometido o el host del contenedor
- Para analizar imágenes Docker maliciosas descargadas de registros
- Durante la respuesta a incidentes que involucran brechas en aplicaciones containerizadas
- Cuando se examina intentos de escape de contenedores o escalada de privilegios
- Para auditoría de configuraciones de contenedores y identificar malconfiguraciones

## Requisitos previos
- Acceso a la CLI de Docker en la estación de trabajo forense
- Acceso al sistema de archivos del host Docker (imagen forense o residente)
- Conocimiento del sistema de archivos estratificado de Docker (overlay2, aufs)
- dive, docker-explorer, o container-diff para análisis de imágenes
- Conocimiento de la configuración del daemon de Docker y seguridad del socket
- Trivy o Grype para escaneo de vulnerabilidades en imágenes de contenedores

## Flujo de trabajo

### Paso 1: Preservar el estado del contenedor y evidencia

```bash
# List all containers (including stopped)
docker ps -a --no-trunc > /cases/case-2024-001/docker/container_list.txt

# Inspect the compromised container
CONTAINER_ID="abc123def456"
docker inspect $CONTAINER_ID > /cases/case-2024-001/docker/container_inspect.json

# Export container filesystem as tarball (preserves current state)
docker export $CONTAINER_ID > /cases/case-2024-001/docker/container_export.tar

# Create an image from the container's current state
docker commit $CONTAINER_ID forensic-evidence:case-2024-001
docker save forensic-evidence:case-2024-001 > /cases/case-2024-001/docker/container_image.tar

# Capture container logs
docker logs $CONTAINER_ID --timestamps > /cases/case-2024-001/docker/container_logs.txt 2>&1

# Capture running processes (if container is still running)
docker top $CONTAINER_ID > /cases/case-2024-001/docker/container_processes.txt

# Capture network connections
docker exec $CONTAINER_ID netstat -tlnp 2>/dev/null > /cases/case-2024-001/docker/container_network.txt

# Copy specific files from the container
docker cp $CONTAINER_ID:/var/log/ /cases/case-2024-001/docker/container_var_log/
docker cp $CONTAINER_ID:/tmp/ /cases/case-2024-001/docker/container_tmp/
docker cp $CONTAINER_ID:/etc/passwd /cases/case-2024-001/docker/container_passwd

# Hash all exported evidence
sha256sum /cases/case-2024-001/docker/*.tar > /cases/case-2024-001/docker/evidence_hashes.txt
```

### Paso 2: Analizar capas de la imagen del contenedor

```bash
# Install dive for image layer analysis
wget https://github.com/wagoodman/dive/releases/latest/download/dive_linux_amd64.deb
sudo dpkg -i dive_linux_amd64.deb

# Analyze image layers interactively
dive forensic-evidence:case-2024-001

# Non-interactive layer analysis
dive forensic-evidence:case-2024-001 --ci --json /cases/case-2024-001/docker/dive_analysis.json

# Extract and examine individual layers
mkdir -p /cases/case-2024-001/docker/layers/
tar -xf /cases/case-2024-001/docker/container_image.tar -C /cases/case-2024-001/docker/layers/

# List the image manifest and layer order
cat /cases/case-2024-001/docker/layers/manifest.json | python3 -m json.tool

# Examine each layer for changes
for layer in /cases/case-2024-001/docker/layers/*/layer.tar; do
    echo "=== Layer: $(dirname $layer | xargs basename) ==="
    tar -tf "$layer" | head -20
    echo "..."
done

# Use container-diff to compare with original base image
# Install container-diff
curl -LO https://storage.googleapis.com/container-diff/latest/container-diff-linux-amd64
chmod +x container-diff-linux-amd64

# Compare committed image with original
./container-diff-linux-amd64 diff daemon://nginx:latest daemon://forensic-evidence:case-2024-001 \
   --type=file --type=apt --type=history --json \
   > /cases/case-2024-001/docker/container_diff.json
```

### Paso 3: Examinar artefactos del host Docker

```bash
# Docker data directory (default: /var/lib/docker/)
DOCKER_ROOT="/mnt/evidence/var/lib/docker"

# Examine overlay2 filesystem layers
ls -la $DOCKER_ROOT/overlay2/

# Find the container's merged filesystem
CONTAINER_HASH=$(docker inspect $CONTAINER_ID --format '{{.GraphDriver.Data.MergedDir}}' 2>/dev/null)
# Or manually from forensic image:
# Look in /var/lib/docker/containers/<container_id>/config.v2.json

# Analyze container configuration files
cat $DOCKER_ROOT/containers/$CONTAINER_ID/config.v2.json | python3 -m json.tool \
   > /cases/case-2024-001/docker/container_config.json

# Check Docker daemon configuration
cat /mnt/evidence/etc/docker/daemon.json 2>/dev/null > /cases/case-2024-001/docker/daemon_config.json

# Examine Docker events log
cat $DOCKER_ROOT/containers/$CONTAINER_ID/*.log > /cases/case-2024-001/docker/container_json_logs.txt

# Check for volume mounts (potential host filesystem access)
python3 << 'PYEOF'
import json

with open('/cases/case-2024-001/docker/container_inspect.json') as f:
    data = json.load(f)

inspect = data[0] if isinstance(data, list) else data

print("=== CONTAINER SECURITY ANALYSIS ===\n")

# Check mounts
print("Volume Mounts:")
for mount in inspect.get('Mounts', []):
    rw = "READ-WRITE" if mount.get('RW') else "READ-ONLY"
    print(f"  {mount.get('Source', 'N/A')} -> {mount.get('Destination', 'N/A')} ({rw})")
    if mount.get('Source') in ('/', '/etc', '/var', '/root') and mount.get('RW'):
        print(f"    WARNING: Sensitive host path mounted read-write!")

# Check privileged mode
host_config = inspect.get('HostConfig', {})
if host_config.get('Privileged'):
    print("\nWARNING: Container was running in PRIVILEGED mode!")

# Check capabilities
cap_add = host_config.get('CapAdd', [])
if cap_add:
    print(f"\nAdded Capabilities: {cap_add}")
    dangerous_caps = ['SYS_ADMIN', 'SYS_PTRACE', 'NET_ADMIN', 'SYS_MODULE']
    for cap in cap_add:
        if cap in dangerous_caps:
            print(f"  WARNING: Dangerous capability: {cap}")

# Check PID namespace
if host_config.get('PidMode') == 'host':
    print("\nWARNING: Container shares host PID namespace!")

# Check network mode
if host_config.get('NetworkMode') == 'host':
    print("\nWARNING: Container shares host network namespace!")

# Check user
user = inspect.get('Config', {}).get('User', 'root (default)')
print(f"\nRunning as user: {user}")

# Check environment variables for secrets
env_vars = inspect.get('Config', {}).get('Env', [])
print(f"\nEnvironment Variables: {len(env_vars)}")
for env in env_vars:
    key = env.split('=')[0]
    if any(s in key.upper() for s in ['PASSWORD', 'SECRET', 'KEY', 'TOKEN', 'CREDENTIAL']):
        print(f"  SENSITIVE: {key}=***REDACTED***")
PYEOF
```

### Paso 4: Analizar cambios en el sistema de archivos del contenedor

```bash
# Compare container filesystem to original image
docker diff $CONTAINER_ID > /cases/case-2024-001/docker/filesystem_changes.txt

# A = Added, C = Changed, D = Deleted
# Analyze changes
python3 << 'PYEOF'
added = []
changed = []
deleted = []

with open('/cases/case-2024-001/docker/filesystem_changes.txt') as f:
    for line in f:
        line = line.strip()
        if line.startswith('A '):
            added.append(line[2:])
        elif line.startswith('C '):
            changed.append(line[2:])
        elif line.startswith('D '):
            deleted.append(line[2:])

print(f"Files Added: {len(added)}")
print(f"Files Changed: {len(changed)}")
print(f"Files Deleted: {len(deleted)}")

# Flag suspicious additions
suspicious = [f for f in added if any(s in f for s in
    ['/tmp/', '/dev/shm/', '/root/', '.sh', '.py', '.elf', 'reverse', 'shell', 'backdoor'])]
if suspicious:
    print(f"\nSuspicious Added Files:")
    for f in suspicious:
        print(f"  {f}")

# Flag suspicious changes
sus_changed = [f for f in changed if any(s in f for s in
    ['/etc/passwd', '/etc/shadow', '/etc/crontab', '/etc/ssh', '.bashrc'])]
if sus_changed:
    print(f"\nSuspicious Changed Files:")
    for f in sus_changed:
        print(f"  {f}")
PYEOF

# Extract and examine the container export
mkdir -p /cases/case-2024-001/docker/container_fs/
tar -xf /cases/case-2024-001/docker/container_export.tar -C /cases/case-2024-001/docker/container_fs/

# Scan for webshells and malicious files
find /cases/case-2024-001/docker/container_fs/tmp/ -type f -exec file {} \;
find /cases/case-2024-001/docker/container_fs/ -name "*.php" -newer /cases/case-2024-001/docker/container_fs/etc/hostname
```

### Paso 5: Escanear para vulnerabilidades y generar informe

```bash
# Scan the image for known vulnerabilities
trivy image forensic-evidence:case-2024-001 \
   --format json \
   --output /cases/case-2024-001/docker/vulnerability_scan.json

# Scan the exported filesystem
trivy fs /cases/case-2024-001/docker/container_fs/ \
   --format table \
   --output /cases/case-2024-001/docker/fs_vulnerabilities.txt

# Check for secrets in the image
trivy image forensic-evidence:case-2024-001 \
   --scanners secret \
   --format json \
   --output /cases/case-2024-001/docker/secrets_scan.json
```

## Conceptos clave

| Concepto | Descripción |
|---------|-------------|
| Capas de imagen | Sistemas de archivos solo lectura apilados que forman la imagen del contenedor |
| overlay2 | Motor de almacenamiento predeterminado de Docker mediante un sistema de archivos union para capas |
| Diferencia de contenedores | Comparación de cambios en el sistema de archivos durante la ejecución contra la imagen original |
| Modo privilegiado | Contenedor con capacidades completas del host (bypassa la mayoría de aislamientos) |
| Socket de Docker | Socket Unix (/var/run/docker.sock) que controla al daemon de Docker |
| Escape de contenedores | Técnica para romper el aislamiento del contenedor hacia el host |
| Montajes de volúmenes | Rutas del sistema de archivos del host accesibles dentro del contenedor |
| Historial de imagen | Registro de instrucciones del Dockerfile usadas para construir cada capa |

## Herramientas & sistemas

| Herramienta | Propósito |
|------|---------|
| docker inspect | Información detallada sobre la configuración y estado del contenedor |
| docker diff | Muestra los cambios en el sistema de archivos realizados en un contenedor en ejecución o detenido |
| dive | Herramienta interactiva para análisis de capas de imágenes Docker |
| container-diff | Herramienta de Google para comparar el contenido de imágenes de contenedores |
| Trivy | Escáner de vulnerabilidades para imágenes y sistemas de archivos de contenedores |
| docker-explorer | Herramienta forense para análisis sin conexión de artefactos Docker |
| Sysdig | Supervisión de seguridad en tiempo real y forense informática de contenedores |
| Falco | Detección de amenazas en tiempo de ejecución para contenedores y Kubernetes |

## Escenarios comunes

**Escenario 1: Compromiso de un contenedor con aplicación web**
Exportar el sistema de archivos del contenedor, identificar shells web en la raíz web, analizar registros de acceso para intentos de explotación, verificar archivos agregados y configuraciones modificadas, examinar conexiones de red para comunicación C2, revisar capacidades del contenedor para rutas de escalada.

**Escenario 2: Ataque de cadena de suministro mediante imagen maliciosa**
Analizar capas de la imagen con dive para identificar qué capa agregó contenido malicioso, comparar con la imagen base oficial mediante container-diff, verificar el historial de la imagen para comandos sospechosos ejecutados, escanear por backdoors y mineros criptográficos incorporados, rastrear los registros de pull de la imagen desde el registro.

**Escenario 3: Investigación de escape de contenedores**
Verificar si el contenedor se ejecutó en modo privilegiado o con capacidades peligrosas, examinar puntos de montaje del sistema de archivos del host para acceso no autorizado, revisar el montaje del socket de Docker que permite abuso de Docker-in-Docker, analizar registros del sistema del host para indicadores de escape de contenedores, verificar artefactos de exploits del kernel.

**Escenario 4: Cryptojacking en entorno de contenedor**
Identificar contenedores con alto uso de CPU, exportar y analizar la imagen del contenedor para binarios de minería, verificar imágenes no autorizadas en el registro, revisar eventos de creación del contenedor para despliegues fraudulentos, examinar conexiones de red para comunicaciones con pools de minería.

## Formato de salida

```
Docker Container Forensics Summary:
  Container: abc123def456 (nginx-app)
  Image: company/web-app:v2.1
  Status: Running (started 2024-01-10 09:00 UTC)
  Host: docker-host-01.corp.local

  Security Configuration:
    Privileged: No
    Capabilities Added: NET_ADMIN (WARNING)
    Volume Mounts: /var/log -> /host-logs (RW)
    Network Mode: bridge
    User: root (WARNING)

  Filesystem Changes:
    Added: 23 files (5 suspicious)
    Changed: 12 files (2 suspicious)
    Deleted: 0 files

  Suspicious Findings:
    /tmp/reverse.sh - Reverse shell script (Added)
    /var/www/html/.hidden/shell.php - PHP webshell (Added)
    /etc/crontab - Modified (persistence cron entry added)
    /root/.ssh/authorized_keys - Modified (unauthorized key added)

  Vulnerability Scan:
    Critical: 3 (CVE-2024-xxxx in base image)
    High: 12
    Medium: 34

  Evidence: /cases/case-2024-001/docker/
```