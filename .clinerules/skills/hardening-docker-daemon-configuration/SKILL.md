---
name: hardening-docker-daemon-configuration
description: 'Endurece el daemon de Docker (dockerd) mediante /etc/docker/daemon.json con reasignación de espacios de nombres de usuario, autenticación de cliente TLS, perfiles seccomp y controles del Benchmark CIS de Docker como icc, no-new-privileges y live-restore. Usar al asegurar el daemon de un host Docker para prevenir escalamiento de privilegios, escape de contenedor o movimiento lateral, o al auditar la configuración del daemon frente a requisitos CIS. Palabras clave: dockerd, daemon.json, userns-remap, no-new-privileges, icc, live-restore, socket TLS. No usar para endurecer imágenes y flags de ejecución por contenedor; usar hardening-docker-containers-for-production.'
domain: cybersecurity
subdomain: container-security
tags:
- docker
- daemon-hardening
- container-security
- cis-benchmark
- rootless
- userns-remap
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
- T1553
---

# Endurecimiento de la Configuración del Daemon de Docker

## Descripción General

El daemon de Docker (`dockerd`) se ejecuta con privilegios de root y controla todas las operaciones de contenedores. Endurecer su configuración a través de `/etc/docker/daemon.json`, certificados TLS, reasignación de espacios de nombres de usuario y restricciones de red es esencial para prevenir ataques de escalamiento de privilegios, movimiento lateral y escape de contenedores.


## Cuándo Usar

- Al desplegar o configurar capacidades de endurecimiento del daemon de Docker en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos Previos

- Docker Engine 24.0+ instalado
- Acceso root o sudo al host Docker
- OpenSSL para la generación de certificados TLS
- Comprensión de *namespaces* y *cgroups* de Linux

## Configuración Base Endurecida `daemon.json`

```json
{
  "icc": false,
  "userns-remap": "default",
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "5"
  },
  "storage-driver": "overlay2",
  "live-restore": true,
  "userland-proxy": false,
  "default-ulimits": {
    "nofile": {
      "Name": "nofile",
      "Hard": 65536,
      "Soft": 32768
    },
    "nproc": {
      "Name": "nproc",
      "Hard": 4096,
      "Soft": 2048
    }
  },
  "seccomp-profile": "/etc/docker/seccomp/default.json",
  "default-address-pools": [
    {
      "base": "172.17.0.0/16",
      "size": 24
    }
  ],
  "iptables": true,
  "ip-forward": true,
  "ip-masq": true,
  "experimental": false,
  "metrics-addr": "127.0.0.1:9323",
  "max-concurrent-downloads": 3,
  "max-concurrent-uploads": 5,
  "default-runtime": "runc",
  "runtimes": {
    "runsc": {
      "path": "/usr/local/bin/runsc",
      "runtimeArgs": ["--platform=ptrace"]
    }
  }
}
```

## Explicación de Cada Configuración

### Deshabilitar Comunicación entre Contenedores (ICC)

```json
{
  "icc": false
}
```

Impide que los contenedores en la red *bridge* predeterminada se comuniquen entre sí. Cada contenedor debe usar `--link` explícito o redes definidas por el usuario con puertos publicados.

### Habilitar Reasignación de Espacios de Nombres de Usuario

```json
{
  "userns-remap": "default"
}
```

Asigna el usuario root del contenedor (UID 0) a un UID alto sin privilegios en el host. Esto evita que un escape de contenedor otorgue privilegios de root en el host.

```bash
# Verify userns-remap is active
cat /etc/subuid
# Output: dockremap:100000:65536

cat /etc/subgid
# Output: dockremap:100000:65536

# Verify container UID mapping
docker run --rm alpine id
# uid=0(root) gid=0(root) -- but host UID is 100000+
```

### Deshabilitar Nueva Escalada de Privilegios

```json
{
  "no-new-privileges": true
}
```

Impide que los procesos de contenedores obtengan privilegios adicionales mediante binarios `setuid`/`setgid` o escalada de capacidades (*capabilities*).

### Habilitar Live Restore

```json
{
  "live-restore": true
}
```

Mantiene los contenedores en ejecución durante el tiempo de inactividad del daemon, permitiendo actualizaciones del daemon sin reiniciar los contenedores.

### Deshabilitar Userland Proxy

```json
{
  "userland-proxy": false
}
```

Utiliza reglas de `iptables` en lugar de `docker-proxy` para el reenvío de puertos, reduciendo la superficie de ataque y mejorando el rendimiento.

## Configuración TLS para API Remota de Docker

### Generar Certificados CA y de Servidor

```bash
# Create CA
openssl genrsa -aes256 -out ca-key.pem 4096
openssl req -new -x509 -days 365 -key ca-key.pem -sha256 -out ca.pem \
  -subj "/CN=Docker CA"

# Create server key and CSR
openssl genrsa -out server-key.pem 4096
openssl req -subj "/CN=docker-host" -sha256 -new -key server-key.pem -out server.csr

# Create extfile with SANs
echo "subjectAltName = DNS:docker-host,IP:10.0.0.5,IP:127.0.0.1" > extfile.cnf
echo "extendedKeyUsage = serverAuth" >> extfile.cnf

# Sign server certificate
openssl x509 -req -days 365 -sha256 -in server.csr -CA ca.pem -CAkey ca-key.pem \
  -CAcreateserial -out server-cert.pem -extfile extfile.cnf

# Create client key and certificate
openssl genrsa -out key.pem 4096
openssl req -subj "/CN=client" -new -key key.pem -out client.csr
echo "extendedKeyUsage = clientAuth" > extfile-client.cnf
openssl x509 -req -days 365 -sha256 -in client.csr -CA ca.pem -CAkey ca-key.pem \
  -CAcreateserial -out cert.pem -extfile extfile-client.cnf

# Set permissions
chmod 0400 ca-key.pem key.pem server-key.pem
chmod 0444 ca.pem server-cert.pem cert.pem

# Move to Docker TLS directory
sudo mkdir -p /etc/docker/tls
sudo cp ca.pem server-cert.pem server-key.pem /etc/docker/tls/
```

### Configurar `daemon.json` para TLS

```json
{
  "tls": true,
  "tlsverify": true,
  "tlscacert": "/etc/docker/tls/ca.pem",
  "tlscert": "/etc/docker/tls/server-cert.pem",
  "tlskey": "/etc/docker/tls/server-key.pem",
  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"]
}
```

### Conexión de Cliente

```bash
docker --tlsverify \
  --tlscacert=ca.pem \
  --tlscert=cert.pem \
  --tlskey=key.pem \
  -H=tcp://docker-host:2376 version
```

## Protección del Socket de Docker

```bash
# Restrict socket ownership
sudo chown root:docker /var/run/docker.sock
sudo chmod 660 /var/run/docker.sock

# Audit Docker socket access
sudo auditctl -w /var/run/docker.sock -k docker-socket

# Never mount Docker socket into containers
# BAD: docker run -v /var/run/docker.sock:/var/run/docker.sock ...
```

## Docker Sin Root (Rootless)

```bash
# Install rootless Docker
curl -fsSL https://get.docker.com/rootless | sh

# Configure environment
export PATH=$HOME/bin:$PATH
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock

# Start rootless daemon
systemctl --user start docker
systemctl --user enable docker

# Verify rootless mode
docker info | grep -i rootless
# Rootless: true
```

## Content Trust (Firma de Imágenes)

```bash
# Enable Docker Content Trust
export DOCKER_CONTENT_TRUST=1

# Pull only signed images
docker pull library/alpine:3.18
# Will fail if image is not signed

# Sign and push image
docker trust sign myregistry/myapp:1.0
```

## Perfil Seccomp

```bash
# View default seccomp profile
docker info --format '{{.SecurityOptions}}'

# Use custom seccomp profile
docker run --security-opt seccomp=/etc/docker/seccomp/custom.json alpine

# Verify seccomp is enabled
docker inspect --format='{{.HostConfig.SecurityOpt}}' container_name
```

## Perfil AppArmor

```bash
# Check AppArmor status
sudo aa-status

# Use custom AppArmor profile
docker run --security-opt apparmor=docker-custom alpine

# Load custom profile
sudo apparmor_parser -r /etc/apparmor.d/docker-custom
```

## Comandos de Verificación

```bash
# Check daemon configuration
docker info

# Verify userns-remap
docker info --format '{{.SecurityOptions}}'

# Check ICC setting
docker network inspect bridge --format '{{.Options}}'

# Audit with Docker Bench
docker run --rm --net host --pid host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /etc:/etc:ro \
  docker/docker-bench-security
```

## Mejores Prácticas

1. **Nunca exponer el daemon de Docker sin TLS** - Usar siempre `--tlsverify` para acceso remoto
2. **Habilitar la reasignación de espacios de nombres de usuario** - Mapear root del contenedor a un UID sin privilegios del host
3. **Deshabilitar ICC** - Evitar la comunicación entre contenedores en la red *bridge* predeterminada
4. **Usar modo rootless** - Ejecutar el daemon de Docker como usuario no root cuando sea posible
5. **Habilitar Content Trust** - Descargar únicamente imágenes firmadas
6. **Configurar rotación de logs** - Evitar que los archivos de registro llenen el disco
7. **Usar perfiles seccomp** - Restringir las llamadas al sistema disponibles para los contenedores
8. **Auditar el socket de Docker** - Monitorear el acceso a `/var/run/docker.sock`
9. **Ejecutar Docker Bench regularmente** - Automatizar comprobaciones del benchmark CIS
10. **Mantener Docker actualizado** - Aplicar parches de seguridad con prontitud
