---
name: realizacion-evaluacion-seguridad-etcd-kubernetes
description: >-
  Evalúa la postura de seguridad del clúster de etcd que respalda a Kubernetes:
  cifrado en reposo, transporte TLS entre pares y clientes, control de acceso, cifrado
  de copias de seguridad y aislamiento de red. Úsalo al auditar o endurecer un plano
  de control, revisar si los Secrets están cifrados en reposo o proteger las copias de
  seguridad de etcd, ya que etcd almacena Secrets, políticas RBAC y ConfigMaps en texto
  plano de forma predeterminada. Palabras clave: etcd, EncryptionConfiguration, cifrado
  en reposo, TLS entre pares, snapshot, copia de seguridad, plano de control. No usar
  para comprobaciones CIS amplias a nivel de todo el clúster; usa
  performing-kubernetes-cis-benchmark-with-kube-bench.
domain: cybersecurity
subdomain: container-security
tags:
- kubernetes
- etcd
- cifrado
- tls
- evaluacion-de-seguridad
- copia-de-seguridad
- secretos
- plano-de-control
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
- T1573
---

# Realización de Evaluación de Seguridad de etcd en Kubernetes

## Descripción General

`etcd` es el almacén distribuido de clave-valor que sirve como base de respaldo de Kubernetes para todos los datos del clúster, incluyendo Secrets, políticas RBAC, ConfigMaps y configuraciones de cargas de trabajo. Sin un endurecimiento adecuado, etcd expone todos los secretos del clúster en texto plano, convirtiéndose en el objetivo de mayor valor para los atacantes que obtienen acceso al plano de control. Una evaluación de seguridad integral cubre el cifrado en reposo, TLS para el transporte, el control de acceso, la seguridad de las copias de seguridad y el aislamiento de red.

## Cuándo Usar

- Al realizar evaluaciones de seguridad que impliquen la evaluación de seguridad de etcd en Kubernetes
- Al seguir procedimientos de respuesta a incidentes para eventos de seguridad relacionados
- Al realizar pruebas de seguridad o actividades de auditoría programadas
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos Previos

- Acceso a los nodos del plano de control de Kubernetes
- Acceso SSH a los nodos del clúster de etcd (o `etcdctl` configurado)
- Documento de referencia CIS Kubernetes Benchmark
- Comprensión de la gestión de certificados TLS y `EncryptionConfiguration`

## Áreas de Evaluación

### 1. Cifrado en Reposo

Verificar que Kubernetes cifre los datos de Secrets almacenados en etcd:

```bash
# Check if EncryptionConfiguration is configured on API server
ps aux | grep kube-apiserver | grep encryption-provider-config

# View the encryption configuration
cat /etc/kubernetes/enc/encryption-config.yaml
```

Configuración segura esperada:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: <base64-encoded-32-byte-key>
      - identity: {}  # Fallback for reading unencrypted data
```

Verificar que los secretos estén realmente cifrados en etcd:

```bash
# Read a secret directly from etcd
ETCDCTL_API=3 etcdctl \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/my-secret | hexdump -C | head -20

# If encrypted, output starts with "k8s:enc:aescbc:v1:key1"
# If NOT encrypted, you'll see plaintext key-value pairs
```

### 2. Seguridad del Transporte TLS

```bash
# Verify etcd uses TLS for client connections
ETCDCTL_API=3 etcdctl endpoint health \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key

# Check peer TLS configuration
ps aux | grep etcd | tr ' ' '\n' | grep -E "peer-cert|peer-key|peer-trusted-ca"

# Verify certificate expiration
openssl x509 -in /etc/kubernetes/pki/etcd/server.crt -noout -enddate
openssl x509 -in /etc/kubernetes/pki/etcd/peer.crt -noout -enddate
```

Indicadores esperados:

| Indicador | Valor Requerido | Propósito |
|-----------|-----------------|-----------|
| `--cert-file` | Ruta al certificado del servidor | TLS cliente a servidor |
| `--key-file` | Ruta a la clave del servidor | TLS cliente a servidor |
| `--trusted-ca-file` | Ruta al certificado CA | Validación de certificado de cliente |
| `--peer-cert-file` | Ruta al certificado de par | TLS entre pares |
| `--peer-key-file` | Ruta a la clave de par | TLS entre pares |
| `--peer-trusted-ca-file` | Ruta al certificado CA de pares | Validación de certificado entre pares |
| `--client-cert-auth` | true | Requerir certificados de cliente |
| `--peer-client-cert-auth` | true | Requerir certificados de pares |

### 3. Control de Acceso

```bash
# Verify etcd is not exposed on all interfaces
ps aux | grep etcd | tr ' ' '\n' | grep listen-client-urls
# Should be: https://127.0.0.1:2379 (not 0.0.0.0)

# Check who can access etcd certificates
ls -la /etc/kubernetes/pki/etcd/
# Should be readable only by root/etcd user

# Verify API server is the only etcd client
ss -tlnp | grep 2379
# Only kube-apiserver should have connections
```

### 4. Seguridad de Copias de Seguridad

```bash
# Create an encrypted etcd backup
ETCDCTL_API=3 etcdctl snapshot save /backup/etcd-snapshot.db \
  --endpoints=https://127.0.0.1:2379 \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key

# Encrypt the backup file
gpg --symmetric --cipher-algo AES256 /backup/etcd-snapshot.db

# Verify backup integrity
ETCDCTL_API=3 etcdctl snapshot status /backup/etcd-snapshot.db --write-out=table
```

### 5. Aislamiento de Red

```bash
# Verify etcd ports are firewalled
iptables -L -n | grep -E "2379|2380"

# Check if etcd is accessible from worker nodes (should NOT be)
# Run from a worker node:
curl -k https://<control-plane-ip>:2379/health
# Should be rejected/timeout
```

## Comprobaciones de CIS Benchmark

| Control CIS | Comprobación | Resultado Esperado |
|-------------|--------------|--------------------|
| 2.1 | `etcd cert-file` establecido | Certificado TLS configurado |
| 2.2 | `etcd client-cert-auth` | Autenticación por certificado de cliente habilitada |
| 2.3 | `etcd auto-tls` deshabilitado | `auto-tls=false` |
| 2.4 | `etcd peer cert-file` establecido | TLS entre pares configurado |
| 2.5 | `etcd peer client-cert-auth` | Autenticación entre pares habilitada |
| 2.6 | `etcd peer auto-tls` deshabilitado | `peer-auto-tls=false` |
| 2.7 | CA única de etcd | CA separada para etcd (no compartida con el clúster) |

## Procedimiento de Rotación de Claves

```bash
# 1. Generate new encryption key
NEW_KEY=$(head -c 32 /dev/urandom | base64)

# 2. Update EncryptionConfiguration with new key first
cat > /etc/kubernetes/enc/encryption-config.yaml <<EOF
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key2
              secret: ${NEW_KEY}
            - name: key1
              secret: <old-key>
      - identity: {}
EOF

# 3. Restart API server to pick up new config
# 4. Re-encrypt all secrets with new key
kubectl get secrets --all-namespaces -o json | \
  kubectl replace -f -

# 5. Remove old key from EncryptionConfiguration
# 6. Restart API server again
```

## Referencias

- [Kubernetes etcd Encryption Documentation](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [CIS Kubernetes Benchmark - etcd Controls](https://www.cisecurity.org/benchmark/kubernetes)
- [Securing etcd - K8s Security Guide](https://k8s-security.geek-kb.com/docs/best_practices/cluster_setup_and_hardening/control_plane_security/etcd_security_mitigation/)
- [Infosec: Encryption and etcd](https://www.infosecinstitute.com/resources/cryptography/encryption-and-etcd-the-key-to-securing-kubernetes/)
