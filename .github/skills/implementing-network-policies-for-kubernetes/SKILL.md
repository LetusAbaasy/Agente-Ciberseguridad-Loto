---
name: implementacion-de-politicas-de-red-para-kubernetes
description: >-
  Redacta YAML de NetworkPolicy estándar y portátil de Kubernetes (denegar todo por defecto,
  egreso DNS, reglas por selector de espacio de nombres y pod) que funciona en cualquier CNI
  conforme como Calico o Cilium. Usar cuando la segmentación deba mantenerse portátil entre CNI,
  al introducir una postura de denegación predeterminada o al restringir el tráfico este-oeste
  entre pods y espacios de nombres sin depender de un CRD de proveedor. Palabras clave:
  NetworkPolicy, denegación predeterminada, podSelector, namespaceSelector, ingress, egress,
  portátil entre CNI. No usar para recursos específicos de Calico: use
  implementing-kubernetes-network-policy-with-calico.
domain: cybersecurity
subdomain: container-security
tags:
- contenedores
- kubernetes
- seguridad
- politicas-de-red
- microsegmentacion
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
# Implementación de políticas de red para Kubernetes

## Descripción general

Las políticas de red (`NetworkPolicies`) de Kubernetes proporcionan segmentación de red a nivel de pod definiendo reglas de entrada (`ingress`) y salida (`egress`) que controlan el flujo de tráfico entre pods, espacios de nombres y puntos finales externos. Combinadas con complementos CNI como Calico o Cilium, las políticas de red aplican microsegmentación de confianza cero para prevenir el movimiento lateral dentro del clúster.

## Cuándo usarlo

- Al implementar o configurar capacidades de políticas de red para Kubernetes en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Clúster de Kubernetes con un CNI compatible con `NetworkPolicy` (Calico, Cilium, Antrea)
- `kubectl` configurado con acceso de administrador
- Comprensión de etiquetas y selectores de pods

## Flujo de trabajo

### Paso 1: Denegar todo el tráfico de forma predeterminada

```yaml
# default-deny-all.yaml - Apply to every namespace
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}  # Applies to all pods
  policyTypes:
    - Ingress
    - Egress
```

### Paso 2: Permitir salida DNS (necesario para el descubrimiento de servicios)

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
```

### Paso 3: Políticas específicas por aplicación

```yaml
# Allow frontend to reach backend only
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-allow-frontend
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
      ports:
        - protocol: TCP
          port: 8080
---
# Allow backend to reach database only
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: database-allow-backend
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: database
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: backend
      ports:
        - protocol: TCP
          port: 5432
```

### Paso 4: Políticas entre espacios de nombres

```yaml
# Allow monitoring namespace to scrape metrics
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-monitoring-scrape
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              purpose: monitoring
      ports:
        - protocol: TCP
          port: 9090  # Prometheus metrics port
```

### Paso 5: Restricciones de salida (Egress)

```yaml
# Restrict egress to specific external services
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: restrict-egress
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
    - Egress
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: database
      ports:
        - protocol: TCP
          port: 5432
    - to:  # Allow external API
        - ipBlock:
            cidr: 203.0.113.0/24
      ports:
        - protocol: TCP
          port: 443
    - to:  # DNS
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
```

### Paso 6: Bloquear el acceso a metadatos en la nube

```yaml
# Prevent SSRF to cloud metadata service
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: block-metadata
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32  # AWS/GCP metadata
              - 100.100.100.200/32  # Azure metadata
```

## Comandos de validación

```bash
# Verify policies are applied
kubectl get networkpolicies -n production

# Test connectivity (should be blocked)
kubectl run test-pod --image=busybox --restart=Never -n production -- wget -qO- --timeout=2 http://database-service:5432
# Expected: timeout (blocked by policy)

# Test allowed traffic
kubectl run frontend-test --image=busybox --labels=app=frontend --restart=Never -n production -- wget -qO- --timeout=2 http://backend-service:8080
# Expected: connection succeeds
```

## Referencias

- [Kubernetes Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Calico Network Policies](https://docs.tigera.io/calico/latest/network-policy/)
- [Cilium Network Policies](https://docs.cilium.io/en/stable/security/policy/)
- [Network Policy Editor](https://editor.networkpolicy.io/)
