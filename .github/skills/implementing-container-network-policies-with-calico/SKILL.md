---
name: implementing-container-network-policies-with-calico
description: >-
  Uses Calico's own policy CRDs beyond the upstream Kubernetes API - GlobalNetworkPolicy,
  HostEndpoint, NetworkSet, policy tiers, and DNS-based egress rules - applied and audited
  with calicoctl. Use when a policy must span namespaces or protect the host itself, when
  egress has to be expressed by domain name, or when ordering policies into tiers. Keywords:
  calicoctl, GlobalNetworkPolicy, HostEndpoint, NetworkSet, tier, DNS egress, order. Do not
  use for portable upstream NetworkPolicy - use implementing-network-policies-for-kubernetes;
  for installing Calico and writing standard policy with it use
  implementing-kubernetes-network-policy-with-calico.
domain: cybersecurity
subdomain: container-security
tags:
- container-security
- kubernetes
- calico
- network-policy
- microsegmentation
- cni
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
# Implementación de políticas de red de contenedores con Calico

## Descripción general

Calico proporciona Kubernetes-native y extended red política aplicación mediante its CNI plugin. Esta habilidad cubre creating y auditing Calico NetworkPolicy y GlobalNetworkPolicy resources un implementar pod-to-pod tráfico control, espacio de nombres isolation, egress restrictions, y DNS-based reglas de política usando calicoctl y el Kubernetes API.


## Cuándo usarlo

- Al implementar o configurar implementing container políticas de red con calico capabilities en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementación

## Requisitos previos

- Kubernetes cl?ster con Calico CNI installed
- Python 3.9+ con `kubernetes` client library
- calicoctl CLI tool installed y configured
- kubectl access con RBAC permissions para red política administración

## Pasos

### Paso 1: Audit existente red políticas
usar calicoctl y kubectl un inventory actual políticas de red y identificar unprotected espacios de nombres.

### Paso 2: implementar Default-Deny políticas
Crear predeterminado-deny ingress y egress políticas por espacio de nombres as un zero-trust baseline.

### Paso 3: Crear Workload-Specific Permitir reglas
Definir granular albajo reglas para legitimate pod-to-pod y pod-to-servicio communication.

### Paso 4: Validate política Enforcement
Probar connectivity between pods un verify políticas son correctly enforced.

## Resultado esperado

JSON audit informe listing todos políticas de red, unprotected espacios de nombres, política regla counts, y connectivity test resultadoados.
