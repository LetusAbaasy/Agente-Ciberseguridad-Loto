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
# Implementaci?n de pol?ticas de red de contenedores con Calico

## Descripci?n general

Calico proporciona Kubernetes-native y extended red pol?tica aplicaci?n mediante its CNI plugin. Esta habilidad cubre creating y auditing Calico NetworkPolicy y GlobalNetworkPolicy resources un implementar pod-to-pod tr?fico control, espacio de nombres isolation, egress restrictions, y DNS-based reglas de pol?tica usando calicoctl y el Kubernetes API.


## Cu?ndo usarlo

- Al implementar o configurar implementing container pol?ticas de red con calico capabilities en su entorno
- Al establecer controles de seguridad alineados con los requisitos de cumplimiento
- Al crear o mejorar la arquitectura de seguridad para este dominio
- Al realizar evaluaciones de seguridad que requieren esta implementaci?n

## Requisitos previos

- Kubernetes cl?ster con Calico CNI installed
- Python 3.9+ con `kubernetes` client library
- calicoctl CLI tool installed y configured
- kubectl access con RBAC permissions para red pol?tica administraci?n

## Pasos

### Paso 1: Audit existente red pol?ticas
usar calicoctl y kubectl un inventory actual pol?ticas de red y identificar unprotected espacios de nombres.

### Paso 2: implementar Default-Deny pol?ticas
Crear predeterminado-deny ingress y egress pol?ticas por espacio de nombres as un zero-trust baseline.

### Paso 3: Crear Workload-Specific Permitir reglas
Definir granular albajo reglas para legitimate pod-to-pod y pod-to-servicio communication.

### Paso 4: Validate pol?tica Enforcement
Probar connectivity between pods un verify pol?ticas son correctly enforced.

## Resultado esperado

JSON audit informe listing todos pol?ticas de red, unprotected espacios de nombres, pol?tica regla counts, y connectivity test resultadoados.
