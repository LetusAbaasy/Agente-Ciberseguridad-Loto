---
name: implementacion-de-zero-trust-con-beyondcorp
description: Configura Identity-Aware Proxy (IAP) de Google BeyondCorp Enterprise como punto de aplicación de acceso para aplicaciones web, definiendo niveles de acceso en Access Context Manager a partir de la confianza del dispositivo y atributos de red, y auditando las políticas resultantes para cumplimiento. Úsese al eliminar la confianza basada en perímetro o VPN para recursos de GCP o aplicaciones internas, o al configurar controles de acceso basados en identidad y postura del dispositivo en Google Cloud.
domain: cybersecurity
subdomain: zero-trust
tags:
- zero-trust
- beyondcorp
- google-cloud
- iap
- acceso-consciente-del-contexto
- confianza-en-dispositivos
- identidad
nist_csf:
- PR.AA-01
- PR.AA-05
- PR.IR-01
mitre_attack:
- T1078
- T1550
- T1021
- T1556
- T1078.004
---


# Implementación de Zero Trust con BeyondCorp

## Descripción general

Google BeyondCorp Enterprise implementa el modelo de seguridad zero trust eliminando el concepto de perímetro de red confiable. En lugar de depender de VPNs y la ubicación de red, BeyondCorp autentica y autoriza cada solicitud según la identidad del usuario, la postura del dispositivo y atributos contextuales. Identity-Aware Proxy (IAP) actúa como punto de aplicación, interceptando todas las solicitudes a los recursos protegidos y evaluándolas frente a las políticas de Access Context Manager. Esta habilidad cubre la configuración de IAP para aplicaciones web, la definición de niveles de acceso basados en confianza en dispositivos y atributos de red, y la auditoría de políticas de acceso para cumplimiento.


## Cuándo utilizarlo

- Al desplegar o configurar capacidades de zero trust con BeyondCorp en tu entorno
- Al establecer controles de seguridad alineados con requisitos de cumplimiento
- Al construir o mejorar la arquitectura de seguridad de este dominio
- Al realizar evaluaciones de seguridad que requieran esta implementación

## Requisitos previos

- Proyecto de Google Cloud con licencia de BeyondCorp Enterprise
- API de IAP habilitada (`iap.googleapis.com`)
- API de Access Context Manager habilitada (`accesscontextmanager.googleapis.com`)
- Recursos de GCP a proteger (Compute Engine, App Engine o servicios de GKE)
- Endpoint Verification desplegado en los dispositivos gestionados
- Python 3.9+ con la librería `google-cloud-iap`

## Pasos

### Paso 1: Habilitar IAP en los Recursos Objetivo
Configura Identity-Aware Proxy en los backends de Compute Engine, App Engine o balanceadores de carga HTTPS.

### Paso 2: Definir Niveles de Acceso
Crea niveles de acceso en Access Context Manager basados en rangos IP, atributos del dispositivo (versión de SO, cifrado, bloqueo de pantalla) y ubicación geográfica.

### Paso 3: Vincular Políticas de Acceso
Aplica los niveles de acceso como condiciones de IAP para hacer cumplir decisiones de acceso conscientes del contexto en los recursos protegidos.

### Paso 4: Auditar y Monitorear
Consulta los registros de auditoría de IAP, verifica la aplicación de las políticas e identifica brechas en la cobertura zero trust.

## Salida esperada

Informe JSON que contiene los recursos protegidos por IAP, las definiciones de niveles de acceso, los resultados de la auditoría de vinculación de políticas y las métricas de cobertura zero trust.
