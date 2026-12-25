---
name: analizando-registros-de-auditoría-de-kubernetes
description: >-
  Analiza registros de auditoría del servidor API de Kubernetes (formato JSON líneas) para detectar exec-en-pod, acceso a secretos,
  modificaciones de RBAC, creación de pods privilegiados, y acceso anónimo a la API, y construye reglas de detección para SIEM
  basadas en patrones de eventos. Úsalo cuando investigues una supuesta compromiso del clúster, reconstruyas qué hizo un atacante
  mediante el servidor API, o escribas contenido específico de Kubernetes para detección. Palabras clave: política de auditoría, registro de auditoría, kube-apiserver,
  exec en pod, cambio de RBAC, acceso anónimo, reglas de detección. No use para la detección a nivel de syscall dentro de una ejecución del contenedor - usar detecting-container-runtime-threats-con-falco.

domain: cybersecurity
subdomain: container-security
tags:
- kubernetes-security
- container-security
- analisis-de-registros-de-auditoria
- rbac
- escalacion-de-privelegios
- k8s-api-server
- deteccion-de-peligros
nist_csf:
- PR.PS-01
- PR.IR-01
- ID.AM-08
- DE.CM-01
mitre_attack:
- T1610
- T1613
- T1078
- T1552.007
---
# Análisis de registros de auditoría de Kubernetes


## Cuándo usarlo

- Cuando se investiguen incidentes de seguridad que requieran el análisis de registros de auditoría de Kubernetes
- Cuando se construyan reglas de detección o consultas de búsqueda de amenazas para este dominio
- Cuando los analistas de SOC necesiten procedimientos estructurados para este tipo de análisis
- Cuando se valide la cobertura de supervisión de seguridad para técnicas relacionadas de ataque

## Requisitos previos

- Familiaridad con conceptos y herramientas de seguridad en contenedores
- Acceso a un entorno de prueba o laboratorio para ejecución segura
- Python 3.8+ con dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de pruebas

## Instrucciones

Analiza archivos de registros de auditoría de Kubernetes (formato JSON líneas) para detectar eventos relevantes para la seguridad, incluyendo acceso no autorizado, escalación de privilegios y exfiltración de datos.

```python
import json

with open("/var/log/kubernetes/audit.log") as f:
    for line in f:
        event = json.loads(line)
        verb = event.get("verb")
        resource = event.get("objectRef", {}).get("resource")
        user = event.get("user", {}).get("username")
        if verb == "create" and resource == "pods/exec":
            print(f"Pod exec by {user}")
```

Eventos clave a detectar:
1. pods/exec y pods/attach (shell en contenedores)
2. Acceso a secretos (get/list/watch)
3. Creación de clusterrolebindings (escalación de RBAC)
4. Creación de pods privilegiados
5. Acceso anónimo o sistema:unauthenticated

## Ejemplos

```python
# Detect secret enumeration
if verb in ("get", "list") and resource == "secrets":
    print(f"Secret access: {user} -> {event['objectRef'].get('name')}")
```