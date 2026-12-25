---
name: performing-cloud-native-forensics-with-falco
description: 'Utiliza reglas YAML de Falco para detectar amenazas en tiempo de ejecución en contenedores y
  Kubernetes, supervisando llamadas al sistema para detectar la creación de shells, manipulación de archivos,
  anomalías de red y escalada de privilegios. Gestiona las reglas de Falco mediante la API gRPC de Falco y analiza
  la salida de alertas de Falco. Utilícelo al crear seguridad de contenedores en tiempo de ejecución o investigar
  compromisos de clústeres k8s.

  '
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud-security
- falco
- runtime-threat-detection
- container-forensics
- kubernetes-security
- syscall-monitoring
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1537
- T1580
- T1068
---

# Informática forense nativa de la nube con Falco


## Cuándo utilizarlo

- Al realizar evaluaciones de seguridad que impliquen informática forense nativa de la nube con Falco
- Al seguir procedimientos de respuesta a incidentes relacionados con eventos de seguridad
- Al realizar actividades programadas de pruebas o auditoría de seguridad
- Al validar controles de seguridad mediante pruebas prácticas

## Requisitos previos

- Familiaridad con conceptos y herramientas de seguridad en la nube
- Acceso a un entorno de pruebas o laboratorio para una ejecución segura
- Python 3.8+ con las dependencias requeridas instaladas
- Autorización adecuada para cualquier actividad de prueba

## Instrucciones

Implemente y gestione reglas de Falco para la detección de seguridad en tiempo de ejecución en entornos
contenedorizados. Analice las alertas de Falco para la respuesta a incidentes.

```yaml
# Custom Falco rule for detecting shell in container
- rule: Shell Spawned in Container
  desc: Detect shell process started in a container
  condition: >
    spawned_process and container
    and proc.name in (bash, sh, zsh, dash, csh)
    and not proc.pname in (docker-entrypo, supervisord)
  output: >
    Shell spawned in container
    (user=%user.name command=%proc.cmdline container=%container.name
     image=%container.image.repository)
  priority: WARNING
  tags: [container, shell, mitre_execution]
```


Reglas de detección clave:
1. Creación de shells en contenedores no interactivos
2. Acceso a archivos sensibles (/etc/shadow, /etc/passwd)
3. Conexiones salientes desde contenedores inesperados
4. Escalada de privilegios mediante setuid/setgid
5. Escape de contenedores mediante mount o ptrace

## Ejemplos

```bash
# Run Falco with custom rules
falco -r /etc/falco/custom_rules.yaml -o json_output=true
# Parse JSON alerts
cat /var/log/falco/alerts.json | python3 -c "import json,sys; [print(json.loads(l)['output']) for l in sys.stdin]"
```

