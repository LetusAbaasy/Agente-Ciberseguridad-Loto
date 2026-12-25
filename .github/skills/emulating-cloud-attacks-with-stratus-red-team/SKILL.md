---
name: emulacion-de-ataques-en-la-nube-con-stratus-red-team
description: Instala y ejecuta Stratus Red Team para detonar técnicas granulares de ataque en AWS, Azure, GCP y Kubernetes mapeadas a MITRE ATT&CK a través de su ciclo de vida warmup-detonate-revert-cleanup, y luego verifica la telemetría que generan. Úsalo para validar que las detecciones en la nube (CloudTrail, GuardDuty, Microsoft Sentinel, GCP SCC, Falco) realmente se disparen, o para ejecutar un ejercicio repetible de purple team generando telemetría realista de atacantes.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- stratus-red-team
- emulacion-de-adversarios
- seguridad-en-la-nube
- validacion-de-deteccion
- purple-team
- aws
- mitre-attack
- deteccion-de-amenazas
nist_csf:
- DE.CM-01
mitre_attack:
- T1078
---
# Emulación de Ataques en la Nube con Stratus Red Team

> **Aviso Legal:** Esta habilidad es únicamente para pruebas de seguridad autorizadas y validación de detecciones. Stratus Red Team crea y modifica infraestructura real en la nube en la cuenta cuyas credenciales proporcionas. Ejecútalo solo en cuentas que poseas o estés explícitamente autorizado a probar. Ejecuta siempre `cleanup` al finalizar para evitar recursos huérfanos, facturables o inseguros. El uso no autorizado contra sistemas que no controlas es ilegal.

## Visión General

Stratus Red Team es un "Atomic Red Team para la nube" de código abierto, mantenido por Datadog. Es un binario Go autocontenido que *detona* programáticamente técnicas ofensivas granulares y bien documentadas contra AWS, Azure, GCP y Kubernetes, y luego te permite revertir y eliminar limpiamente todo lo que creó. A diferencia de un framework de explotación completo, Stratus está diseñado específicamente para **ingeniería de detección y purple teaming**: cada técnica se mapea a una táctica de MITRE ATT&CK e incluye una descripción precisa de las llamadas API en la nube que genera, para que un equipo azul pueda confirmar si sus detecciones en CloudTrail/GuardDuty/Sentinel/Falco realmente se activan.

Cada técnica tiene un ciclo de vida determinista. Stratus primero aprovisiona cualquier infraestructura previa con Terraform integrado (la fase **warmup**), luego ejecuta las acciones maliciosas (**detonate**), opcionalmente **revert** (revierte) los efectos secundarios para poder detonar de nuevo, y finalmente realiza **cleanup** de la infraestructura previa. Debido a que los prerrequisitos y el ataque están desacoplados, puedes iterar sobre una detección detonando la misma técnica repetidamente sin volver a aprovisionar. La herramienta utiliza tu cadena estándar de credenciales del SDK en la nube (perfiles/variables de entorno AWS, `az login`, GCP ADC, kubeconfig), por lo que opera con exactamente los permisos de la identidad con la que te autenticas.

Esta habilidad cubre la instalación de Stratus, listado y filtrado del catálogo de técnicas, ejecución del ciclo completo warmup-detonate-revert-cleanup, mapeo de detonaciones a la telemetría que producen e integración de los resultados en un flujo de trabajo de validación de detecciones. Fuente: github.com/DataDog/stratus-red-team y documentación oficial stratus-red-team.cloud.

## Cuándo Usar

- Al validar que una regla de detección nueva o existente en la nube (CloudTrail, GuardDuty, Microsoft Sentinel, GCP SCC, Falco) realmente se dispare ante actividad real de atacante
- Al construir un ejercicio repetible de purple team para TTP en la nube sin escribir scripts de ataque a medida
- Al generar telemetría realista mapeada a MITRE para probar la ingesta del SIEM y el enrutamiento de alertas
- Al medir la cobertura de detección de un entorno en la nube frente a un catálogo conocido de técnicas
- Al capacitar analistas con simulaciones prácticas de ataque en la nube seguras y reversibles

## Requisitos Previos

- Binario de Stratus Red Team (Go 1.23+ para compilar desde el código fuente, o Homebrew/Docker):
  ```bash
  # Go install
  go install -v github.com/datadog/stratus-red-team/v2/cmd/stratus@latest

  # Homebrew
  brew tap datadog/stratus-red-team https://github.com/DataDog/stratus-red-team
  brew install datadog/stratus-red-team/stratus-red-team

  # Docker
  docker run --rm -v $HOME/.stratus-red-team/:/root/.stratus-red-team/ \
    -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
    ghcr.io/datadog/stratus-red-team list
  ```
- Credenciales autenticadas en la nube para el proveedor objetivo:
  ```bash
  # AWS — verify identity before detonating
  export AWS_PROFILE=stratus-lab
  aws sts get-caller-identity

  # Azure
  az login

  # GCP
  gcloud auth application-default login

  # Kubernetes
  kubectl config current-context
  ```
- Una cuenta o suscripción de laboratorio dedicada y no productiva (las técnicas crean recursos reales)
- Terraform está integrado; no requiere instalación separada, pero se necesita salida HTTPS para descargar plugins de proveedores en el primer warmup

## Objetivos

- Instalar Stratus Red Team y confirmar la identidad objetivo en la nube
- Enumerar y filtrar técnicas por plataforma y táctica MITRE ATT&CK
- Ejecutar el ciclo de vida warmup -> detonate -> revert -> cleanup de forma segura
- Mapear cada detonación a las llamadas API en la nube y fuentes de registros que genera
- Validar reglas de detección contra la telemetría producida y rastrear la cobertura
- Garantizar que no quede infraestructura residual tras las pruebas

## Mapeo MITRE ATT&CK

| ID | Nombre | Uso en esta habilidad |
|----|--------|-----------------------|
| T1078 | Cuentas Válidas | La emulación se ejecuta como una identidad válida en la nube; muchas técnicas abusan de credenciales/acceso API legítimos |
| T1078.004 | Cuentas Válidas: Cuentas en la Nube | p. ej., `aws.credential-access.ec2-steal-instance-credentials` produce telemetría de abuso de cuenta en la nube |
| T1580 | Descubrimiento de Infraestructura en la Nube | Técnicas de táctica de descubrimiento como `aws.discovery.*` |
| T1530 | Datos desde Almacenamiento en la Nube | Técnicas de exfiltración como `aws.exfiltration.ec2-share-ebs-snapshot` |
| T1098 | Manipulación de Cuenta | Técnicas de persistencia como `aws.persistence.iam-create-admin-user` |

## Flujo de Trabajo

### 1. Confirmar identidad y listar el catálogo de técnicas
Confirma siempre qué cuenta vas a atacar y luego explora el catálogo.
```bash
aws sts get-caller-identity
stratus list
# Filter to a single platform
stratus list --platform aws
# Filter by MITRE ATT&CK tactic
stratus list --mitre-attack-tactic credential-access
```

### 2. Inspeccionar una técnica específica antes de ejecutarla
Lee exactamente qué hará una técnica y qué detonación/telemetría produce.
```bash
stratus show aws.credential-access.ec2-steal-instance-credentials
```

### 3. Preparar (warmup) la infraestructura previa
Aprovisiona los prerrequisitos con Terraform integrado sin ejecutar aún el ataque.
```bash
stratus warmup aws.credential-access.ec2-steal-instance-credentials
stratus status
```

### 4. Detonar la técnica
Ejecuta las acciones maliciosas; esto es lo que tus detecciones deben capturar. El warmup es implícito si no se ha hecho antes.
```bash
stratus detonate aws.credential-access.ec2-steal-instance-credentials
# Detonate and force a re-warmup in one step
stratus detonate aws.persistence.iam-create-admin-user --force
```

### 5. Inspeccionar el estado y la telemetría generada
Verifica el estado del ciclo de vida y luego consulta los registros del plano de control correspondientes para confirmar que el ataque aterrizó.
```bash
stratus status
# Pull recent CloudTrail events to verify the detonation
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=CreateAccessKey \
  --max-results 10
```

### 6. Validar la detección
Confirma que tu SIEM/detección se activó. Ejemplo: consulta Athena/CloudTrail o revisa hallazgos de GuardDuty.
```bash
aws guardduty list-findings --detector-id "$DETECTOR_ID" \
  --finding-criteria '{"Criterion":{"updatedAt":{"GreaterThanOrEqual":'"$(date -d '-1 hour' +%s)"'000}}}'
```

### 7. Revertir efectos secundarios para volver a detonar
Deshaz la detonación conservando los prerrequisitos para poder iterar sobre una detección.
```bash
stratus revert aws.credential-access.ec2-steal-instance-credentials
stratus detonate aws.credential-access.ec2-steal-instance-credentials   # run again
```

### 8. Limpiar toda la infraestructura
Elimina todo lo que creó una técnica. Termina siempre aquí.
```bash
stratus cleanup aws.credential-access.ec2-steal-instance-credentials
# Nuke everything Stratus ever provisioned in this account
stratus cleanup --all
stratus status   # confirm COLD state for all techniques
```

### 9. Ejecutarlo programáticamente para mediciones de cobertura
Recorre una táctica para medir la cobertura de detección y luego limpia. Consulta `scripts/agent.py`.
```bash
python scripts/agent.py --platform aws --tactic credential-access --detonate --cleanup
```

## Herramientas y Recursos

| Recurso | Propósito | Enlace |
|---------|-----------|--------|
| Stratus Red Team GitHub | Código fuente, versiones, código de técnicas | https://github.com/DataDog/stratus-red-team |
| Docs Stratus Red Team | Catálogo de técnicas y referencia de ciclo de vida | https://stratus-red-team.cloud |
| Lista de técnicas de ataque | IDs completos de técnicas por plataforma | https://stratus-red-team.cloud/attack-techniques/list/ |
| MITRE ATT&CK Cloud | Referencia de tácticas/técnicas para mapeo | https://attack.mitre.org/matrices/enterprise/cloud/ |
| Atomic Red Team | Emulación complementaria en endpoints | https://github.com/redcanaryco/atomic-red-team |

## Mapeo de Detección y Validación

Para valor purple team, empareja cada detonación con la telemetría y detección que debería disparar:

| Técnica | Telemetría esperada | Detección a validar |
|---------|---------------------|---------------------|
| `aws.credential-access.ec2-steal-instance-credentials` | Uso en CloudTrail de credenciales de rol desde una IP fuera de EC2 | GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration` |
| `aws.persistence.iam-create-admin-user` | `CreateUser` + `AttachUserPolicy` (AdministratorAccess) | Regla CloudTrail/Sentinel sobre adjunción de política admin |
| `aws.exfiltration.ec2-share-ebs-snapshot` | `ModifySnapshotAttribute` compartiendo con cuenta externa | GuardDuty `Exfiltration:EC2/...` / regla personalizada |
| `aws.discovery.ec2-enumerate-from-instance` | Ráfaga de `Describe*` desde rol de instancia | Detección de ráfaga de enumeración |

Tras la detonación, confirma que la alerta se disparó de extremo a extremo (fuente -> SIEM -> ticket). Si no lo hizo, encontraste una brecha de cobertura; documéntala antes de limpiar.

## Notas de Costo y Seguridad

- Algunas técnicas aprovisionan recursos facturables (instancias EC2, snapshots EBS). Ejecuta siempre `stratus cleanup --all` y verifica que `stratus status` devuelva `COLD`.
- Nunca ejecutes Stratus con credenciales de producción; usa una cuenta o suscripción de laboratorio dedicada.
- El directorio de estado `~/.stratus-red-team/` guarda el estado de Terraform — consérvalo hasta que complete la limpieza, o podrías dejar recursos huérfanos.

## Referencia de Estados del Ciclo de Vida

| Estado | Significado |
|--------|-------------|
| COLD | Sin prerrequisitos aprovisionados; nada que limpiar |
| WARM | Prerrequisitos aprovisionados pero aún no detonados |
| DETONATED | Acciones de ataque realizadas; efectos secundarios presentes |

## Criterios de Validación

- [ ] Stratus instalado y `stratus list` devuelve el catálogo de técnicas
- [ ] Identidad objetivo en la nube confirmada mediante `sts get-caller-identity` / equivalente
- [ ] Técnica inspeccionada con `stratus show` antes de detonar
- [ ] Warmup completado y estado muestra `WARM`
- [ ] Detonación completada y estado muestra `DETONATED`
- [ ] Telemetría generada localizada en CloudTrail/GuardDuty/SIEM
- [ ] Regla de detección confirmada (o brecha de cobertura documentada)
- [ ] Técnica revertida y redetonada para confirmar repetibilidad
- [ ] `stratus cleanup --all` ejecutado y estado devuelve `COLD` para cada técnica
- [ ] No quedan recursos facturables huérfanos en la cuenta
