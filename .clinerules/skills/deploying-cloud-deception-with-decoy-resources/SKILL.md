---
name: desplegar-decepción-en-nube-con-recursos-falsos
description: >-
  Despliegue de decepción nativa en la nube en AWS, Azure y GCP mediante recursos falsos (miel) cuyo único propósito es generar una alerta de alta fidelidad al instante en que un atacante los toque: claves IAM canarias, usuarios/roles/service principals sin permisos, buckets de almacenamiento objeto miel, y secretos falsos en Secrets Manager / Key Vault / Secret Manager. Conexión de detección mediante CloudTrail + EventBridge, listas de honeytoken de Azure Sentinel + Defender, y registros de auditoría de GCP, para que cualquier uso de un recurso falso se enrute al SOC con casi cero falsos positivos. Use cuando se protejan cuentas en la nube y almacenes de datos, cuando una organización solo tenga honeypots on-prem y necesite cobertura en la nube, cuando se sembrarán claves AWS falsas para detectar robo de credenciales y exposición de código, o cuando se detecte reconocimiento y movimiento lateral en la nube. Palabras clave: decepción en la nube, token canaria AWS, bucket miel S3, credenciales IAM falsas, alerta CloudTrail, GuardDuty, honeytoken Sentinel, secreto falso, cuenta de servicio miel, honeypot en la nube, detección de brechas.
domain: ciberseguridad
subdomain: tecnología-decepción
tags:
- decepción-en-nube
- aws
- azure
- gcp
- token-canaria
- honeytoken
- cloudtrail
- detección-de-brechas
nist_csf:
- DE.CM-01
- DE.CM-06
- DE.AE-02
- ID.RA-01
- RS.MA-01
mitre_attack:
- T1078
- T1552
- T1580
- T1530
- T1619
---

# Despliegue de Decepción en la Nube con Recursos Falsos

## Cuándo Usar

- Cuando las cuentas en la nube (AWS/Azure/GCP) alberguen datos o infraestructura de mayor valor y se necesite un tripwire que active el momento en que un atacante que ha obtenido acceso comience a operar.
- Cuando la única decepción implementada sea honeypots on-prem, dejando el plano de control en la nube sin instrumentación.
- Cuando se sembrarán credenciales falsas para detectar robo de credenciales, fugas accidentales de repositorios de código o secretos expuestos en pipelines de compilación.
- Cuando se detecte reconocimiento en la nube (enumeración de IAM, almacenamiento o secretos) y movimiento lateral que usuarios legítimos nunca realizarían.
- Cuando se desee una detección que sobreviva a la respuesta a incidentes con alta fidelidad — un contacto con un recurso falso casi siempre significa actividad maliciosa o no autorizada.

Esto es el contraparte en la nube de las habilidades de despliegue de honeypots/on-prem. Para estrategia de programa y cómo estas Actividades se mapean a los objetivos de engagement del adversario, use `designing-adversary-engagement-with-mitre-engage`.

## Requisitos Previos

- Permisos de administrador de nube/IAM para crear principios falsos, almacenamiento, secretos y conexión de detección, idealmente en un rol dedicado de despliegue con privilegios mínimos.
- Auditoría de nube ya habilitada: **AWS CloudTrail** (multi-región, con eventos de gestión y datos relevantes), **Azure Activity log + Microsoft Entra logs de auditoría/registro de inicio de sesión**, **GCP Cloud Audit Logs (Admin Activity siempre activo; Data Access habilitado donde sea necesario)**.
- Un SIEM/sink de alertas: topic SNS, workspace de Microsoft Sentinel, o Pub/Sub + Monitoring en GCP, con ruteo al SOC.
- Una convención de nomenclatura y etiquetado que sea plausible para un atacante pero ambigua para defensores internamente (por ejemplo, nombres realistas, más una etiqueta/etiqueta `deception=true` interna mantenida fuera del metadato visible al atacante).
- **Los principios falsos deben ser sin permisos (denegación explícita de todo).** El valor radica en la alerta, nunca en el acceso. Un recurso falso que otorgue privilegios reales es una responsabilidad, no un control.

## Flujo de Trabajo

### 1. Decidir qué imitar
Elige recursos falsos que coincidan con cómo *operan* los atacantes de tu entorno: claves AWS filtradas (robo de credenciales), un "admin" bucket S3 (descubrimiento de datos), un `prod-db-password` secreto (recolección de secretos), una cuenta de servicio que parezca privilegiada (movimiento lateral en la nube). Coloca credenciales falsas donde las herramientas de recolección buscan: archivos env, variables CI, comentarios de código, un wiki interno.

### 2A. AWS — claves canarias en un usuario sin permisos
Crea un usuario IAM falso con una política de denegación explícita de todo, luego emite una clave de acceso para plantar:
```bash
aws iam create-user --user-name svc-backup-prod --tags Key=deception,Value=true
aws iam put-user-policy --user-name svc-backup-prod \
  --policy-name deny-all \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
aws iam create-access-key --user-name svc-backup-prod   # plant the returned AccessKeyId/Secret
```
Cualquier uso de esta clave aparece en CloudTrail (incluso llamadas denegadas, que aún registran `AccessDenied`). Conecta una regla de EventBridge sobre CloudTrail para alertar:
```bash
aws events put-rule --name decoy-key-used \
  --event-pattern '{"detail":{"userIdentity":{"userName":["svc-backup-prod"]}}}'
aws events put-targets --rule decoy-key-used \
  --targets "Id"="1","Arn"="arn:aws:sns:us-east-1:111111111111:soc-deception-alerts"
```

### 2B. AWS — bucket S3 miel
Crea un bucket creíble, habilita eventos a nivel de objeto y alerta ante cualquier lectura/listado:
```bash
aws s3api create-bucket --bucket acme-prod-db-backups-2026 --region us-east-1
aws s3api put-bucket-tagging --bucket acme-prod-db-backups-2026 \
  --tagging 'TagSet=[{Key=deception,Value=true}]'
# Ensure CloudTrail captures S3 data events for this bucket, then alert on GetObject/ListBucket
aws events put-rule --name decoy-bucket-access \
  --event-pattern '{"detail":{"eventSource":["s3.amazonaws.com"],"requestParameters":{"bucketName":["acme-prod-db-backups-2026"]}}}'
```

### 2C. AWS — secreto falso
```bash
aws secretsmanager create-secret --name prod/db/master-password \
  --secret-string '{"username":"dbadmin","password":"DECOY-DO-NOT-USE"}' \
  --tags Key=deception,Value=true
# Alert on GetSecretValue for this secret via EventBridge -> SNS
```

### 3A. Azure — lista de honeytoken + principal de servicio falso
Microsoft Sentinel admite nativamente honeytokens mediante una **Lista de Monitoreo** del template `HoneyTokens`; los identificadores de principios falsos etiquetados generan alertas analíticas al ser usados. Crea un app registration / principal de servicio falso sin permisos, agrega sus identificadores a la lista HoneyTokens y habilita las reglas analíticas relacionadas. Microsoft Defender for Cloud y Entra ID Protection detectan inicios de sesión anómalos hacia la identidad falsa.

### 3B. Azure — almacenamiento miel + secreto falso en Key Vault
Crea un cuenta de almacenamiento falso y un Key Vault, habilita el registro diagnóstico al workspace de Sentinel, guarda un secreto falso y escribe una regla analítica que active ante cualquier lectura del plano de datos de los recursos falsos.

### 4A. GCP — cuenta de servicio falso + bucket GCS miel
Crea una cuenta de servicio sin asignaciones de roles (sin permisos), genera una clave para plantar y alerta sobre su uso mediante registros de auditoría:
```bash
gcloud iam service-accounts create svc-billing-export \
  --display-name="billing-export"
gcloud iam service-accounts keys create decoy-key.json \
  --iam-account=svc-billing-export@PROJECT.iam.gserviceaccount.com   # plant this key
gsutil mb -b on gs://acme-finance-exports-2026
```
Crea un métrico basado en logs + política de alertas en Cloud Monitoring que active ante cualquier entrada del registro de auditoría donde el principal sea la cuenta de servicio falsa o el recurso sea el bucket miel.

### 5. Centralizar y deduplicar
Ruta todas las alertas de recursos falsos de los distintos clouds a un único pipeline del SOC. Etiqueta cada alerta como DECEPTION/alta-fidelidad para que bypassé la filtración de ruido normal y active un playbook de respuesta a incidentes en lugar de una cola de triaje.

### 6. Validar (rodear los recursos falsos)
Tiene un tester autorizado usar cada recurso falso (leer el bucket, llamar con la clave, recuperar el secreto) y confirmar que una alerta llegue end-to-end dentro del tiempo objetivo. Un recurso falso que no haya sido probado se asume como defectuoso.

### 7. Mantener realismo y rotar
Actualiza los nombres de recursos falsos, secretos y "pocket litter" periódicamente para que envejezcan con el entorno real. Rastrea cada recurso falso en un inventario para que nunca se confunda con activos reales durante auditorías o limpiezas.

## Conceptos Clave

| Concepto | Definición |
|---|---|
| Recurso falso / miel | Un objeto en la nube creado únicamente para ser tocado por un atacante; ningún usuario legítimo tiene ninguna razón para usarlo. |
| Clave canaria de acceso | Una credencial plantada cuyo uso genera un evento de auditoría; lleva permisos de denegación explícita de todo. |
| Alerta de alta fidelidad | Un señal casi sin falsos positivos porque los flujos legítimos nunca hacen referencia al recurso falso. |
| Principio sin permisos | Un usuario IAM/rol/service principal/cuenta de servicio falso con denegación explícita de todo o sin asignaciones de roles. |
| Evento de datos | Registro de auditoría en la nube del acceso a objetos/plano de datos (por ejemplo, S3 GetObject), necesario para detectar recursos falsos de almacenamiento. |
| Pocket litter | Artefactos de apoyo plausibles (configuraciones falsas, archivos env, entradas wiki) que hacen que un recurso falso sea creíble. |
| Inventario de recursos falsos | El registro interno autoritativo que distingue los recursos falsos de los activos reales. |

## Herramientas y Sistemas

- **AWS** — IAM (usuarios/roles falsos), S3 (buckets miel, eventos de datos), Secrets Manager / SSM Parameter Store (secretos falsos), CloudTrail, EventBridge, SNS/Lambda, GuardDuty (correlacionar uso anómalo).
- **Azure** — Microsoft Entra ID (app registrations / principios de servicio falsos), almacenamiento y Key Vault falsos, **lista HoneyTokens de Microsoft Sentinel** y reglas analíticas, Microsoft Defender for Cloud, Protección de Entra ID.
- **GCP** — cuentas de servicio IAM (falsas), Cloud Storage (buckets miel), Secret Manager (secretos falsos), registros de auditoría de GCP, métricas basadas en logs + alertas de Cloud Monitoring, Pub/Sub.
- **Sistemas abiertos / gestionados de honeytoken** — Canarytokens (https://canarytokens.org ofrece tokens de claves API AWS), Thinkst Canary, SpaceSiren / SpaceCrab (marcos auto-hospedados para honey-token en AWS).
- **SIEM/SOAR** — para centralizar alertas entre clouds y activar un playbook de respuesta a incidentes ante cualquier impacto en recursos falsos.

## Escenarios Comunes

- **Detección de robo de credenciales / fugas de código.** Planta una clave canaria AWS en variables CI, archivos env y repositorios privados. Cualquier uso externo (incluso desde un push público filtrado) activa dentro de minutos.
- **Almacenamiento de datos de mayor valor.** Levanta un bucket "backups" miel junto al real; los atacantes que enumeran almacenamiento impactan primero el recurso falso y se revelan.
- **Movimiento lateral en la nube.** Un principio de servicio falso sin permisos que "parece" privilegiado atrapa a adversarios que asumen roles durante pivoteo.
- **Recolección de secretos.** Entradas falsas en Secrets Manager / Key Vault / Secret Manager detectan herramientas que escanean el almacén de secretos.
- **Migración desde decepción solo on-prem.** Refleja la estrategia existente de honeypots on-prem en el plano de control en la nube para que la cobertura siga los trabajos.

## Formato de Salida

Produce un **Registro de Despliegue de Decepción en Nube** usando `assets/template.md`, que contenga:

1. **Inventario de recursos falsos** — por recurso falso: nube, tipo, nombre plausible, ubicación real de cualquier credencial plantada, etiqueta/etiqueta `deception` interna, propietario.
2. **Conexión de detección** — por recurso falso: fuente del registro de auditoría → regla/patrón → sink de alertas → referencia al playbook de respuesta a incidentes, con el latido objetivo de la alerta.
3. **Prueba de privilegios mínimos** — evidencia que cada principio falso es deny-all / sin asignaciones de roles.
4. **Resultados de validación** — fecha probada, quién probó, latencia end-to-end observada, paso/fallo.
5. **Plan de mantenimiento** — frecuencia de rotación y propietario de revisión.

Usa `scripts/process.py` para renderizar el registro de despliegue y una lista de verificación por recurso falso desde un inventario JSON, y para marcar recursos falsos que carezcan de conexión de detección o validación.