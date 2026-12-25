---
name: enumeracion-en-la-nube-con-cloudfox
description: Ejecuta la enumeración de solo lectura Describe/List/Get de CloudFox (comandos all-checks, role-trusts, secrets, endpoints y permissions) para mapear rutas de ataque en AWS y Azure y descubrir configuraciones erróneas explotables. Úsalo inmediatamente después de obtener una credencial en la nube para ganar conciencia situacional, encontrar recursos y secretos expuestos o mapear relaciones de confianza sts:AssumeRole para planificar movimiento lateral/escalada de privilegios.
domain: ciberseguridad
subdomain: seguridad-en-la-nube
tags:
- cloudfox
- aws
- azure
- cloud-pentest
- rutas-de-ataque
- conciencia-situacional
- enumeracion
- seguridad-ofensiva
nist_csf:
- ID.AM-03
mitre_attack:
- T1526
---
# Enumeración en la Nube con CloudFox

> **Aviso Legal:** Esta habilidad es únicamente para pruebas de penetración y evaluaciones autorizadas en la nube. CloudFox realiza llamadas API de lectura/descripción contra la cuenta en la nube cuyas credenciales proporcionas. Ejecútalo ÚNICAMENTE contra cuentas que poseas o estés autorizado a probar bajo un alcance firmado. Aunque CloudFox es de solo lectura por diseño, la enumeración que realiza constituye reconocimiento contra un entorno en vivo y debe estar dentro del alcance.

## Visión General

CloudFox es una herramienta de línea de comandos de código abierto de Bishop Fox que ayuda a los testers de penetración y red teamers a obtener *conciencia situacional* en entornos de nube desconocidos. Mientras que herramientas como ScoutSuite se centran en una auditoría de configuración de estilo defensivo, CloudFox está diseñada desde la perspectiva del atacante: responde preguntas como "¿cuáles son los secretos, endpoints e instancias más atacables en esta cuenta, y qué puede alcanzar realmente la identidad que acabo de comprometer?" Es de solo lectura — solo realiza llamadas de estilo `Describe`/`List`/`Get` — y escribe sus hallazgos en archivos CSV/TXT/loot por comando más un directorio de informes combinado, para que la salida pueda clasificarse sin conexión.

CloudFox cubre AWS en mayor profundidad (30+ comandos) y soporta Azure. El caballo de batalla es `cloudfox aws all-checks`, que ejecuta la batería completa de comandos de enumeración con valores predeterminados razonables: `inventory`, `endpoints` accesibles desde internet, `instances` EC2 (con IPs y roles de perfil de instancia), `iam-simulator` y `permissions` para análisis IAM, `principals`, `secrets` de Secrets Manager/SSM, `buckets`, `role-trusts` (qué identidades pueden asumir qué roles — una primitiva central de ruta de ataque), `access-keys`, `route53`, `ecr`, `lambda` y más. CloudFox también genera sugerencias de comandos listas para ejecutar (p. ej., líneas `aws s3 ls`, `aws ssm start-session`) en sus archivos "loot" para que un operador pueda pivotar de inmediato.

Esta habilidad cubre la instalación de CloudFox, autenticación en AWS y Azure, ejecución de enumeración dirigida y completa, interpretación de las salidas de alto valor (`role-trusts`, `secrets`, `endpoints`) y alimentación de los resultados en la planificación de rutas de ataque. Fuente: github.com/BishopFox/cloudfox.

## Cuándo Usar

- Al establecer conciencia situacional inmediatamente después de comprometer una credencial en la nube
- Al identificar rápidamente endpoints expuestos a internet, instancias y secretos expuestos
- Al mapear relaciones de confianza `sts:AssumeRole` para planificar movimiento lateral / privesc
- Al realizar triaje de una cuenta AWS o Azure desconocida durante una evaluación autorizada
- Al producir artefactos de inventario centrados en el atacante que complementen una auditoría defensiva

## Requisitos Previos

- CloudFox instalado:
  ```bash
  # Homebrew
  brew install cloudfox
  # Go (1.21+)
  go install github.com/BishopFox/cloudfox@latest
  # or download a release binary from GitHub and chmod +x
  ```
- Credenciales válidas en la nube dentro del alcance:
  ```bash
  # AWS — configure a named profile and verify
  aws configure --profile assess
  aws sts get-caller-identity --profile assess

  # Azure
  az login
  az account show
  ```
- Una autorización firmada / Reglas de Enfrentamiento que definan las cuentas dentro del alcance
- `awscli` (AWS) y/o `azure-cli` (Azure) instalados para configuración de credenciales y seguimiento

## Objetivos

- Instalar CloudFox y confirmar credenciales en la nube
- Ejecutar enumeración completa y dirigida en AWS y Azure
- Identificar endpoints accesibles desde internet, instancias y secretos expuestos
- Enumerar principales IAM, permisos y rutas de ataque de confianza de rol
- Clasificar archivos loot de CloudFox para comandos de pivote inmediatos
- Exportar hallazgos a un directorio de salida estructurado para informes

## Mapeo MITRE ATT&CK

| ID | Nombre | Uso en esta habilidad |
|----|--------|-----------------------|
| T1526 | Descubrimiento de Servicios en la Nube | CloudFox enumera los servicios y recursos de nube disponibles en una cuenta |
| T1580 | Descubrimiento de Infraestructura en la Nube | `inventory`, `instances`, `buckets` mapean la huella de infraestructura |
| T1087.004 | Descubrimiento de Cuentas: Cuenta en la Nube | `principals`, `access-keys` enumeran identidades en la nube |
| T1069.003 | Descubrimiento de Grupos de Permisos: Grupos en la Nube | `permissions`, `iam-simulator`, `role-trusts` revelan permisos |
| T1538 | Panel de Servicios en la Nube | Informes agregados de conciencia situacional entre servicios |

## Flujo de Trabajo

### 1. Confirmar la identidad y ejecutar todas las comprobaciones de AWS
```bash
aws sts get-caller-identity --profile assess
cloudfox aws --profile assess all-checks -o ./loot
```

### 2. Inventariar la huella de la cuenta
```bash
cloudfox aws --profile assess inventory
```

### 3. Encontrar endpoints accesibles desde internet e instancias expuestas
```bash
cloudfox aws --profile assess endpoints
cloudfox aws --profile assess instances
```

### 4. Enumerar principales IAM, permisos y rutas de ataque de confianza de rol
`role-trusts` es la primitiva clave de movimiento lateral — muestra quién puede asumir qué.
```bash
cloudfox aws --profile assess principals
cloudfox aws --profile assess permissions
cloudfox aws --profile assess role-trusts
cloudfox aws --profile assess access-keys
```

### 5. Buscar secretos expuestos
```bash
cloudfox aws --profile assess secrets
```

### 6. Enumerar almacenamiento, registros y serverless
```bash
cloudfox aws --profile assess buckets
cloudfox aws --profile assess ecr
cloudfox aws --profile assess lambda
cloudfox aws --profile assess route53
```

### 7. Usar el simulador IAM para confirmar qué puede hacer un principal
```bash
cloudfox aws --profile assess iam-simulator
```

### 8. Enumerar Azure
CloudFox Azure funciona contra las suscripciones que la sesión `az` puede ver.
```bash
cloudfox azure inventory --outdir ./azure-loot
cloudfox azure rbac
cloudfox azure storage
cloudfox azure vms
```

### 9. Clasificar el loot
CloudFox escribe CSV/TXT por comando más un directorio `loot` de comandos de pivote.
```bash
ls -R ./loot/cloudfox-output/
# Loot files contain ready-to-run follow-ups, e.g. aws s3 ls / ssm start-session lines
```
Consulta `scripts/agent.py` para ejecutar un conjunto seleccionado de comandos y resumir los archivos de salida.

## Herramientas y Recursos

| Recurso | Propósito | Enlace |
|---------|-----------|--------|
| CloudFox GitHub | Código fuente, versiones, lista completa de comandos | https://github.com/BishopFox/cloudfox |
| Docs/wiki de CloudFox | Explicaciones de salida por comando | https://github.com/BishopFox/cloudfox/wiki |
| Blog CloudFox de Bishop Fox | Recorrido de diseño y uso | https://bishopfox.com/blog/introducing-cloudfox |
| Referencia AWS CLI | Comandos de explotación de seguimiento | https://docs.aws.amazon.com/cli/latest/reference/ |
| Pacu | Explotación activa después de la enumeración | https://github.com/RhinoSecurityLabs/pacu |

## Consideraciones de OPSEC y Detección

CloudFox es de solo lectura, pero su enumeración está lejos de ser silenciosa. Cada comando emite muchas llamadas API `Describe*`/`List*`/`Get*` en una ráfaga corta, lo cual es altamente visible para los defensores:

- **CloudTrail** registra cada llamada de lectura. Un pico de `iam:ListUsers`, `iam:ListRoles`, `secretsmanager:ListSecrets`, `ec2:DescribeInstances` y `sts:GetCallerIdentity` desde un principal en segundos es una fuerte señal de enumeración.
- **GuardDuty** puede disparar tipos de hallazgos como `Discovery:IAMUser/AnomalousBehavior` y `Discovery:S3/MaliciousIPCaller` ante este patrón de ráfagas.
- Los defensores deben establecer una línea base de tasas normales de llamadas API por principal y alertar sobre ráfagas de enumeración, especialmente desde nuevas IP/ASN o credenciales recién creadas.

Para una evaluación autorizada, documenta la IP de origen y la marca de tiempo de las ejecuciones de CloudFox para que el equipo azul pueda correlacionar, y prefiere ejecutarlo desde un host atribuible y dentro del alcance.

## Flujo de Trabajo Recomendado para el Operador

1. Ejecuta `all-checks` una vez para poblar el directorio de salida completo.
2. Abre `role-trusts` primero — revela el grafo assume-role para movimiento lateral.
3. Cruza `secrets` y `env-vars` para credenciales que desbloqueen nuevos principales.
4. Usa `endpoints` + `instances` para mapear la superficie de ataque alcanzable externamente.
5. Alimenta los candidatos confirmados de assume-role / privesc en Pacu para explotación activa.

## Referencia de Comandos de Alto Valor

| Comando | Por qué importa |
|---------|-----------------|
| `all-checks` | Ejecuta la batería completa de enumeración con valores predeterminados |
| `role-trusts` | Mapea rutas assume-role — clave para movimiento lateral/privesc |
| `endpoints` | Revela superficie de ataque alcanzable desde internet |
| `secrets` | Expone credenciales en Secrets Manager / SSM |
| `permissions` | Lista permisos IAM efectivos por principal |
| `instances` | EC2 con IPs y roles de perfil de instancia adjuntos |
| `access-keys` | Claves de acceso activas (objetivos potenciales de credenciales) |

## Criterios de Validación

- [ ] CloudFox instalado y ejecuta `cloudfox aws --help`
- [ ] Credenciales en la nube confirmadas mediante `sts get-caller-identity` / `az account show`
- [ ] `all-checks` completado y directorio de salida poblado
- [ ] Endpoints e instancias alcanzables desde internet identificados
- [ ] Principales IAM, permisos y `role-trusts` enumerados
- [ ] Secretos expuestos localizados y documentados
- [ ] Enumeración de Azure ejecutada (si Azure está en alcance)
- [ ] Archivos loot clasificados para oportunidades de pivote
- [ ] Hallazgos exportados a un directorio estructurado para informes
- [ ] Enumeración confirmada dentro del alcance autorizado
