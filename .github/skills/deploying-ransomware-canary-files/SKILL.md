---
name: despliegue-de-archivos-canario-contra-ransomware
description: Despliega y monitorea archivos canario contra ransomware utilizando la biblioteca watchdog de Python, colocando archivos señuelo que imitan objetivos de alto valor (registros financieros, credenciales, exportaciones de bases de datos) donde el ransomware enumera primero, y alertando por correo electrónico, Slack o syslog ante cualquier lectura/modificación/renombrado/eliminación. Úsala para detección temprana de ransomware en servidores de archivos, NAS o endpoints, o para complementar EDR donde no se pueden desplegar agentes.
domain: ciberseguridad
subdomain: defensa-contra-ransomware
tags:
- ransomware
- archivos-canario
- watchdog
- deteccion
- alerta-temprana
- engano
- defensa
nist_csf:
- PR.DS-11
- RS.MA-01
- RC.RP-01
- PR.IR-01
mitre_attack:
- T1486
- T1083
- T1490
- T1485
mitre_f3:
  tactics:
  - monetization
  techniques:
  - id: F1018
    name: Convert to Cryptocurrency
    tactic: monetization
    source: f3
  - id: F1017
    name: Conversion to Physical Monetary Instruments
    tactic: monetization
    source: f3
  - id: F1025.003
    name: 'Electronic Funds Transfer: Wire Transfer'
    tactic: monetization
    source: f3
---
# Despliegue de Archivos Canario contra Ransomware

## Cuándo Usar

- Al desplegar detección proactiva de ransomware en servidores de archivos, dispositivos NAS o sistemas endpoint
- Al construir un sistema de alerta temprana que detecte ransomware antes de que cifre datos críticos para el negocio
- Al complementar soluciones EDR con monitoreo ligero de archivos canario en sistemas donde no se pueden desplegar agentes
- Al probar procedimientos de respuesta a incidentes de ransomware simulando activaciones de archivos canario
- Al monitorear unidades compartidas, directorios personales y volúmenes de respaldo en busca de operaciones de archivos no autorizadas

**No usar** como reemplazo de la protección de endpoints, estrategia de copias de seguridad o segmentación de red. Los archivos canario son una capa de detección, no un mecanismo de prevención.

## Prerrequisitos

- Python 3.8+ con pip
- Biblioteca watchdog (pip install watchdog)
- Acceso de escritura a los directorios donde se colocarán los archivos canario
- Credenciales de servidor SMTP o URL de webhook de Slack para alertas
- Acceso administrativo para colocar canarios en directorios del sistema

## Flujo de Trabajo

### Paso 1: Generar Archivos Canario

Crea archivos señuelo con nombres y contenido realistas que atraigan a los escáneres de ransomware. Los archivos deben tener nombres como `Passwords.xlsx`, `Financial_Report_2026.docx`, `backup_credentials.csv` y contener datos plausibles pero falsos. Colócalos en los directorios que el ransomware suele atacar primero: escritorios de usuarios, carpetas Documentos, raíces de recursos compartidos de red y rutas de respaldo.

### Paso 2: Desplegar Monitor de Sistema de Archivos

Usa la biblioteca watchdog de Python con un `FileSystemEventHandler` personalizado que vigile las rutas de los archivos canario. El controlador se activa ante eventos `on_modified`, `on_deleted`, `on_moved` y `on_created` sobre los archivos canario. Ningún usuario o proceso legítimo debería tocar jamás estos archivos, por lo que cualquier interacción es un indicador de alta confianza de ransomware o acceso no autorizado.

### Paso 3: Configurar Pipeline de Alertas

Conecta el monitor del sistema de archivos a múltiples canales de alerta: correo electrónico vía SMTP, POST de webhook a Slack, reenvío syslog al SIEM y archivo de registro local. Incluye el tipo de evento desencadenante, ruta del archivo, marca de tiempo e información del proceso (cuando esté disponible) en las cargas útiles de alerta.

### Paso 4: Validar y Probar

Simula comportamiento de ransomware modificando, renombrando y eliminando programáticamente archivos canario para verificar que el pipeline de detección se dispare correctamente. Mide el tiempo hasta la alerta y valida la entrega de alertas en todos los canales configurados.

## Conceptos Clave

| Término | Definición |
|---------|------------|
| **Archivo Canario** | Archivo señuelo colocado en un directorio monitoreado que activa una alerta al accederse, modificarse o eliminarse |
| **Watchdog** | Biblioteca de Python que monitorea eventos del sistema de archivos usando APIs nativas del SO (inotify en Linux, FSEvents en macOS, ReadDirectoryChangesW en Windows) |
| **Archivo Señuelo (Honey File)** | Sinónimo de archivo canario; documento falso diseñado para atraer y detectar actividad maliciosa |
| **Verificación de Entropía** | Medición de aleatoriedad en el contenido del archivo para detectar cifrado (el ransomware produce salida de alta entropía) |

## Herramientas y Sistemas

- **watchdog**: Biblioteca de Python para monitoreo del sistema de archivos usando APIs nativas de eventos del SO
- **smtplib**: Biblioteca estándar de Python para alertas por correo electrónico SMTP
- **requests**: Biblioteca HTTP para integración con webhook de Slack
- **hashlib**: Hashing SHA-256 para verificación de integridad de archivos canario
- **psutil**: Recopilación de información de procesos cuando se detecta acceso a un archivo canario

## Formato de Salida

```
RANSOMWARE CANARY ALERT
========================
Timestamp: 2026-03-11T14:23:07Z
Event: FILE_MODIFIED
Canary File: /srv/shares/finance/Passwords.xlsx
Directory: /srv/shares/finance
SHA-256 Before: a3f2...8b4c
SHA-256 After: 7e91...2d3f
Alert Channels: [email, slack, syslog]
Action: Investigate immediately - potential ransomware activity
```
